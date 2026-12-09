"""Stage 1 Verification: Intent Invariants & Batfish Formal Network Analysis."""

from __future__ import annotations

import ipaddress
import os
from pathlib import Path
import pytest
import yaml

from scripts.render_configs import render_all

ROOT_DIR = Path(__file__).resolve().parent.parent
INTENT_DIR = ROOT_DIR / "inventory" / "intent"
SNAPSHOT_DIR = ROOT_DIR / "batfish_snapshot"


@pytest.fixture(scope="module", autouse=True)
def ensure_rendered_configs():
    render_all()


def _load_yaml(filename: str) -> dict:
    with (INTENT_DIR / filename).open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def test_security_intent_blocks_forbidden_ports():
    """Fail immediately if any ACCEPT rule exposes forbidden ports to untrusted zones."""
    sec = _load_yaml("security.yaml")
    invariants = sec["security_invariants"]
    forbidden_ports = set(invariants["forbidden_public_ports"])
    untrusted_nets = [ipaddress.ip_network(c) for c in invariants["untrusted_cidrs"]]
    explicit_untrusted = [u for u in untrusted_nets if u.prefixlen > 0]
    has_default_untrusted = any(u.prefixlen == 0 for u in untrusted_nets)
    trusted_zones = [
        ipaddress.ip_network(c)
        for name, c in sec.get("zones", {}).items()
        if name != "untrusted"
    ]
    protected_nets = [ipaddress.ip_network(c) for c in invariants["protected_cidrs"]]

    for rule in sec["firewall_rules"]:
        if rule["action"] != "ACCEPT":
            continue

        src_net = ipaddress.ip_network(rule["src_cidr"], strict=False)
        dst_net = ipaddress.ip_network(rule["dst_cidr"], strict=False)

        from_untrusted = any(src_net.overlaps(u) for u in explicit_untrusted) or (
            has_default_untrusted and not any(src_net.subnet_of(t) for t in trusted_zones)
        )
        if not from_untrusted:
            continue

        dst_port = rule.get("dst_port")
        if dst_port in forbidden_ports or rule.get("protocol") == "all":
            pytest.fail(
                f"Security policy violation in rule '{rule['id']}': "
                f"untrusted source {src_net} permitted to port/proto {dst_port or rule['protocol']}."
            )

        if any(dst_net.overlaps(p) for p in protected_nets):
            pytest.fail(
                f"Security policy violation in rule '{rule['id']}': "
                f"untrusted source {src_net} permitted to reach protected tier {dst_net}."
            )


def test_bgp_peering_symmetry():
    """Verify every eBGP link in network.yaml has symmetric IPs and matching ASNs."""
    net = _load_yaml("network.yaml")
    nodes = net["nodes"]

    for node_name, node_cfg in nodes.items():
        local_asn = node_cfg["asn"]
        for ifname, iface in node_cfg["interfaces"].items():
            if "peer_node" not in iface:
                continue
            peer_name = iface["peer_node"]
            assert peer_name in nodes, f"{node_name}:{ifname} references unknown peer {peer_name}"

            local_ip = str(ipaddress.ip_interface(iface["ip"]).ip)
            peer_ifaces = nodes[peer_name]["interfaces"].values()
            matching = [
                p for p in peer_ifaces
                if p.get("peer_node") == node_name
                and str(ipaddress.ip_interface(p["ip"]).ip) == iface["peer_ip"]
            ]
            assert matching, (
                f"Asymmetric peering on {node_name}:{ifname} -> {peer_name} ({iface['peer_ip']})"
            )
            assert matching[0]["peer_ip"] == local_ip
            assert matching[0]["peer_asn"] == local_asn


@pytest.mark.skipif(
    not os.environ.get("BATFISH_HOST"),
    reason="Set BATFISH_HOST (e.g. localhost) with Batfish running to execute formal graph queries.",
)
def test_batfish_formal_verification():
    """Run formal BGP compatibility and ACL filter verification against Batfish."""
    from pybatfish.client.session import Session
    from pybatfish.datamodel.flow import HeaderConstraints

    bf = Session(host=os.environ["BATFISH_HOST"])
    bf.set_network("netdevops-twin")
    bf.init_snapshot(str(SNAPSHOT_DIR), name="pr-candidate", overwrite=True)
    bf.load_questions()

    # 1. Verify zero incompatible BGP sessions across the entire fabric
    bgp_compat = bf.q.bgpSessionCompatibility().answer().frame()
    incompatible = bgp_compat[bgp_compat["Configured_Status"] != "UNIQUE_MATCH"]
    assert incompatible.empty, f"Incompatible BGP sessions found:\n{incompatible}"

    # 2. Verify UNTRUSTED-IN ACL permits HTTP:8080 to app-host (10.10.1.10)
    http_res = bf.q.testFilters(
        nodes="edge-fw",
        filters="UNTRUSTED-IN",
        headers=HeaderConstraints(
            srcIps="10.10.99.10",
            dstIps="10.10.1.10",
            ipProtocols=["TCP"],
            dstPorts="8080",
        ),
    ).answer().frame()
    assert (http_res["Action"] == "PERMIT").all(), f"Expected PERMIT for app HTTP:\n{http_res}"

    # 3. Verify UNTRUSTED-IN ACL denies Postgres:5432 and SSH:22 to DB tier
    for blocked_port in ("5432", "22"):
        blocked_res = bf.q.testFilters(
            nodes="edge-fw",
            filters="UNTRUSTED-IN",
            headers=HeaderConstraints(
                srcIps="10.10.99.10",
                dstIps="10.10.2.10",
                ipProtocols=["TCP"],
                dstPorts=blocked_port,
            ),
        ).answer().frame()
        assert (blocked_res["Action"] == "DENY").all(), (
            f"Security breach! Port {blocked_port} allowed from untrusted zone:\n{blocked_res}"
        )
