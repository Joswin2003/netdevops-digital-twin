"""Render FRR, iptables, and Batfish snapshot configs from YAML intent."""

from __future__ import annotations

import ipaddress
import shutil
from pathlib import Path
import yaml
from jinja2 import Environment, FileSystemLoader

ROOT_DIR = Path(__file__).resolve().parent.parent
INTENT_DIR = ROOT_DIR / "inventory" / "intent"
TEMPLATES_DIR = ROOT_DIR / "templates"
RENDERED_DIR = ROOT_DIR / "rendered"
BATFISH_CONFIGS_DIR = ROOT_DIR / "batfish_snapshot" / "configs"


def _ip_addr(cidr: str) -> str:
    return str(ipaddress.ip_interface(cidr).ip)


def _ip_mask(cidr: str) -> str:
    return str(ipaddress.ip_interface(cidr).netmask)


def _acl_addr(cidr: str) -> str:
    net = ipaddress.ip_network(cidr, strict=False)
    if net.prefixlen == 32:
        return f"host {net.network_address}"
    if net.prefixlen == 0:
        return "any"
    return f"{net.network_address} {net.hostmask}"


def build_jinja_env() -> Environment:
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["ip_addr"] = _ip_addr
    env.filters["ip_mask"] = _ip_mask
    env.filters["acl_addr"] = _acl_addr
    return env


def load_intent() -> tuple[dict, dict]:
    with (INTENT_DIR / "network.yaml").open("r", encoding="utf-8") as f:
        network_intent = yaml.safe_load(f)
    with (INTENT_DIR / "security.yaml").open("r", encoding="utf-8") as f:
        security_intent = yaml.safe_load(f)
    return network_intent, security_intent


def render_all() -> None:
    network_intent, security_intent = load_intent()
    env = build_jinja_env()

    frr_tmpl = env.get_template("frr.conf.j2")
    fw_tmpl = env.get_template("firewall.sh.j2")
    bf_tmpl = env.get_template("batfish_ios.cfg.j2")

    BATFISH_CONFIGS_DIR.mkdir(parents=True, exist_ok=True)

    fabric = network_intent["fabric"]
    firewall_rules = security_intent["firewall_rules"]

    for hostname, node_cfg in network_intent["nodes"].items():
        node_dir = RENDERED_DIR / hostname
        node_dir.mkdir(parents=True, exist_ok=True)

        # 1. Render live FRRouting configuration
        frr_conf = frr_tmpl.render(
            hostname=hostname,
            fabric=fabric,
            node=node_cfg,
        )
        (node_dir / "frr.conf").write_text(frr_conf, encoding="utf-8", newline="\n")
        shutil.copy2(TEMPLATES_DIR / "daemons", node_dir / "daemons")

        # 2. Render edge-fw iptables script
        if hostname == "edge-fw":
            fw_script = fw_tmpl.render(firewall_rules=firewall_rules)
            fw_path = node_dir / "firewall.sh"
            fw_path.write_text(fw_script, encoding="utf-8", newline="\n")

        # 3. Render Batfish formal analysis configuration
        bf_conf = bf_tmpl.render(
            hostname=hostname,
            node=node_cfg,
            firewall_rules=firewall_rules,
        )
        (BATFISH_CONFIGS_DIR / f"{hostname}.cfg").write_text(
            bf_conf, encoding="utf-8", newline="\n"
        )

    print(
        f"Rendered configs for {len(network_intent['nodes'])} nodes "
        f"into '{RENDERED_DIR}' and '{BATFISH_CONFIGS_DIR}'."
    )


if __name__ == "__main__":
    render_all()
