"""Localhost web dashboard for the NetDevOps Digital Twin CI/CD pipeline."""

from __future__ import annotations

import argparse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import sys
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse
import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from scripts.render_configs import BATFISH_CONFIGS_DIR, RENDERED_DIR, load_intent, render_all

STATIC_DIR = Path(__file__).resolve().parent / "static"
GITHUB_REPO = "Joswin2003/netdevops-digital-twin"
_GITHUB_CACHE: dict[str, object] = {"expires": 0.0, "data": None}


def _evaluate_static_checks(network_intent: dict, security_intent: dict) -> list[dict]:
    """Run offline security-invariant and BGP-symmetry checks and return structured results."""
    results: list[dict] = []

    invariants = security_intent["security_invariants"]
    forbidden_ports = set(invariants["forbidden_public_ports"])
    untrusted_nets = [ipaddress.ip_network(c) for c in invariants["untrusted_cidrs"]]
    explicit_untrusted = [u for u in untrusted_nets if u.prefixlen > 0]
    has_default_untrusted = any(u.prefixlen == 0 for u in untrusted_nets)
    trusted_zones = [
        ipaddress.ip_network(c)
        for name, c in security_intent.get("zones", {}).items()
        if name != "untrusted"
    ]
    protected_nets = [ipaddress.ip_network(c) for c in invariants["protected_cidrs"]]

    sec_violations: list[str] = []
    for rule in security_intent["firewall_rules"]:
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
            sec_violations.append(
                f"{rule['id']}: untrusted {src_net} -> port/proto {dst_port or rule['protocol']}"
            )
        if any(dst_net.overlaps(p) for p in protected_nets):
            sec_violations.append(
                f"{rule['id']}: untrusted {src_net} -> protected {dst_net}"
            )

    results.append(
        {
            "name": "Zero-Trust Forbidden Port & Protected Tier Gate",
            "passed": not sec_violations,
            "details": "All ACCEPT rules respect forbidden_public_ports & protected_cidrs"
            if not sec_violations
            else "; ".join(sec_violations),
        }
    )

    nodes = network_intent["nodes"]
    bgp_issues: list[str] = []
    peering_count = 0
    for node_name, node_cfg in nodes.items():
        local_asn = node_cfg["asn"]
        for ifname, iface in node_cfg["interfaces"].items():
            if "peer_node" not in iface:
                continue
            peering_count += 1
            peer_name = iface["peer_node"]
            if peer_name not in nodes:
                bgp_issues.append(f"{node_name}:{ifname} -> unknown {peer_name}")
                continue
            local_ip = str(ipaddress.ip_interface(iface["ip"]).ip)
            matching = [
                p
                for p in nodes[peer_name]["interfaces"].values()
                if p.get("peer_node") == node_name
                and str(ipaddress.ip_interface(p["ip"]).ip) == iface["peer_ip"]
            ]
            if not matching:
                bgp_issues.append(f"Asymmetric peering {node_name}:{ifname} -> {peer_name}")
            elif matching[0]["peer_ip"] != local_ip or matching[0]["peer_asn"] != local_asn:
                bgp_issues.append(f"ASN/IP mismatch {node_name}:{ifname} <-> {peer_name}")

    results.append(
        {
            "name": "eBGP Peering Symmetry & ASN Consistency",
            "passed": not bgp_issues,
            "details": f"{peering_count // 2} bidirectional eBGP links verified"
            if not bgp_issues
            else "; ".join(bgp_issues),
        }
    )
    return results


def _collect_rendered_files(network_intent: dict) -> dict[str, dict[str, str]]:
    """Ensure configs are rendered and return file contents grouped by node."""
    if not RENDERED_DIR.exists() or not BATFISH_CONFIGS_DIR.exists():
        render_all()

    rendered: dict[str, dict[str, str]] = {}
    for hostname in network_intent["nodes"]:
        node_files: dict[str, str] = {}
        node_dir = RENDERED_DIR / hostname
        for fname in ("frr.conf", "firewall.sh", "daemons"):
            fpath = node_dir / fname
            if fpath.exists():
                node_files[fname] = fpath.read_text(encoding="utf-8")
        bf_file = BATFISH_CONFIGS_DIR / f"{hostname}.cfg"
        if bf_file.exists():
            node_files[f"batfish/{hostname}.cfg"] = bf_file.read_text(encoding="utf-8")
        rendered[hostname] = node_files
    return rendered


def _load_topology_meta() -> dict:
    """Load Containerlab topology metadata for host containers and links."""
    clab_path = ROOT_DIR / "topology" / "twin.clab.yml"
    with clab_path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def _simulate_packet(
    security_intent: dict, src_ip: str, dst_ip: str, protocol: str, dst_port: int | None
) -> dict:
    """Evaluate a packet tuple against firewall_rules in order."""
    src_addr = ipaddress.ip_address(src_ip)
    dst_addr = ipaddress.ip_address(dst_ip)
    proto = protocol.lower()

    for idx, rule in enumerate(security_intent["firewall_rules"], start=1):
        src_net = ipaddress.ip_network(rule["src_cidr"], strict=False)
        dst_net = ipaddress.ip_network(rule["dst_cidr"], strict=False)
        if src_addr not in src_net or dst_addr not in dst_net:
            continue
        rule_proto = rule["protocol"].lower()
        if rule_proto != "all" and rule_proto != proto:
            continue
        rule_port = rule.get("dst_port")
        if rule_port is not None and int(rule_port) != dst_port:
            continue
        return {
            "action": rule["action"],
            "matched_rule": rule["id"],
            "rule_index": idx,
            "description": rule["description"],
        }

    # Internal east-west fallback from firewall.sh.j2, otherwise default DROP
    app_net = ipaddress.ip_network("10.10.1.0/24")
    db_net = ipaddress.ip_network("10.10.2.0/24")
    if (src_addr in app_net and dst_addr in db_net) or (
        src_addr in db_net and dst_addr in app_net
    ):
        return {
            "action": "ACCEPT",
            "matched_rule": "EAST-WEST-INTERNAL",
            "rule_index": len(security_intent["firewall_rules"]) + 1,
            "description": "Default internal east-west app <-> db rule in firewall.sh",
        }

    return {
        "action": "DROP",
        "matched_rule": "DEFAULT-POLICY-DROP",
        "rule_index": None,
        "description": "iptables FORWARD default policy DROP",
    }


def _fetch_github_json(path: str) -> object:
    """Fetch JSON from GitHub REST API with a short timeout."""
    req = urllib.request.Request(
        f"https://api.github.com/repos/{GITHUB_REPO}{path}",
        headers={
            "User-Agent": "netdevops-digital-twin-dashboard",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=8) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _get_github_status() -> dict:
    """Return cached or fresh GitHub Actions workflow runs and PRs."""
    now = time.time()
    if _GITHUB_CACHE["data"] is not None and now < float(_GITHUB_CACHE["expires"]):
        return _GITHUB_CACHE["data"]  # type: ignore[return-value]

    try:
        runs_payload = _fetch_github_json("/actions/runs?per_page=6")
        prs_payload = _fetch_github_json("/pulls?state=all&per_page=5")
        runs = [
            {
                "id": r["id"],
                "name": r["name"],
                "event": r["event"],
                "branch": r["head_branch"],
                "status": r["status"],
                "conclusion": r["conclusion"],
                "html_url": r["html_url"],
                "created_at": r["created_at"],
                "commit": r["head_sha"][:7],
            }
            for r in runs_payload.get("workflow_runs", [])  # type: ignore[union-attr]
        ]
        prs = [
            {
                "number": p["number"],
                "title": p["title"],
                "state": p["state"],
                "branch": p["head"]["ref"],
                "html_url": p["html_url"],
            }
            for p in prs_payload  # type: ignore[assignment]
        ]
        data = {
            "repo": GITHUB_REPO,
            "repo_url": f"https://github.com/{GITHUB_REPO}",
            "online": True,
            "runs": runs,
            "pulls": prs,
        }
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        data = {
            "repo": GITHUB_REPO,
            "repo_url": f"https://github.com/{GITHUB_REPO}",
            "online": False,
            "error": str(exc),
            "runs": [],
            "pulls": [],
        }

    _GITHUB_CACHE["data"] = data
    _GITHUB_CACHE["expires"] = now + 15.0
    return data


class DashboardHandler(BaseHTTPRequestHandler):
    """HTTP request handler serving static UI and NetDevOps JSON APIs."""

    def log_message(self, format: str, *args: object) -> None:
        return

    def _send_json(self, payload: object, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, html_path: Path) -> None:
        content = html_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            self._send_html(STATIC_DIR / "index.html")
            return
        if parsed.path == "/api/overview":
            network_intent, security_intent = load_intent()
            self._send_json(
                {
                    "network": network_intent,
                    "security": security_intent,
                    "clab": _load_topology_meta(),
                    "static_checks": _evaluate_static_checks(network_intent, security_intent),
                    "rendered": _collect_rendered_files(network_intent),
                }
            )
            return
        if parsed.path == "/api/github":
            self._send_json(_get_github_status())
            return
        self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            self._send_json({"error": "Invalid JSON"}, status=HTTPStatus.BAD_REQUEST)
            return

        if parsed.path == "/api/render":
            render_all()
            network_intent, _ = load_intent()
            self._send_json(
                {
                    "status": "ok",
                    "rendered": _collect_rendered_files(network_intent),
                }
            )
            return

        if parsed.path == "/api/simulate":
            _, security_intent = load_intent()
            try:
                dst_port_raw = body.get("dst_port")
                dst_port = int(dst_port_raw) if dst_port_raw not in (None, "") else None
                res = _simulate_packet(
                    security_intent,
                    src_ip=str(body["src_ip"]).strip(),
                    dst_ip=str(body["dst_ip"]).strip(),
                    protocol=str(body.get("protocol", "tcp")).strip(),
                    dst_port=dst_port,
                )
            except (KeyError, ValueError) as exc:
                self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                return
            self._send_json(res)
            return

        self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run NetDevOps Digital Twin Dashboard")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args()

    render_all()
    server = ThreadingHTTPServer((args.host, args.port), DashboardHandler)
    print(f"NetDevOps Digital Twin Dashboard running at http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
