"""Stage 2 Verification: Live Digital Twin Assertions (BGP, Security, Chaos Failover)."""

from __future__ import annotations

import json
import subprocess
import time
import pytest

from scripts.chaos_failover import run_chaos_failover

ROUTERS = [
    "clab-netdevops-twin-spine1",
    "clab-netdevops-twin-spine2",
    "clab-netdevops-twin-leaf1",
    "clab-netdevops-twin-leaf2",
    "clab-netdevops-twin-edge-fw",
]

APP_HOST = "clab-netdevops-twin-app-host"
DB_HOST = "clab-netdevops-twin-db-host"
UNTRUSTED_HOST = "clab-netdevops-twin-untrusted-host"


def _docker_exec(container: str, cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "exec", container, *cmd],
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize("router", ROUTERS)
def test_all_bgp_neighbors_established(router: str):
    """Every configured eBGP neighbor in the digital twin must be Established."""
    deadline = time.monotonic() + 25.0
    last_states: dict[str, str] = {}

    while True:
        proc = _docker_exec(router, ["vtysh", "-c", "show bgp summary json"])
        assert proc.returncode == 0, f"vtysh failed on {router}: {proc.stderr}"

        data = json.loads(proc.stdout)
        peers = data["ipv4Unicast"]["peers"]
        assert peers, f"No BGP peers found on {router}"

        last_states = {ip: info["state"] for ip, info in peers.items()}
        if all(state == "Established" for state in last_states.values()):
            return
        if time.monotonic() >= deadline:
            break
        time.sleep(2.0)

    not_ready = {ip: st for ip, st in last_states.items() if st != "Established"}
    pytest.fail(f"{router} peers not Established after 25s: {not_ready}")


def test_allowed_service_reachability():
    """Verify legitimate paths: untrusted->app:8080 and app->db:5432."""
    ext_to_app = _docker_exec(UNTRUSTED_HOST, ["nc", "-z", "-w", "2", "10.10.1.10", "8080"])
    assert ext_to_app.returncode == 0, "Untrusted host could not reach app-host:8080"

    app_to_db = _docker_exec(APP_HOST, ["nc", "-z", "-w", "2", "10.10.2.10", "5432"])
    assert app_to_db.returncode == 0, "app-host could not reach db-host:5432"


def test_zero_trust_segmentation_blocks_lateral_movement():
    """Verify untrusted zone cannot reach DB tier or SSH anywhere in the fabric."""
    untrusted_to_db = _docker_exec(UNTRUSTED_HOST, ["nc", "-z", "-w", "2", "10.10.2.10", "5432"])
    assert untrusted_to_db.returncode != 0, (
        "SECURITY BREACH: untrusted-host reached db-host:5432!"
    )

    untrusted_to_ssh = _docker_exec(UNTRUSTED_HOST, ["nc", "-z", "-w", "2", "10.10.1.10", "22"])
    assert untrusted_to_ssh.returncode != 0, (
        "SECURITY BREACH: untrusted-host reached app-host:22!"
    )


def test_spine_failure_convergence():
    """Kill spine1 links mid-stream and verify automatic failover via spine2."""
    run_chaos_failover(max_allowed_loss_pct=20.0)
