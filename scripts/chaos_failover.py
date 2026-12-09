"""Chaos failover test: bring down spine1 link and measure BGP/BFD convergence."""

from __future__ import annotations

import subprocess
import time

APP_CONTAINER = "clab-netdevops-twin-app-host"
SPINE1_CONTAINER = "clab-netdevops-twin-spine1"
TARGET_IP = "10.10.2.10"


def _exec(container: str, cmd: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "exec", container, *cmd],
        capture_output=True,
        text=True,
        check=False,
    )


def run_chaos_failover(max_allowed_loss_pct: float = 20.0) -> None:
    # Verify baseline connectivity
    baseline = _exec(APP_CONTAINER, ["ping", "-c", "3", "-W", "1", TARGET_IP])
    if baseline.returncode != 0:
        raise RuntimeError(f"Baseline ping failed:\n{baseline.stdout}\n{baseline.stderr}")

    print("[CHAOS] Starting continuous 200ms ping stream from app-host -> db-host...")
    ping_proc = subprocess.Popen(
        [
            "docker",
            "exec",
            APP_CONTAINER,
            "ping",
            "-i",
            "0.2",
            "-c",
            "30",
            "-W",
            "1",
            TARGET_IP,
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    time.sleep(1.2)
    print("[CHAOS] Injecting failure: shutting down spine1:eth1 & spine1:eth2...")
    _exec(SPINE1_CONTAINER, ["ip", "link", "set", "eth1", "down"])
    _exec(SPINE1_CONTAINER, ["ip", "link", "set", "eth2", "down"])

    stdout, stderr = ping_proc.communicate(timeout=30)

    # Always restore spine1 interfaces regardless of test result
    print("[CHAOS] Restoring spine1:eth1 & spine1:eth2...")
    _exec(SPINE1_CONTAINER, ["ip", "link", "set", "eth1", "up"])
    _exec(SPINE1_CONTAINER, ["ip", "link", "set", "eth2", "up"])

    print(stdout)
    if ping_proc.returncode != 0 and "packet loss" not in stdout:
        raise RuntimeError(f"Chaos ping command failed: {stderr}")

    # Parse packet loss percentage from BusyBox/iputils ping summary
    loss_pct = 100.0
    for line in stdout.splitlines():
        if "packet loss" in line:
            for token in line.split(","):
                if "packet loss" in token:
                    loss_pct = float(token.strip().split("%")[0].split()[-1])

    print(f"[CHAOS] Measured packet loss during spine1 outage: {loss_pct:.1f}%")
    if loss_pct > max_allowed_loss_pct:
        raise AssertionError(
            f"Convergence too slow! Packet loss {loss_pct:.1f}% exceeded {max_allowed_loss_pct}%"
        )
    print("[CHAOS] PASS: Traffic converged cleanly via spine2.")


if __name__ == "__main__":
    run_chaos_failover()
