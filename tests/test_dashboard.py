"""Tests for the localhost NetDevOps Digital Twin dashboard backend."""

from __future__ import annotations

from dashboard.server import _collect_rendered_files, _evaluate_static_checks, _simulate_packet
from scripts.render_configs import load_intent


def test_static_checks_pass_on_current_intent():
    network_intent, security_intent = load_intent()
    checks = _evaluate_static_checks(network_intent, security_intent)
    assert len(checks) == 2
    assert all(check["passed"] for check in checks), checks


def test_packet_simulator_enforces_zero_trust():
    _, security_intent = load_intent()

    allowed = _simulate_packet(security_intent, "10.10.99.10", "10.10.1.10", "tcp", 8080)
    assert allowed["action"] == "ACCEPT"
    assert allowed["matched_rule"] == "ALLOW-UNTRUSTED-TO-APP-HTTP"

    blocked_db = _simulate_packet(security_intent, "10.10.99.10", "10.10.2.10", "tcp", 5432)
    assert blocked_db["action"] == "DROP"

    blocked_ssh = _simulate_packet(security_intent, "10.10.99.10", "10.10.1.10", "tcp", 22)
    assert blocked_ssh["action"] == "DROP"

    app_to_db = _simulate_packet(security_intent, "10.10.1.10", "10.10.2.10", "tcp", 5432)
    assert app_to_db["action"] == "ACCEPT"


def test_collect_rendered_files_returns_all_routers():
    network_intent, _ = load_intent()
    rendered = _collect_rendered_files(network_intent)
    assert set(rendered.keys()) == {"spine1", "spine2", "leaf1", "leaf2", "edge-fw"}
    assert "firewall.sh" in rendered["edge-fw"]
