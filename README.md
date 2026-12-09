# NetDevOps CI/CD Pipeline with Pre-Deployment Digital Twin Validation

[![NetDevOps Digital Twin CI](https://github.com/Joswin2003/netdevops-digital-twin/actions/workflows/network-ci.yml/badge.svg)](https://github.com/Joswin2003/netdevops-digital-twin/actions/workflows/network-ci.yml)

A GitOps network engineering and security automation pipeline where **every routing and firewall change is mathematically verified and tested inside an ephemeral virtual fabric before deployment**.

---

## Architecture

```text
  [inventory/intent/*.yaml] ──▶ [Pull Request]
                                       │
         ┌─────────────────────────────┴─────────────────────────────┐
         ▼                                                           ▼
[Stage 1: Static & Formal Gate]                        [Stage 2: Live Digital Twin]
 • Jinja2 renders FRR + iptables                       • Containerlab boots 8-node fabric
 • Batfish checks BGP & ACL math                       • Nornir pushes candidate configs
 • Blocks forbidden port exposure                      • pytest checks BGP, Zero-Trust ACLs
                                                       • Chaos test kills spine1 mid-stream
```

### Digital Twin Topology (`topology/twin.clab.yml`)

| Node | Role | ASN | Connected Subnets |
| :--- | :--- | :--- | :--- |
| `spine1` / `spine2` | Spine Fabric (FRRouting) | `65000` | `/31` eBGP + BFD links to Leaves & Edge |
| `leaf1` | App Leaf (FRRouting) | `65001` | `10.10.1.0/24` (`app-host:8080`) |
| `leaf2` | DB Leaf (FRRouting) | `65002` | `10.10.2.0/24` (`db-host:5432`) |
| `edge-fw` | Edge Firewall (FRR + `iptables`) | `65100` | `10.10.99.0/24` (`untrusted-host`) |

---

## Security Invariants & Failure Modes Tested

| Test Case | What It Verifies | Expected Outcome |
| :--- | :--- | :--- |
| **Static Policy Gate** | No `ACCEPT` rule exposes ports `22, 5432, 179, 3306, 6379` from untrusted CIDRs | PR blocked if violated |
| **Batfish `bgpSessionCompatibility`** | All eBGP `/31` peering parameters match across Spines, Leaves, and Edge | 0 incompatible sessions |
| **Batfish `testFilters`** | `UNTRUSTED-IN` permits `TCP/8080` to App tier and denies `TCP/5432` & `22` to DB tier | Formal `PERMIT`/`DENY` match |
| **Live BGP + BFD State** | Every router establishes eBGP + sub-second BFD with both spines | All peers `Established` |
| **Zero-Trust Enforcement** | `untrusted-host` reaches `app-host:8080` but is dropped before `db-host:5432` or `:22` | Zero lateral movement |
| **Spine Failure Chaos Test** | Drops `spine1` links mid-ping stream (`app-host` → `db-host`) | Auto-converges via `spine2` (<20% loss) |

---

## Quickstart

### Option A: Zero-Setup CI via GitHub Actions (Recommended on Windows)
1. Initialize a Git repo in this directory and push to GitHub.
2. Open a Pull Request modifying `inventory/intent/security.yaml` or `inventory/intent/network.yaml`.
3. Watch `.github/workflows/network-ci.yml` automatically run **Batfish**, spin up **Containerlab**, deploy via **Nornir**, and execute **pytest + Chaos Failover**.

### Option B: Run Locally (Linux or Windows WSL2 + Docker)
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# 1. Render configs from YAML intent
python scripts/render_configs.py

# 2. Run offline static & policy checks (add BATFISH_HOST=localhost if Batfish Docker is running)
PYTHONPATH=. pytest -v tests/test_batfish.py

# 3. Deploy the Containerlab digital twin
sudo containerlab deploy -t topology/twin.clab.yml
python scripts/deploy_nornir.py

# 4. Run live BGP, segmentation, and chaos failover tests
PYTHONPATH=. pytest -v tests/test_live_twin.py

# 5. Clean up
sudo containerlab destroy -t topology/twin.clab.yml --cleanup
```

### Option C: Localhost Web Dashboard (Windows / Mac / Linux)
Visualize the 8-node topology, simulate Zero-Trust firewall rules, inspect rendered FRR/`iptables` configs, and monitor live GitHub Actions PR gates in your browser:
```bash
python dashboard/server.py --port 8000
# Open http://localhost:8000
```

---

## Portfolio Demo Idea (90-Second Video)
Record two back-to-back Pull Requests to showcase this pipeline:
1. **Bad PR:** Add an `ACCEPT` rule in `inventory/intent/security.yaml` allowing `10.10.99.0/24` to `10.10.2.10:5432` → **Stage 1 immediately blocks the merge**.
2. **Good PR:** Add a safe rule or adjust BGP timers in `inventory/intent/network.yaml` → **Batfish + Containerlab + Chaos Failover all pass green**.
