"""Deploy rendered FRR and firewall configurations to Containerlab nodes via Nornir."""

from __future__ import annotations

import subprocess
from pathlib import Path
from nornir import InitNornir
from nornir.core.task import Result, Task

ROOT_DIR = Path(__file__).resolve().parent.parent
RENDERED_DIR = ROOT_DIR / "rendered"


def _docker_cp_and_exec(container: str, local_file: Path, remote_path: str) -> str:
    content = local_file.read_text(encoding="utf-8")
    # Stream in-place instead of `docker cp` because Containerlab bind-mounts these target files.
    subprocess.run(
        ["docker", "exec", "-i", container, "sh", "-c", f"cat > '{remote_path}'"],
        input=content,
        check=True,
        capture_output=True,
        text=True,
    )
    return f"Copied {local_file.name} -> {container}:{remote_path}"


def deploy_node(task: Task) -> Result:
    node_name = task.host.name
    container = task.host.hostname
    node_dir = RENDERED_DIR / node_name
    logs: list[str] = []

    logs.append(_docker_cp_and_exec(container, node_dir / "frr.conf", "/etc/frr/frr.conf"))

    # Reload FRR configuration idempotently inside the running container
    reload_proc = subprocess.run(
        [
            "docker",
            "exec",
            container,
            "sh",
            "-c",
            "if [ -x /usr/lib/frr/frr-reload.py ]; then "
            "/usr/lib/frr/frr-reload.py --reload /etc/frr/frr.conf; "
            "else vtysh -f /etc/frr/frr.conf; fi",
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    if reload_proc.stdout.strip():
        logs.append(reload_proc.stdout.strip())

    # Apply firewall rules if this node is the edge firewall
    if task.host.data.get("role") == "edge":
        fw_local = node_dir / "firewall.sh"
        logs.append(_docker_cp_and_exec(container, fw_local, "/usr/local/bin/firewall.sh"))
        subprocess.run(
            ["docker", "exec", container, "sh", "/usr/local/bin/firewall.sh"],
            check=True,
            capture_output=True,
            text=True,
        )
        logs.append("Applied edge-fw iptables ruleset.")

    return Result(host=task.host, result="\n".join(logs), changed=True)


def main() -> None:
    nr = InitNornir(config_file=str(ROOT_DIR / "inventory" / "config.yaml"))
    agg_result = nr.run(task=deploy_node)

    failed = False
    for host, multi_res in agg_result.items():
        if multi_res.failed:
            failed = True
            print(f"[FAIL] {host}: {multi_res[0].exception}")
        else:
            print(f"[OK]   {host}: {multi_res[0].result}")

    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
