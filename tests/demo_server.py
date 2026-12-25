#!/usr/bin/env python3
"""Run PveMigrate against two fake Proxmox hosts for UI testing and demos.

Usage: python3 tests/demo_server.py --host 127.0.0.1 --port 3000

Source fake host: https://127.0.0.1:18001 (cluster, two nodes, password auth)
Target fake host: https://127.0.0.1:18002 (single node, API token auth)
Moves use the simulated native Proxmox remote_migrate API.
"""

from __future__ import annotations

import argparse
import json
import shutil
import signal
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tests.fake_pve import FakePve, make_self_signed_cert  # noqa: E402
from tests.test_migration import (  # noqa: E402
    GB, TOKEN_ID, TOKEN_SECRET, ct_guest, storages_for, vm_guest,
)


TARGET_ROOT_PASSWORD = "demo-target-root-pass"


def build_demo(sandbox: Path):
    docker_host = ct_guest(102, "docker-host", "pve1", status="running", maxdisk=12 * GB)
    docker_host["config"].update({
        "features": "keyctl=1,nesting=1",
        "mp0": "/mnt/data,mp=/data",
    })
    source_guests = [
        vm_guest(100, "web-01", "pve1", status="running", maxdisk=32 * GB),
        ct_guest(101, "postgres", "pve2", status="running", bridge="vmbr1", maxdisk=8 * GB),
        docker_host,
        vm_guest(105, "legacy-app", "pve1", status="stopped", maxdisk=16 * GB),
    ]
    target_guests = [vm_guest(105, "old-legacy", "pve3", status="stopped", maxdisk=16 * GB)]

    source = FakePve(
        "demo-source",
        sandbox / "source",
        nodes=[{"node": "pve1", "ip": "10.0.0.11"}, {"node": "pve2", "ip": "10.0.0.12"}],
        cluster={"enabled": True, "name": "prod-lab", "id": "cluster-prod-lab"},
        guests=source_guests,
        storages=storages_for(["pve1", "pve2"], backup_avail=80 * GB, disk_avail=200 * GB),
        networks={"pve1": ["vmbr0"], "pve2": ["vmbr0", "vmbr1"]},
        username="root@pam",
        password="demo-source-pass",
    )
    target = FakePve(
        "demo-target",
        sandbox / "target",
        nodes=[{"node": "pve3", "ip": "10.0.0.13"}],
        cluster={"enabled": False, "id": "cluster-single-demo"},
        guests=target_guests,
        storages=storages_for(["pve3"], backup_avail=60 * GB, disk_avail=180 * GB),
        networks={"pve3": ["vmbr0"]},
        username="root@pam",
        password=TARGET_ROOT_PASSWORD,
        tokens={TOKEN_ID: TOKEN_SECRET},
    )
    return source, target


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run PveMigrate with fake Proxmox hosts.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3000)
    parser.add_argument("--sandbox", default="/tmp/pvemigrate-demo")
    parser.add_argument("--source-port", type=int, default=18001)
    parser.add_argument("--target-port", type=int, default=18002)
    parser.add_argument("--info-file", default="/tmp/pvemigrate-demo-info.json")
    parser.add_argument(
        "--fail-next-migrate",
        default="",
        help="Optional Proxmox error text for the first simulated migration task (for testing error UI).",
    )
    args = parser.parse_args(argv)

    sandbox = Path(args.sandbox)
    if sandbox.exists():
        shutil.rmtree(sandbox)
    sandbox.mkdir(parents=True, exist_ok=True)
    cert, key = make_self_signed_cert(sandbox / "certs")
    source, target = build_demo(sandbox)
    if args.fail_next_migrate:
        source.fail_next_remote_migrate = args.fail_next_migrate

    source.start(cert, key, port=args.source_port)
    target.start(cert, key, port=args.target_port)

    info = {
        "app_url": f"http://127.0.0.1:{args.port}/",
        "source": {
            "url": source.base_url,
            "username": "root@pam",
            "password": "demo-source-pass",
            "auth": "password",
            "topology": "Cluster, 2 nodes",
        },
        "target": {
            "url": target.base_url,
            "token_id": TOKEN_ID,
            "token_secret": TOKEN_SECRET,
            "root_password": TARGET_ROOT_PASSWORD,
            "auth": "token",
            "topology": "Single node, 1 node",
        },
        "guests": [
            {"vmid": 100, "type": "qemu", "name": "web-01", "node": "pve1", "expected": "success with live migration; source kept stopped"},
            {"vmid": 101, "type": "lxc", "name": "postgres", "node": "pve2", "expected": "success with restart migration; vmbr1 mapped to target vmbr0"},
            {"vmid": 102, "type": "lxc", "name": "docker-host", "node": "pve1", "expected": "blocked until 'Temporarily remove settings that need root@pam' is on; then offline move with remove and restore steps"},
            {"vmid": 105, "type": "qemu", "name": "legacy-app", "node": "pve1", "expected": "VMID conflict with old-legacy; use 106"},
        ],
    }
    Path(args.info_file).write_text(json.dumps(info, indent=2), encoding="utf-8")

    app = subprocess.Popen(
        [sys.executable, "-m", "pvemigrate", "--host", args.host, "--port", str(args.port), "--no-browser"],
        cwd=str(ROOT),
    )

    def stop(signum=None, frame=None):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    print("PveMigrate demo is starting", flush=True)
    print(f"  App:          {info['app_url']}", flush=True)
    print(f"  Source fake:  {source.base_url}  (root@pam / demo-source-pass)", flush=True)
    print(f"  Target fake:  {target.base_url}  ({TOKEN_ID} / {TOKEN_SECRET}; root@pam restore password: {TARGET_ROOT_PASSWORD})", flush=True)
    print(f"  Info file:    {args.info_file}", flush=True)
    try:
        return app.wait()
    except KeyboardInterrupt:
        app.terminate()
        try:
            app.wait(timeout=5)
        except subprocess.TimeoutExpired:
            app.kill()
        return 0
    finally:
        source.stop()
        target.stop()


if __name__ == "__main__":
    raise SystemExit(main())
