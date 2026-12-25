"""Fake Proxmox VE HTTPS servers for tests and UI demos.

This is a test double, not a simulator of all of Proxmox. It implements only
the endpoints PveMigrate uses, including a small in-memory simulation of
native ``remote_migrate`` between fake instances.
"""

from __future__ import annotations

import copy
import hashlib
import json
import re
import secrets
import ssl
import subprocess
import threading
import time
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_FAKE_REGISTRY: list["FakePve"] = []
_FAKE_REGISTRY_LOCK = threading.Lock()


class FakeApiError(Exception):
    def __init__(self, message: str, status: int = 500) -> None:
        super().__init__(message)
        self.status = status


def _bridge_required(config: dict) -> set[str]:
    bridges: set[str] = set()
    for key, value in config.items():
        if not re.fullmatch(r"net\d+", str(key)) or not isinstance(value, str):
            continue
        for part in value.split(","):
            piece = part.strip()
            if piece.startswith("bridge="):
                bridges.add(piece.split("=", 1)[1].strip())
    return {b for b in bridges if b}


def _replace_bridge(value: str, target_bridge: str) -> str:
    parts = value.split(",")
    replaced = False
    for index, part in enumerate(parts):
        if part.strip().startswith("bridge="):
            parts[index] = f"bridge={target_bridge}"
            replaced = True
    if not replaced:
        parts.append(f"bridge={target_bridge}")
    return ",".join(parts)


def _cert_fingerprint(certfile: str) -> str:
    pem = Path(certfile).read_text(encoding="utf-8")
    der = ssl.PEM_cert_to_DER_cert(pem)
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def make_self_signed_cert(directory: str | Path) -> tuple[str, str]:
    folder = Path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    cert = folder / "fake-pve-cert.pem"
    key = folder / "fake-pve-key.pem"
    if not cert.exists() or not key.exists():
        subprocess.run(
            [
                "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-keyout", str(key), "-out", str(cert), "-days", "2",
                "-subj", "/CN=localhost",
            ],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    return str(cert), str(key)


class FakePve:
    def __init__(
        self,
        name: str,
        sandbox: str | Path,
        *,
        nodes: list[dict],
        cluster: dict | None = None,
        guests: list[dict] | None = None,
        storages: dict[str, list[dict]] | None = None,
        networks: dict[str, list[str]] | None = None,
        username: str = "root@pam",
        password: str = "secret",
        tokens: dict[str, str] | None = None,
        version: str = "8.3.2",
    ) -> None:
        self.name = name
        self.sandbox = Path(sandbox)
        self.sandbox.mkdir(parents=True, exist_ok=True)
        self.nodes = [dict(node) for node in nodes]
        self.cluster = (
            dict(cluster)
            if cluster is not None
            else {"enabled": True, "name": f"{name}-cluster", "id": f"cluster-{name}"}
        )
        self.guests = [copy.deepcopy(guest) for guest in (guests or [])]
        self.storages = {node: [dict(storage) for storage in items] for node, items in (storages or {}).items()}
        self.networks = {str(node): list(names) for node, names in (networks or {}).items()}
        for node in self.nodes:
            self.networks.setdefault(node["node"], ["vmbr0"])
        self.username = username
        self.password = password
        self.tokens = dict(tokens or {})
        self.version_info = {"version": version, "release": version.rsplit(".", 1)[0], "repoid": "fake"}
        self.tickets: dict[str, dict] = {}
        self.tasks: dict[str, dict] = {}
        self._task_seq = 0
        self.lock = threading.RLock()
        self.fail_next_start: str | None = None
        self.fail_next_shutdown: str | None = None
        self.fail_next_remote_migrate_immediate: str | None = None
        self.fail_next_remote_migrate: str | None = None
        self.fail_next_remote_migrate_exitstatus: str | None = None
        self.fail_next_config_update: str | None = None
        self.config_updates: list[dict] = []
        self.remote_migrate_delay: float = 0.0
        self.force_migrated_status: str | None = None
        self.remote_migrations: list[dict] = []
        self.fingerprint: str | None = None
        self.server = None
        self.thread = None
        self.port = None

    # -- paths and lookup --------------------------------------------------

    def _require_node(self, node: str) -> dict:
        match = next((item for item in self.nodes if item["node"] == node), None)
        if match is None:
            raise FakeApiError(f"node '{node}' does not exist")
        return match

    def _find_guest(self, vmid: int, node: str | None = None, gtype: str | None = None):
        for guest in self.guests:
            if int(guest["vmid"]) != int(vmid):
                continue
            if node is not None and guest["node"] != node:
                continue
            if gtype is not None and guest["type"] != gtype:
                continue
            return guest
        return None

    def _require_guest(self, node: str, gtype: str, vmid: int) -> dict:
        guest = self._find_guest(vmid, node=node, gtype=gtype)
        if guest is None:
            raise FakeApiError(f"{gtype} {vmid} does not exist on node '{node}'")
        return guest

    # -- auth --------------------------------------------------------------

    def issue_ticket(self, username: str, password: str) -> dict:
        if username != self.username or password != self.password:
            raise FakeApiError("authentication failure", 401)
        ticket = "PVE:" + secrets.token_urlsafe(24)
        csrf = secrets.token_urlsafe(18)
        with self.lock:
            self.tickets[ticket] = {"user": username, "csrf": csrf}
        return {"ticket": ticket, "CSRFPreventionToken": csrf, "username": username, "cap": {}}

    def check_auth(self, method: str, headers) -> bool:
        auth = headers.get("Authorization") or ""
        if auth.startswith("PVEAPIToken="):
            token = auth[len("PVEAPIToken="):]
            if "=" in token:
                token_id, secret = token.split("=", 1)
                with self.lock:
                    return self.tokens.get(token_id) == secret
            return False
        cookie = headers.get("Cookie") or ""
        ticket = None
        for part in cookie.split(";"):
            piece = part.strip()
            if piece.startswith("PVEAuthCookie="):
                ticket = piece[len("PVEAuthCookie="):]
                break
        if not ticket:
            return False
        with self.lock:
            info = self.tickets.get(ticket)
        if not info:
            return False
        if method.upper() in ("POST", "PUT", "DELETE"):
            return (headers.get("CSRFPreventionToken") or "") == info["csrf"]
        return True

    def auth_user(self, method: str, headers) -> str:
        """Return the user name for a valid request: root@pam for a ticket, else the token ID."""
        auth = headers.get("Authorization") or ""
        if auth.startswith("PVEAPIToken="):
            token = auth[len("PVEAPIToken="):]
            return token.split("=", 1)[0] if "=" in token else ""
        cookie = headers.get("Cookie") or ""
        for part in cookie.split(";"):
            piece = part.strip()
            if piece.startswith("PVEAuthCookie="):
                ticket = piece[len("PVEAuthCookie="):]
                with self.lock:
                    info = self.tickets.get(ticket)
                return str(info["user"]) if info else ""
        return ""

    # -- read endpoints ----------------------------------------------------

    def cluster_status(self) -> list:
        entries: list[dict] = []
        with self.lock:
            if self.cluster.get("enabled", True):
                entry = {
                    "type": "cluster",
                    "id": "cluster",
                    "name": self.cluster.get("name", f"{self.name}-cluster"),
                    "nodes": len(self.nodes),
                    "quorate": 1,
                }
                if self.cluster.get("id"):
                    entry["cluster-id"] = self.cluster["id"]
                entries.append(entry)
            for index, node in enumerate(self.nodes):
                entry = {
                    "type": "node",
                    "id": f"node/{node['node']}",
                    "name": node["node"],
                    "ip": node.get("ip", f"10.0.0.{index + 10}"),
                    "online": 1 if node.get("online", True) else 0,
                    "local": 1 if index == 0 else 0,
                    "nodeid": index + 1,
                }
                if not self.cluster.get("enabled", True) and self.cluster.get("id"):
                    entry["cluster-id"] = self.cluster["id"]
                entries.append(entry)
        return entries

    def nodes_list(self) -> list:
        with self.lock:
            return [
                {
                    "node": node["node"],
                    "status": "online" if node.get("online", True) else "offline",
                    "maxcpu": 8,
                    "maxmem": 32 * 1024**3,
                    "mem": 8 * 1024**3,
                    "cpu": 0.12,
                    "uptime": 100000,
                }
                for node in self.nodes
            ]

    def resources(self) -> list:
        with self.lock:
            result = []
            for guest in self.guests:
                item = {
                    "id": f"{guest['type']}/{guest['vmid']}",
                    "type": guest["type"],
                    "vmid": int(guest["vmid"]),
                    "name": guest.get("name", ""),
                    "node": guest["node"],
                    "status": guest.get("status", "stopped"),
                    "maxdisk": guest.get("maxdisk", 16 * 1024**3),
                    "maxmem": guest.get("maxmem", 2 * 1024**3),
                    "uptime": 5000 if guest.get("status") == "running" else 0,
                }
                if guest.get("template"):
                    item["template"] = 1
                if guest.get("lock"):
                    item["lock"] = guest["lock"]
                if guest.get("hastate"):
                    item["hastate"] = guest["hastate"]
                if guest.get("tags"):
                    item["tags"] = guest["tags"]
                result.append(item)
            return result

    def node_storage(self, node: str) -> list:
        with self.lock:
            return [copy.deepcopy(item) for item in self.storages.get(node, [])]

    def node_network(self, node: str) -> list:
        with self.lock:
            bridges = self.networks.get(node, [])
            return [
                {"iface": "lo", "type": "loopback", "active": 1},
                *[{"iface": name, "type": "bridge", "active": 1, "autostart": 1} for name in bridges],
            ]

    def certificate_info(self, node: str) -> list:
        self._require_node(node)
        if not self.fingerprint:
            raise FakeApiError("no certificate fingerprint available")
        return [
            {
                "filename": "pve-ssl.pem",
                "fingerprint": self.fingerprint,
                "subject": "/CN=Proxmox Virtual Environment",
                "issuer": "/CN=Proxmox Virtual Environment",
                "pem": "-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n",
            },
            {
                "filename": "pve-root-ca.pem",
                "fingerprint": "00:" * 31 + "00",
                "subject": "/CN=Proxmox Virtual Environment CA",
                "issuer": "/CN=Proxmox Virtual Environment CA",
            },
        ]

    def guest_config(self, node: str, gtype: str, vmid: int) -> dict:
        with self.lock:
            guest = self._require_guest(node, gtype, vmid)
            config = copy.deepcopy(guest.get("config", {}))
            if guest.get("lock"):
                config["lock"] = guest["lock"]
            return config

    def guest_status(self, node: str, gtype: str, vmid: int) -> dict:
        with self.lock:
            guest = self._require_guest(node, gtype, vmid)
            return {"status": guest.get("status", "stopped"), "vmid": int(vmid), "name": guest.get("name", "")}

    def guest_config_update(self, node: str, gtype: str, vmid: int, params: dict, auth_user: str = "") -> None:
        """Apply a config update and enforce the Proxmox root@pam-only checks."""
        with self.lock:
            self._require_node(node)
            guest = self._require_guest(node, gtype, vmid)
            if self.fail_next_config_update:
                message = self.fail_next_config_update
                self.fail_next_config_update = None
                raise FakeApiError(message, 500)
            config = guest.setdefault("config", {})
            values = {str(k): str(v) for k, v in params.items() if k != "delete"}
            delete_keys = [part.strip() for part in str(params.get("delete") or "").split(",") if part.strip()]
            touched = list(values) + delete_keys
            if auth_user != "root@pam":
                if gtype == "lxc":
                    if "features" in values or "features" in delete_keys:
                        feature_value = values.get("features", config.get("features", ""))
                        names = [p.split("=", 1)[0].strip() for p in str(feature_value).split(",") if p.strip()]
                        unprivileged = str(config.get("unprivileged") or "").strip().lower() in ("1", "true", "yes", "on")
                        if any(name != "nesting" or not unprivileged for name in names) or not names:
                            raise FakeApiError(
                                "Permission check failed (changing feature flags (except nesting) is only allowed for root@pam)",
                                403,
                            )
                    for key in touched:
                        current = str(values.get(key, config.get(key, "")))
                        if re.fullmatch(r"(?:mp|unused)\d+", key) and current.split(",", 1)[0].strip().startswith("/"):
                            raise FakeApiError(
                                "Permission check failed (mount point type bind is only allowed for root@pam)",
                                403,
                            )
                        if re.fullmatch(r"dev\d+", key):
                            raise FakeApiError(
                                "Permission check failed (configuring device passthrough is only allowed for root@pam)",
                                403,
                            )
                elif gtype == "qemu":
                    for key in touched:
                        current = str(values.get(key, config.get(key, "")))
                        if key in ("arch", "args"):
                            raise FakeApiError(f"only root can set '{key}' config", 403)
                        if re.fullmatch(r"hostpci\d+", key) and not re.search(r"(?:^|,)\s*mapping=", current):
                            raise FakeApiError("only root can set 'hostpci' config", 403)
                        if re.fullmatch(r"usb\d+", key) and not re.search(r"(?:^|,)\s*mapping=", current) and not re.fullmatch(r"(?:host=)?spice", current, re.I):
                            raise FakeApiError("only root can set 'usb' config", 403)
                        if re.fullmatch(r"serial\d+", key) and current != "socket":
                            raise FakeApiError("only root can set 'serial' config", 403)
                if "hookscript" in touched:
                    raise FakeApiError(
                        "Permission check failed (changing the hookscript is only allowed for root@pam)",
                        403,
                    )
            for key in delete_keys:
                config.pop(key, None)
            for key, value in values.items():
                config[key] = value
            self.config_updates.append(
                {
                    "node": node,
                    "gtype": gtype,
                    "vmid": int(vmid),
                    "values": dict(values),
                    "delete": list(delete_keys),
                    "auth_user": auth_user,
                }
            )

    def task_status(self, upid: str) -> dict:
        with self.lock:
            task = self.tasks.get(upid)
            if task is None:
                raise FakeApiError(f"task '{upid}' not found")
            result = {
                "status": task["status"],
                "type": task["type"],
                "node": task["node"],
                "upid": upid,
            }
            if task["status"] != "running":
                result["exitstatus"] = task["exitstatus"]
            return result

    def task_log(self, upid: str, query: dict) -> list:
        with self.lock:
            task = self.tasks.get(upid)
            if task is None:
                raise FakeApiError(f"task '{upid}' not found")
            start = int((query.get("start") or ["0"])[0] or 0)
            limit = int((query.get("limit") or ["50"])[0] or 50)
            lines = task["logs"][start:start + limit]
            return [{"n": start + index + 1, "t": line} for index, line in enumerate(lines)]

    # -- tasks -------------------------------------------------------------

    def _new_task(self, node: str, task_type: str, target_id: str) -> str:
        with self.lock:
            self._task_seq += 1
            start = int(time.time())
            upid = f"UPID:{node}:{1000 + self._task_seq:08X}:00000001:{start:08X}:{task_type}:{target_id}:root@pam:"
            self.tasks[upid] = {
                "node": node,
                "type": task_type,
                "status": "running",
                "exitstatus": "",
                "logs": [],
                "starttime": start,
            }
            return upid

    def _log(self, upid: str, line: str) -> None:
        with self.lock:
            if upid in self.tasks:
                self.tasks[upid]["logs"].append(line)

    def _finish(self, upid: str, exitstatus: str = "OK") -> None:
        with self.lock:
            if upid in self.tasks:
                self.tasks[upid]["status"] = "stopped"
                self.tasks[upid]["exitstatus"] = exitstatus

    def _spawn(self, target, *args) -> None:
        thread = threading.Thread(target=target, args=args, daemon=True)
        thread.start()

    # -- operations --------------------------------------------------------

    def _find_remote_target(self, host: str, port: int) -> "FakePve | None":
        with _FAKE_REGISTRY_LOCK:
            candidates = list(_FAKE_REGISTRY)
        for fake in candidates:
            if fake is self or fake.port != port or fake.server is None:
                continue
            loopback = host in ("127.0.0.1", "localhost", "::1")
            ips = {str(node.get("ip") or "") for node in fake.nodes}
            if loopback or host in ips:
                return fake
        return None

    @staticmethod
    def _parse_endpoint(value: str) -> dict:
        result: dict[str, str] = {}
        for part in str(value or "").split(","):
            if "=" not in part:
                continue
            key, val = part.split("=", 1)
            result[key.strip()] = val.strip()
        return result

    def remote_migrate(self, node: str, gtype: str, vmid: int, params: dict) -> str:
        self._require_node(node)
        with self.lock:
            guest = self._require_guest(node, gtype, vmid)
            guest_snapshot = copy.deepcopy(guest)
            immediate_error = self.fail_next_remote_migrate_immediate
            if immediate_error:
                self.fail_next_remote_migrate_immediate = None
                raise FakeApiError(immediate_error)
            if guest_snapshot.get("template"):
                raise FakeApiError("cannot migrate a template")
            if guest_snapshot.get("hastate"):
                raise FakeApiError(f"cannot remote-migrate {'VM' if gtype == 'qemu' else 'CT'} that is configured for HA")
            if guest_snapshot.get("lock"):
                raise FakeApiError(f"VM is locked ({guest_snapshot['lock']})")

        endpoint_raw = str(params.get("target-endpoint") or "")
        if not endpoint_raw:
            raise FakeApiError("missing target-endpoint")
        endpoint = self._parse_endpoint(endpoint_raw)
        token = endpoint.get("apitoken") or ""
        if not token.startswith("PVEAPIToken=") or "=" not in token[len("PVEAPIToken="):]:
            raise FakeApiError("parameter verification failed - apitoken: value does not look like an API token")
        token_id, token_secret = token[len("PVEAPIToken="):].split("=", 1)
        host = endpoint.get("host") or ""
        try:
            port = int(endpoint.get("port") or 8006)
        except ValueError as exc:
            raise FakeApiError("parameter verification failed - port: not a number") from exc
        fingerprint = endpoint.get("fingerprint") or ""
        if not host:
            raise FakeApiError("parameter verification failed - host: missing")

        target = self._find_remote_target(host, port)
        if target is None:
            raise FakeApiError(
                f"Establishing API connection with remote at '{host}'\nConnection refused"
            )
        if target.tokens.get(token_id) != token_secret:
            raise FakeApiError("authentication failure - failed to authenticate to remote host")
        if fingerprint and fingerprint.upper() != (target.fingerprint or "").upper():
            raise FakeApiError(f"fingerprint '{fingerprint}' not verified, abort!")

        target_node = next(
            (n["node"] for n in target.nodes if n.get("ip") == host),
            None,
        ) or next(
            (n["node"] for n in target.nodes if n.get("online", True)),
            target.nodes[0]["node"],
        )
        try:
            target_vmid = int(params.get("target-vmid") or vmid)
        except (TypeError, ValueError) as exc:
            raise FakeApiError("parameter verification failed - target-vmid: not a number") from exc
        with target.lock:
            existing = target._find_guest(target_vmid)
            if existing is not None:
                raise FakeApiError(
                    f"{'VM' if gtype == 'qemu' else 'CT'} {target_vmid} already exists on node '{target_node}'"
                )
            target_storage = str(params.get("target-storage") or "")
            if not target_storage or target_storage == "1":
                raise FakeApiError("parameter verification failed - target-storage: storage mapping required")
            storage_id = target_storage.split(",", 1)[0]
            if ":" in storage_id:
                storage_id = storage_id.split(":", 1)[1]
            storage_cfg = next(
                (s for s in target.storages.get(target_node, []) if s.get("storage") == storage_id),
                None,
            )
            if storage_cfg is None:
                raise FakeApiError(f"storage '{storage_id}' does not exist on node '{target_node}'")
            required_content = "images" if gtype == "qemu" else "rootdir"
            if required_content not in str(storage_cfg.get("content", "")):
                raise FakeApiError(
                    f"storage '{storage_id}' does not support content type '{required_content}'"
                )
            if not storage_cfg.get("active", 1) or storage_cfg.get("enabled", 1) == 0:
                raise FakeApiError(f"storage '{storage_id}' is not active on node '{target_node}'")
            target_bridge = str(params.get("target-bridge") or "")
            if not target_bridge or target_bridge == "1":
                raise FakeApiError("parameter verification failed - target-bridge: bridge required")
            bridge_id = target_bridge.split(",", 1)[0]
            if ":" in bridge_id:
                bridge_id = bridge_id.split(":", 1)[1]
            if bridge_id not in target.networks.get(target_node, []):
                raise FakeApiError(f"bridge '{bridge_id}' does not exist on node '{target_node}'")

        online = str(params.get("online", "0")).strip().lower() in ("1", "true")
        restart = str(params.get("restart", "0")).strip().lower() in ("1", "true")
        delete = str(params.get("delete", "0")).strip().lower() in ("1", "true")
        was_running = guest_snapshot.get("status") == "running"
        if gtype == "qemu" and was_running and not online:
            raise FakeApiError("can't migrate running VM without --online")
        if gtype == "lxc" and was_running and not online and not restart:
            raise FakeApiError("can't migrate running container without --online or --restart")
        target_runs = (gtype == "qemu" and online and was_running) or (
            gtype == "lxc" and (restart or online) and was_running
        )

        record = {
            "node": node,
            "gtype": gtype,
            "vmid": int(vmid),
            "params": dict(params),
            "target": target.name,
            "target_node": target_node,
            "target_vmid": target_vmid,
            "target_storage": storage_id,
            "target_bridge": bridge_id,
            "online": online,
            "restart": restart,
            "delete": delete,
        }
        with self.lock:
            self.remote_migrations.append(record)

        upid = self._new_task(node, "qmigrate" if gtype == "qemu" else "vzmigrate", str(vmid))
        self._spawn(
            self._run_remote_migrate,
            upid, node, gtype, vmid, target, target_node, target_vmid,
            bridge_id, storage_id, online, restart, delete, target_runs, host,
        )
        return upid

    def _run_remote_migrate(
        self,
        upid: str,
        node: str,
        gtype: str,
        vmid: int,
        target: "FakePve",
        target_node: str,
        target_vmid: int,
        target_bridge: str,
        storage_id: str,
        online: bool,
        restart: bool,
        delete: bool,
        target_runs: bool,
        host: str,
    ) -> None:
        kind = "qemu" if gtype == "qemu" else "lxc"
        try:
            self._log(upid, f"INFO: Establishing API connection with remote at '{host}'")
            self._log(
                upid,
                f"INFO: start remote migration of {kind} {vmid} to node '{target_node}' "
                f"(target VMID {target_vmid})",
            )
            time.sleep(0.1 + max(0.0, self.remote_migrate_delay))
            with self.lock:
                failure = self.fail_next_remote_migrate
                if failure:
                    self.fail_next_remote_migrate = None
                    exitstatus = self.fail_next_remote_migrate_exitstatus or failure
                    self.fail_next_remote_migrate_exitstatus = None
                    self._log(upid, f"ERROR: {failure}")
                    if exitstatus != failure:
                        self._log(upid, f"ERROR: migration aborted (duration 00:00:01): {failure}")
                        self._log(upid, f"TASK ERROR: {exitstatus}")
                    else:
                        self._log(upid, f"TASK ERROR: {failure}")
                    self._finish(upid, exitstatus)
                    return
            if gtype == "qemu" and online:
                self._log(upid, "INFO: live migration - guest stays running during memory copy")
            elif gtype == "lxc" and restart:
                self._log(upid, "INFO: restart migration - container stops on source and starts on target")
            if delete:
                self._log(upid, "INFO: delete flag is set - source guest and disks are removed after a successful copy")
            self._log(upid, f"INFO: copying disks to storage '{storage_id}' on node '{target_node}'")
            time.sleep(0.15)
            self._log(upid, f"INFO: copying disk 'scsi0' for {kind} {vmid}")
            time.sleep(0.1)
            with self.lock, target.lock:
                source_guest = self._find_guest(vmid, node=node, gtype=gtype)
                if source_guest is None:
                    message = f"{kind} {vmid} does not exist on node '{node}'"
                    self._log(upid, f"TASK ERROR: {message}")
                    self._finish(upid, message)
                    return
                if target._find_guest(target_vmid) is not None:
                    message = f"VM {target_vmid} already exists on node '{target_node}'"
                    self._log(upid, f"TASK ERROR: {message}")
                    self._finish(upid, message)
                    return
                new_guest = copy.deepcopy(source_guest)
                new_guest["vmid"] = int(target_vmid)
                new_guest["node"] = target_node
                config = new_guest.get("config", {})
                for key, value in list(config.items()):
                    if re.fullmatch(r"net\d+", str(key)) and isinstance(value, str):
                        config[key] = _replace_bridge(value, target_bridge)
                new_guest["status"] = "running" if target_runs else "stopped"
                if target.force_migrated_status:
                    new_guest["status"] = target.force_migrated_status
                target.guests.append(new_guest)
                if delete:
                    self.guests.remove(source_guest)
                    self._log(upid, f"INFO: removed source {kind} {vmid} and its disks")
                elif source_guest.get("status") == "running" and (online or restart):
                    source_guest["status"] = "stopped"
                    self._log(upid, f"INFO: source {kind} {vmid} is kept stopped")
                else:
                    self._log(upid, f"INFO: source {kind} {vmid} is kept stopped")
            self._log(
                upid,
                f"INFO: {kind} {vmid} is {'running' if target_runs else 'stopped'} on target node '{target_node}' "
                f"as VMID {target_vmid}",
            )
            self._log(upid, f"INFO: Finished remote migration of {kind} {vmid}")
            self._finish(upid, "OK")
        except Exception as exc:  # pragma: no cover - defensive test double
            self._log(upid, f"TASK ERROR: {exc}")
            self._finish(upid, str(exc))

    def guest_action(self, node: str, gtype: str, vmid: int, action: str) -> str:
        self._require_node(node)
        self._require_guest(node, gtype, vmid)
        task_type = {
            "start": "qmstart" if gtype == "qemu" else "vzstart",
            "shutdown": "qmshutdown" if gtype == "qemu" else "vzshutdown",
            "stop": "qmstop" if gtype == "qemu" else "vzstop",
        }[action]
        upid = self._new_task(node, task_type, str(vmid))
        self._spawn(self._run_guest_action, upid, node, gtype, vmid, action)
        return upid

    def _run_guest_action(self, upid: str, node: str, gtype: str, vmid: int, action: str) -> None:
        try:
            if action == "shutdown":
                self._log(upid, "INFO: waiting for guest to shut down")
                time.sleep(0.12)
                with self.lock:
                    if self.fail_next_shutdown:
                        message = self.fail_next_shutdown
                        self.fail_next_shutdown = None
                        self._log(upid, f"ERROR: {message}")
                        self._log(upid, f"TASK ERROR: {message}")
                        self._finish(upid, message)
                        return
                    guest = self._find_guest(vmid, node=node, gtype=gtype)
                    if guest is None:
                        self._finish(upid, f"guest {vmid} does not exist")
                        return
                    guest["status"] = "stopped"
                self._log(upid, "INFO: guest stopped")
                self._finish(upid, "OK")
                return
            if action == "stop":
                with self.lock:
                    guest = self._find_guest(vmid, node=node, gtype=gtype)
                    if guest:
                        guest["status"] = "stopped"
                self._finish(upid, "OK")
                return
            self._log(upid, f"INFO: starting guest {vmid}")
            time.sleep(0.1)
            with self.lock:
                if self.fail_next_start:
                    message = self.fail_next_start
                    self.fail_next_start = None
                    self._log(upid, f"ERROR: {message}")
                    self._log(upid, f"TASK ERROR: {message}")
                    self._finish(upid, message)
                    return
                guest = self._find_guest(vmid, node=node, gtype=gtype)
                if guest is None:
                    self._log(upid, f"TASK ERROR: guest {vmid} does not exist")
                    self._finish(upid, f"guest {vmid} does not exist")
                    return
                missing = sorted(_bridge_required(guest.get("config", {})) - set(self.networks.get(node, [])))
                if missing:
                    message = f"bridge '{missing[0]}' does not exist"
                    self._log(upid, f"TASK ERROR: {message}")
                    self._finish(upid, message)
                    return
                guest["status"] = "running"
            self._log(upid, "INFO: guest started")
            self._finish(upid, "OK")
        except Exception as exc:  # pragma: no cover - defensive test double
            self._log(upid, f"TASK ERROR: {exc}")
            self._finish(upid, str(exc))

    # -- routing -----------------------------------------------------------

    def handle_api(self, method: str, segs: list[str], query: dict, params: dict, auth_user: str = ""):
        if method == "GET":
            if segs == ["version"]:
                return dict(self.version_info)
            if segs == ["cluster", "status"]:
                return self.cluster_status()
            if segs == ["nodes"]:
                return self.nodes_list()
            if segs == ["cluster", "resources"]:
                return self.resources()
            if len(segs) >= 2 and segs[0] == "nodes":
                node = segs[1]
                self._require_node(node)
                if segs[2:] == ["storage"]:
                    return self.node_storage(node)
                if segs[2:] == ["network"]:
                    return self.node_network(node)
                if segs[2:] == ["certificates", "info"]:
                    return self.certificate_info(node)
                if len(segs) == 5 and segs[2] in ("qemu", "lxc") and segs[4] == "config":
                    return self.guest_config(node, segs[2], int(segs[3]))
                if len(segs) == 6 and segs[2] in ("qemu", "lxc") and segs[4] == "status" and segs[5] == "current":
                    return self.guest_status(node, segs[2], int(segs[3]))
                if len(segs) == 5 and segs[2] == "tasks" and segs[4] == "status":
                    return self.task_status(segs[3])
                if len(segs) == 5 and segs[2] == "tasks" and segs[4] == "log":
                    return self.task_log(segs[3], query)
        elif method == "POST":
            if len(segs) == 6 and segs[0] == "nodes" and segs[2] in ("qemu", "lxc") and segs[4] == "status" and segs[5] in ("start", "shutdown", "stop"):
                return self.guest_action(segs[1], segs[2], int(segs[3]), segs[5])
            if len(segs) == 5 and segs[0] == "nodes" and segs[2] in ("qemu", "lxc") and segs[4] == "remote_migrate":
                return self.remote_migrate(segs[1], segs[2], int(segs[3]), params)
        elif method == "PUT":
            if len(segs) == 5 and segs[0] == "nodes" and segs[2] in ("qemu", "lxc") and segs[4] == "config":
                self.guest_config_update(segs[1], segs[2], int(segs[3]), params, auth_user)
                return None
        raise FakeApiError("not found", 404)

    # -- HTTPS server ------------------------------------------------------

    def start(self, certfile: str, keyfile: str, port: int = 0) -> "FakePve":
        fake = self
        self.fingerprint = _cert_fingerprint(certfile)

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def _send(self, status: int, payload: dict) -> None:
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                try:
                    self.wfile.write(body)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def _ok(self, data=None) -> None:
                self._send(200, {"data": data})

            def _err(self, message: str, status: int = 500) -> None:
                self._send(status, {"data": None, "message": message})

            def _dispatch(self, method: str) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                raw_segs = [part for part in parsed.path.split("/") if part]
                segs = [urllib.parse.unquote(part) for part in raw_segs]
                if segs[:2] != ["api2", "json"]:
                    self._err("not found", 404)
                    return
                segs = segs[2:]
                query = urllib.parse.parse_qs(parsed.query)
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                params = {
                    key: values[-1]
                    for key, values in urllib.parse.parse_qs(body.decode("utf-8"), keep_blank_values=True).items()
                } if body else {}
                if method == "POST" and segs == ["access", "ticket"]:
                    try:
                        self._ok(fake.issue_ticket(params.get("username", ""), params.get("password", "")))
                    except FakeApiError as exc:
                        self._err(str(exc), exc.status)
                    return
                if not fake.check_auth(method, self.headers):
                    self._err("authentication failure", 401)
                    return
                try:
                    data = fake.handle_api(method, segs, query, params, fake.auth_user(method, self.headers))
                    self._ok(data)
                except FakeApiError as exc:
                    self._err(str(exc), exc.status)
                except Exception as exc:
                    traceback.print_exc()
                    self._err(str(exc), 500)

            def do_GET(self):
                self._dispatch("GET")

            def do_POST(self):
                self._dispatch("POST")

            def do_PUT(self):
                self._dispatch("PUT")

            def do_DELETE(self):
                self._dispatch("DELETE")

        class Server(ThreadingHTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self.server = Server(("127.0.0.1", port), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile, keyfile)
        self.server.socket = context.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        self.thread.start()
        with _FAKE_REGISTRY_LOCK:
            _FAKE_REGISTRY.append(self)
        return self

    @property
    def base_url(self) -> str:
        return f"https://127.0.0.1:{self.port}"

    def stop(self) -> None:
        with _FAKE_REGISTRY_LOCK:
            if self in _FAKE_REGISTRY:
                _FAKE_REGISTRY.remove(self)
        if self.server is not None:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
        if self.thread is not None:
            self.thread.join(timeout=2)
            self.thread = None

