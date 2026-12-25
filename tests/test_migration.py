"""Backend tests for PveMigrate native Proxmox remote migration."""

from __future__ import annotations

import copy
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pvemigrate.errors import PveMigrateError  # noqa: E402
from pvemigrate.migration import (  # noqa: E402
    JobManager,
    normalize_url,
    preflight,
    probe_side,
    validate_side_config,
)
from tests.fake_pve import FakePve, make_self_signed_cert  # noqa: E402

GB = 1024**3
TOKEN_ID = "root@pam!pve-migrate"
TOKEN_SECRET = "11111111-2222-3333-4444-555555555555"


def backup_storage(avail=80 * GB, **overrides):
    data = {
        "storage": "local",
        "type": "dir",
        "content": "backup,iso,vztmpl",
        "active": 1,
        "enabled": 1,
        "total": 100 * GB,
        "used": 100 * GB - avail,
        "avail": avail,
        "shared": 0,
    }
    data.update(overrides)
    return data


def disk_storage(avail=200 * GB, **overrides):
    data = {
        "storage": "local-lvm",
        "type": "lvmthin",
        "content": "images,rootdir",
        "active": 1,
        "enabled": 1,
        "total": 250 * GB,
        "used": 250 * GB - avail,
        "avail": avail,
        "shared": 0,
    }
    data.update(overrides)
    return data


def storages_for(nodes, *, backup_avail=80 * GB, disk_avail=200 * GB, extra=None):
    result = {}
    for node in nodes:
        result[node] = [backup_storage(backup_avail), disk_storage(disk_avail)]
        if extra:
            result[node].extend(copy.deepcopy(extra))
    return result


def vm_guest(vmid, name, node, *, status="running", bridge="vmbr0", maxdisk=32 * GB, **extra):
    guest = {
        "vmid": vmid,
        "name": name,
        "type": "qemu",
        "node": node,
        "status": status,
        "config": {
            "net0": f"virtio=AA:BB:CC:DD:EE:{vmid % 100:02X},bridge={bridge},firewall=1",
            "cores": 2,
            "memory": 2048,
        },
        "maxdisk": maxdisk,
        "maxmem": 4 * GB,
    }
    guest.update(extra)
    return guest


def ct_guest(vmid, name, node, *, status="running", bridge="vmbr0", maxdisk=8 * GB, **extra):
    guest = {
        "vmid": vmid,
        "name": name,
        "type": "lxc",
        "node": node,
        "status": status,
        "config": {
            "net0": f"name=eth0,bridge={bridge},ip=dhcp",
            "hostname": name,
            "unprivileged": 1,
        },
        "maxdisk": maxdisk,
        "maxmem": 1 * GB,
    }
    guest.update(extra)
    return guest


class MigrationTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.cert, self.key = make_self_signed_cert(self.root / "certs")
        self.servers: list[FakePve] = []

    def tearDown(self):
        for server in self.servers:
            server.stop()
        self.tmp.cleanup()

    def start_servers(self, *fakes: FakePve):
        for fake in fakes:
            fake.start(self.cert, self.key)
            self.servers.append(fake)

    def cfg(self, fake: FakePve, *, mode="password", **overrides):
        data = {
            "url": fake.base_url,
            "auth_type": mode,
            "username": "root@pam",
            "password": "source-pass" if mode == "password" else "",
            "token_id": TOKEN_ID if mode == "token" else "",
            "token_secret": TOKEN_SECRET if mode == "token" else "",
            "verify_tls": False,
            "migrate_host": "",
        }
        data.update(overrides)
        return data

    def request(self, source_cfg, target_cfg, *, vmid=100, gtype="qemu", target_node="pve3", **overrides):
        data = {
            "source": source_cfg,
            "target": target_cfg,
            "guest": {"vmid": vmid, "type": gtype},
            "target_node": target_node,
            "target_vmid": vmid,
            "target_storage": "",
            "target_bridge": "",
            "start_after": True,
            "delete_source": False,
        }
        data.update(overrides)
        return data

    def default_source(self, *, guests=None, networks=None, nodes=None, cluster=None, name="source", **kwargs):
        nodes = nodes or [{"node": "pve1", "ip": "10.0.0.11"}, {"node": "pve2", "ip": "10.0.0.12"}]
        node_names = [node["node"] for node in nodes]
        default_guests = [
            vm_guest(100, "web-01", node_names[0]),
            ct_guest(101, "postgres", node_names[0]),
            vm_guest(105, "legacy-app", node_names[0], status="stopped", maxdisk=16 * GB),
        ]
        return FakePve(
            name,
            self.root / name,
            nodes=nodes,
            cluster=cluster or {"enabled": True, "name": "prod-cluster", "id": "cluster-prod"},
            guests=guests if guests is not None else default_guests,
            storages=storages_for(node_names, backup_avail=80 * GB, disk_avail=200 * GB),
            networks=networks or {node: ["vmbr0"] for node in node_names},
            username="root@pam",
            password="source-pass",
            **kwargs,
        )

    def default_target(self, *, guests=None, networks=None, nodes=None, cluster=None, name="target", storages=None, **kwargs):
        nodes = nodes or [{"node": "pve3", "ip": "10.0.0.13"}]
        node_names = [node["node"] for node in nodes]
        if guests is None:
            guests = [vm_guest(105, "old-legacy", node_names[0], status="stopped", maxdisk=16 * GB)]
        return FakePve(
            name,
            self.root / name,
            nodes=nodes,
            cluster=cluster or {"enabled": False, "id": "cluster-target-standalone"},
            guests=guests,
            storages=storages or storages_for(node_names, backup_avail=60 * GB, disk_avail=180 * GB),
            networks=networks or {node: ["vmbr0"] for node in node_names},
            tokens={TOKEN_ID: TOKEN_SECRET},
            **kwargs,
        )

    def wait_job(self, manager: JobManager, job_id: str, timeout: float = 20.0) -> dict:
        deadline = time.time() + timeout
        snapshot = None
        while time.time() < deadline:
            snapshot = manager.get(job_id)
            if snapshot["status"] != "running":
                return snapshot
            time.sleep(0.08)
        self.fail(f"job did not finish in {timeout}s: {json.dumps(snapshot, indent=2) if snapshot else 'no snapshot'}")


def _codes(items):
    return [item["code"] for item in items]


class ConnectionAndPreflightTests(MigrationTestBase):
    def test_probe_cluster_and_single_topology_with_password_and_token(self):
        source = self.default_source()
        target = self.default_target()
        source.tokens = {TOKEN_ID: TOKEN_SECRET}
        self.start_servers(source, target)

        src_probe = probe_side(self.cfg(source))
        self.assertEqual(src_probe["topology"], "cluster")
        self.assertEqual(src_probe["node_count"], 2)
        self.assertEqual(src_probe["guest_count"], 3)
        self.assertEqual(src_probe["version"], "8.3.2")

        src_token_probe = probe_side(self.cfg(source, mode="token"))
        self.assertEqual(src_token_probe["node_count"], 2)

        tgt_probe = probe_side(self.cfg(target, mode="token"))
        self.assertEqual(tgt_probe["topology"], "single")
        self.assertEqual(tgt_probe["node_count"], 1)
        self.assertEqual([g["vmid"] for g in tgt_probe["guests"]], [105])

    def test_probe_reports_bad_password_and_bad_token(self):
        source = self.default_source()
        self.start_servers(source)
        with self.assertRaises(PveMigrateError) as caught:
            probe_side(self.cfg(source, password="wrong"))
        self.assertEqual(caught.exception.code, "auth_failed")
        self.assertEqual(caught.exception.title, "Sign-in failed")
        with self.assertRaises(PveMigrateError) as caught:
            probe_side(self.cfg(source, mode="token", token_secret="bad-secret"))
        self.assertEqual(caught.exception.code, "auth_failed")

    def test_config_validation_has_no_ssh_or_backup_fields(self):
        self.assertEqual(normalize_url("192.168.1.10"), "https://192.168.1.10:8006")
        self.assertEqual(normalize_url("https://pve.lab:8443/"), "https://pve.lab:8443")
        with self.assertRaises(PveMigrateError):
            normalize_url("http://pve.lab:8006")
        with self.assertRaises(PveMigrateError):
            normalize_url("https://user:pass@pve.lab:8006")

        with self.assertRaises(PveMigrateError) as caught:
            validate_side_config({"url": "pve.lab", "auth_type": "token", "token_id": "bad", "token_secret": "x"})
        self.assertEqual(caught.exception.code, "invalid_token")
        # Commas and equals signs would break the remote migration endpoint string.
        for token_id, token_secret in (
            ("root@pam!bad,host=evil", "x"),
            (TOKEN_ID, "secret,host=evil"),
            (TOKEN_ID, "secret=evil"),
        ):
            with self.assertRaises(PveMigrateError) as caught:
                validate_side_config({"url": "pve.lab", "auth_type": "token", "token_id": token_id, "token_secret": token_secret})
            self.assertEqual(caught.exception.code, "invalid_token")
        with self.assertRaises(PveMigrateError) as caught:
            validate_side_config({"url": "pve.lab", "auth_type": "password", "username": "root@pam", "password": ""})
        self.assertEqual(caught.exception.code, "missing_credentials")
        with self.assertRaises(PveMigrateError) as caught:
            validate_side_config({
                "url": "pve.lab", "auth_type": "password", "username": "root@pam", "password": "x",
                "migrate_host": "pve3,host=evil",
            })
        self.assertEqual(caught.exception.code, "invalid_migrate_host")

        # Old SSH fields are ignored, not validated. A target password is a
        # valid client config; preflight rejects it for remote migration.
        cfg = validate_side_config({
            "url": "pve.lab", "auth_type": "password", "username": "root@pam", "password": "x",
            "ssh_host": "-oProxyCommand=bad", "ssh_port": "0", "ssh_key": "/no/such/key",
            "migrate_host": "[10.0.0.13]",
        })
        self.assertEqual(cfg["migrate_host"], "10.0.0.13")
        self.assertNotIn("ssh_host", cfg)

    def test_preflight_cluster_to_single_happy_path_uses_native_endpoint(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        plan = preflight(self.request(self.cfg(source), self.cfg(target, mode="token")))
        self.assertTrue(plan["ok"], plan["errors"])
        self.assertEqual(plan["errors"], [])
        self.assertEqual(plan["warnings"], [])
        self.assertNotIn("can_overwrite", plan)
        self.assertEqual(plan["source"]["topology"], "cluster")
        self.assertEqual(plan["target"]["topology"], "single")
        self.assertEqual(plan["source"]["node"], "pve1")
        self.assertEqual(plan["source"]["version"], "8.3.2")
        self.assertEqual(plan["target"]["version"], "8.3.2")
        self.assertEqual(plan["effective"], {
            "target_node": "pve3",
            "target_vmid": 100,
            "target_storage": "local-lvm",
            "target_bridge": "vmbr0",
            "start_after": True,
            "delete_source": False,
            "remove_root_only": False,
        })
        self.assertEqual(plan["root_only"], [])
        self.assertEqual(plan["guest"]["bridges"], ["vmbr0"])
        self.assertEqual(plan["guest"]["nic_count"], 1)
        self.assertIsNone(plan["target_conflict"])
        self.assertIsNone(plan["suggested_vmid"])
        self.assertEqual([s["storage"] for s in plan["target"]["disk_storages"]], ["local-lvm"])
        self.assertEqual(plan["target"]["bridges"], ["vmbr0"])
        endpoint = plan["target"]["endpoint"]
        self.assertEqual(endpoint, {
            "host": "10.0.0.13",
            "port": target.port,
            "fingerprint": target.fingerprint,
        })
        codes = _codes(plan["notices"])
        self.assertIn("source_live", codes)
        self.assertIn("source_kept", codes)

    def test_preflight_all_four_topologies(self):
        # Single -> cluster.
        single_src = FakePve(
            "single-src", self.root / "single-src",
            nodes=[{"node": "pve20", "ip": "10.0.0.20"}],
            cluster={"enabled": False, "id": "cluster-single-src"},
            guests=[ct_guest(201, "cache", "pve20")],
            storages=storages_for(["pve20"]),
            networks={"pve20": ["vmbr0"]},
            username="root@pam", password="source-pass",
        )
        cluster_tgt = FakePve(
            "cluster-tgt", self.root / "cluster-tgt",
            nodes=[{"node": "pve30", "ip": "10.0.0.30"}, {"node": "pve31", "ip": "10.0.0.31"}],
            cluster={"enabled": True, "name": "stage-cluster", "id": "cluster-stage"},
            guests=[],
            storages=storages_for(["pve30", "pve31"]),
            networks={"pve30": ["vmbr0"], "pve31": ["vmbr0"]},
            tokens={TOKEN_ID: TOKEN_SECRET},
        )
        self.start_servers(single_src, cluster_tgt)
        plan = preflight(self.request(
            self.cfg(single_src), self.cfg(cluster_tgt, mode="token"),
            vmid=201, gtype="lxc", target_node="pve31",
        ))
        self.assertTrue(plan["ok"], plan["errors"])
        self.assertEqual(plan["source"]["topology"], "single")
        self.assertEqual(plan["target"]["topology"], "cluster")
        self.assertEqual(plan["effective"]["target_node"], "pve31")
        self.assertEqual(plan["target"]["endpoint"]["host"], "10.0.0.31")

        # Cluster -> different cluster.
        src_a = self.default_source(
            name="cluster-a",
            nodes=[{"node": "pve-a1", "ip": "10.0.1.1"}, {"node": "pve-a2", "ip": "10.0.1.2"}],
            cluster={"enabled": True, "name": "cluster-a", "id": "cluster-a"},
        )
        tgt_b = self.default_target(
            name="cluster-b",
            nodes=[{"node": "pve-b1", "ip": "10.0.2.1"}, {"node": "pve-b2", "ip": "10.0.2.2"}],
            cluster={"enabled": True, "name": "cluster-b", "id": "cluster-b"},
            guests=[],
        )
        self.start_servers(src_a, tgt_b)
        plan_cc = preflight(self.request(
            self.cfg(src_a), self.cfg(tgt_b, mode="token"), target_node="pve-b2",
        ))
        self.assertTrue(plan_cc["ok"], plan_cc["errors"])
        self.assertEqual(plan_cc["source"]["topology"], "cluster")
        self.assertEqual(plan_cc["target"]["topology"], "cluster")
        self.assertEqual(plan_cc["effective"]["target_node"], "pve-b2")
        self.assertEqual(plan_cc["target"]["endpoint"]["host"], "10.0.2.2")

    def test_preflight_blocks_same_cluster_and_two_urls_to_same_cluster(self):
        source = self.default_source()
        clone = FakePve(
            "source-clone", self.root / "source-clone",
            nodes=[{"node": "pve1", "ip": "10.0.0.11"}, {"node": "pve2", "ip": "10.0.0.12"}],
            cluster={"enabled": True, "name": "prod-cluster-alias", "id": "cluster-prod"},
            guests=[vm_guest(100, "web-01", "pve1")],
            storages=storages_for(["pve1", "pve2"]),
            tokens={TOKEN_ID: TOKEN_SECRET},
        )
        self.start_servers(source, clone)

        plan = preflight(self.request(self.cfg(source), self.cfg(source), target_node="pve2"))
        self.assertFalse(plan["ok"])
        self.assertIn("same_cluster", _codes(plan["errors"]))

        plan_alias = preflight(self.request(self.cfg(source), self.cfg(clone, mode="token"), target_node="pve2"))
        self.assertFalse(plan_alias["ok"])
        self.assertIn("same_cluster", _codes(plan_alias["errors"]))

    def test_preflight_requires_target_api_token(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        password_target = self.cfg(target, mode="password", password="secret")
        plan = preflight(self.request(self.cfg(source), password_target))
        self.assertFalse(plan["ok"])
        self.assertIn("target_token_required", _codes(plan["errors"]))

        manager = JobManager()
        with self.assertRaises(PveMigrateError) as caught:
            manager.create(self.request(self.cfg(source), password_target))
        self.assertEqual(caught.exception.code, "target_token_required")
        self.assertEqual(caught.exception.status, 409)

    def test_preflight_raises_for_missing_or_wrong_type_guest_and_template(self):
        source = self.default_source(
            guests=[
                vm_guest(100, "web-01", "pve1"),
                ct_guest(101, "postgres", "pve1"),
                vm_guest(150, "tpl", "pve1", template=1),
            ]
        )
        target = self.default_target()
        self.start_servers(source, target)
        s, t = self.cfg(source), self.cfg(target, mode="token")
        with self.assertRaises(PveMigrateError) as caught:
            preflight(self.request(s, t, vmid=999))
        self.assertEqual(caught.exception.code, "guest_not_found")
        with self.assertRaises(PveMigrateError) as caught:
            preflight(self.request(s, t, vmid=101, gtype="qemu"))
        self.assertEqual(caught.exception.code, "guest_type_mismatch")
        with self.assertRaises(PveMigrateError) as caught:
            preflight(self.request(s, t, vmid=150))
        self.assertEqual(caught.exception.code, "guest_template")

    def test_preflight_blocks_ha_and_locked_guest(self):
        source = self.default_source(
            guests=[
                vm_guest(100, "web-01", "pve1"),
                ct_guest(101, "postgres", "pve1"),
                vm_guest(105, "legacy-app", "pve1", status="stopped"),
                vm_guest(130, "ha-app", "pve1", hastate="started"),
                vm_guest(140, "locked-app", "pve1", status="stopped", lock="backup"),
            ]
        )
        target = self.default_target()
        self.start_servers(source, target)
        s, t = self.cfg(source), self.cfg(target, mode="token")
        ha_plan = preflight(self.request(s, t, vmid=130))
        self.assertFalse(ha_plan["ok"])
        self.assertIn("ha_managed", _codes(ha_plan["errors"]))
        locked_plan = preflight(self.request(s, t, vmid=140))
        self.assertFalse(locked_plan["ok"])
        self.assertIn("guest_locked", _codes(locked_plan["errors"]))

    def test_preflight_target_conflict_cannot_be_overwritten(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        s, t = self.cfg(source), self.cfg(target, mode="token")

        plan = preflight(self.request(s, t, vmid=105, overwrite=True))
        self.assertFalse(plan["ok"])
        self.assertIn("target_vmid_exists", _codes(plan["errors"]))
        self.assertIsNotNone(plan["target_conflict"])
        self.assertEqual(plan["target_conflict"]["name"], "old-legacy")
        self.assertEqual(plan["suggested_vmid"], 106)

        plan_new = preflight(self.request(s, t, vmid=105, target_vmid=106))
        self.assertTrue(plan_new["ok"], plan_new["errors"])
        self.assertEqual(plan_new["effective"]["target_vmid"], 106)

        bad_vmid = preflight(self.request(s, t, vmid=100, target_vmid="abc"))
        self.assertFalse(bad_vmid["ok"])
        self.assertIn("invalid_vmid", _codes(bad_vmid["errors"]))

    def test_preflight_target_disk_storage_rules_and_space_warning(self):
        source = self.default_source()

        # Backup-only target storage is not enough for native migration.
        tgt_no_disk = self.default_target(
            name="tgt-nodisk",
            storages={"pve3": [backup_storage(60 * GB)]},
        )
        # Inactive disk storage is not selectable and cannot be chosen.
        tgt_inactive = self.default_target(
            name="tgt-inactive",
            storages={"pve3": [disk_storage(180 * GB, active=0), backup_storage(60 * GB)]},
        )
        # Small free space gives a warning, not an error.
        tgt_small = self.default_target(
            name="tgt-small",
            storages={"pve3": [disk_storage(10 * GB), backup_storage(60 * GB, active=0)]},
        )
        # Inactive backup storage is fine: remote migration does not use backups.
        tgt_ok = self.default_target(
            name="tgt-ok",
            storages={"pve3": [disk_storage(180 * GB), backup_storage(60 * GB, active=0)]},
        )
        self.start_servers(source, tgt_no_disk, tgt_inactive, tgt_small, tgt_ok)
        s = self.cfg(source)

        plan = preflight(self.request(s, self.cfg(tgt_no_disk, mode="token")))
        self.assertFalse(plan["ok"])
        self.assertIn("no_target_disk_storage", _codes(plan["errors"]))

        plan = preflight(self.request(s, self.cfg(tgt_inactive, mode="token")))
        self.assertFalse(plan["ok"])
        self.assertIn("no_target_disk_storage", _codes(plan["errors"]))
        plan = preflight(self.request(s, self.cfg(tgt_inactive, mode="token"), target_storage="local-lvm"))
        self.assertIn("storage_inactive", _codes(plan["errors"]))

        plan = preflight(self.request(s, self.cfg(tgt_ok, mode="token"), target_storage="local"))
        self.assertFalse(plan["ok"])
        self.assertIn("storage_unavailable", _codes(plan["errors"]))

        plan = preflight(self.request(s, self.cfg(tgt_small, mode="token")))
        self.assertTrue(plan["ok"], plan["errors"])
        self.assertIn("space_target_disk", _codes(plan["warnings"]))

        plan = preflight(self.request(s, self.cfg(tgt_ok, mode="token")))
        self.assertTrue(plan["ok"], plan["errors"])
        self.assertEqual([o["storage"] for o in plan["target"]["disk_storages"]], ["local-lvm"])

    def test_preflight_bridge_mapping_warning_and_errors(self):
        source = self.default_source(
            guests=[
                vm_guest(100, "web-01", "pve1"),
                ct_guest(101, "postgres", "pve1", bridge="vmbr1"),
                ct_guest(102, "multi-net", "pve1", config={
                    "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
                    "net1": "name=eth1,bridge=vmbr1,ip=dhcp",
                }),
            ]
        )
        target = self.default_target(networks={"pve3": ["vmbr0"]})
        target_empty = self.default_target(name="tgt-empty-net", networks={"pve3": []})
        self.start_servers(source, target, target_empty)
        s, t = self.cfg(source), self.cfg(target, mode="token")

        plan = preflight(self.request(s, t, vmid=101, gtype="lxc"))
        self.assertTrue(plan["ok"], plan["errors"])
        self.assertEqual(plan["effective"]["target_bridge"], "vmbr0")
        self.assertIn("bridge_changed", _codes(plan["warnings"]))
        warning = plan["warnings"][0]["message"]
        self.assertIn("'vmbr1'", warning)
        self.assertIn("'vmbr0'", warning)

        plan_multi = preflight(self.request(s, t, vmid=102, gtype="lxc"))
        self.assertTrue(plan_multi["ok"], plan_multi["errors"])
        self.assertIn("multiple_bridges", _codes(plan_multi["warnings"]))
        self.assertEqual(plan_multi["guest"]["bridges"], ["vmbr0", "vmbr1"])

        plan_bad = preflight(self.request(s, t, target_bridge="vmbr9"))
        self.assertFalse(plan_bad["ok"])
        self.assertIn("bridge_unavailable", _codes(plan_bad["errors"]))

        plan_none = preflight(self.request(s, self.cfg(target_empty, mode="token")))
        self.assertFalse(plan_none["ok"])
        self.assertIn("no_target_bridges", _codes(plan_none["errors"]))

    def test_preflight_version_gates_and_live_warning(self):
        source = self.default_source()
        old_target = self.default_target(name="tgt-old", version="7.2.9")
        old_source = self.default_source(name="src-old", version="7.2.9")
        new_source = self.default_source(name="src-93", version="9.3.0")
        source_824 = self.default_source(name="src-824", version="8.2.4")
        target_832 = self.default_target()
        self.start_servers(source, old_target, old_source, new_source, source_824, target_832)

        plan = preflight(self.request(self.cfg(source), self.cfg(old_target, mode="token")))
        self.assertFalse(plan["ok"])
        self.assertIn("version_too_old", _codes(plan["errors"]))

        plan = preflight(self.request(self.cfg(old_source), self.cfg(target_832, mode="token")))
        self.assertFalse(plan["ok"])
        self.assertIn("version_too_old", _codes(plan["errors"]))

        plan = preflight(self.request(self.cfg(new_source), self.cfg(target_832, mode="token")))
        self.assertFalse(plan["ok"])
        self.assertIn("target_too_old_for_source", _codes(plan["errors"]))

        live = preflight(self.request(self.cfg(source_824), self.cfg(target_832, mode="token")))
        self.assertTrue(live["ok"], live["errors"])
        self.assertIn("live_api_version", _codes(live["warnings"]))
        cold = preflight(self.request(
            self.cfg(source_824), self.cfg(target_832, mode="token"), start_after=False,
        ))
        self.assertTrue(cold["ok"], cold["errors"])
        self.assertNotIn("live_api_version", _codes(cold["warnings"]))
        stopped = preflight(self.request(
            self.cfg(source_824), self.cfg(target_832, mode="token"), vmid=105, target_vmid=106,
        ))
        self.assertTrue(stopped["ok"], stopped["errors"])
        self.assertNotIn("live_api_version", _codes(stopped["warnings"]))

    def test_preflight_endpoint_host_override_fallback_and_errors(self):
        source = self.default_source()
        target = self.default_target()
        cluster_target = self.default_target(
            name="tgt-cluster",
            nodes=[{"node": "pve30", "ip": "10.0.0.30"}, {"node": "pve31", "ip": ""}],
            cluster={"enabled": True, "name": "tgt-cluster", "id": "cluster-tgt"},
            guests=[],
        )
        self.start_servers(source, target, cluster_target)
        s = self.cfg(source)

        plan = preflight(self.request(s, self.cfg(target, mode="token", migrate_host="127.0.0.1")))
        self.assertTrue(plan["ok"], plan["errors"])
        self.assertEqual(plan["target"]["endpoint"]["host"], "127.0.0.1")
        self.assertEqual(plan["target"]["endpoint"]["port"], target.port)

        # Single-node target with no node IP falls back to the URL host.
        target_no_ip = self.default_target(name="tgt-noip", nodes=[{"node": "pve41", "ip": ""}], guests=[], networks={"pve41": ["vmbr0"]})
        self.start_servers(target_no_ip)
        plan = preflight(self.request(s, self.cfg(target_no_ip, mode="token"), target_node="pve41"))
        self.assertTrue(plan["ok"], plan["errors"])
        self.assertEqual(plan["target"]["endpoint"]["host"], "127.0.0.1")

        # Multi-node target with an empty node IP and no override cannot resolve.
        plan = preflight(self.request(s, self.cfg(cluster_target, mode="token"), target_node="pve31"))
        self.assertFalse(plan["ok"])
        self.assertIn("no_target_address", _codes(plan["errors"]))

        # Unknown target node is reported; offline node blocks.
        plan = preflight(self.request(s, self.cfg(target, mode="token"), target_node="pve-nope"))
        self.assertFalse(plan["ok"])
        self.assertIn("target_node_missing", _codes(plan["errors"]))

        target_offline = self.default_target(name="tgt-off", nodes=[{"node": "pve3", "ip": "10.0.0.13", "online": False}], guests=[])
        self.start_servers(target_offline)
        plan = preflight(self.request(s, self.cfg(target_offline, mode="token")))
        self.assertFalse(plan["ok"])
        self.assertIn("target_node_offline", _codes(plan["errors"]))
        self.assertIsNone(plan["target"]["endpoint"])

        # Missing certificate fingerprint is a preflight error.
        target.certificate_info = lambda node: []
        plan = preflight(self.request(s, self.cfg(target, mode="token")))
        self.assertFalse(plan["ok"])
        self.assertIn("fingerprint_missing", _codes(plan["errors"]))
        self.assertIsNone(plan["target"]["endpoint"])

    def test_preflight_source_state_notices_and_delete_warning(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        s, t = self.cfg(source), self.cfg(target, mode="token")

        running_lxc = preflight(self.request(s, t, vmid=101, gtype="lxc"))
        self.assertIn("source_restart", _codes(running_lxc["notices"]))

        cold = preflight(self.request(s, t, start_after=False))
        self.assertTrue(cold["ok"], cold["errors"])
        self.assertIn("source_cold", _codes(cold["notices"]))

        stopped = preflight(self.request(s, t, vmid=105, target_vmid=106))
        self.assertIn("source_stopped", _codes(stopped["notices"]))
        self.assertIn("started on the target", next(n["message"] for n in stopped["notices"] if n["code"] == "source_stopped"))

        delete = preflight(self.request(s, t, delete_source=True))
        self.assertTrue(delete["ok"], delete["errors"])
        self.assertIn("source_delete", _codes(delete["warnings"]))
        self.assertNotIn("source_kept", _codes(delete["notices"]))
        self.assertTrue(delete["effective"]["delete_source"])


    def test_preflight_blocks_root_only_lxc_settings(self):
        source = self.default_source(
            guests=[
                ct_guest(110, "docker-ct", "pve1", config={
                    "features": "keyctl=1,nesting=1",
                    "unprivileged": 1,
                    "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
                }),
                ct_guest(111, "nest-ct", "pve1", config={
                    "features": "nesting=1",
                    "unprivileged": 1,
                    "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
                }),
                ct_guest(112, "priv-ct", "pve1", config={
                    "features": "nesting=1",
                    "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
                }),
                ct_guest(113, "mount-ct", "pve1", config={
                    "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
                    "mp0": "/mnt/data,mp=/data",
                    "mp1": "local-lvm:vm-113-disk-1,mp=/srv,size=8G",
                    "mp2": "volume=/mnt/extra,mp=/extra",
                }),
                ct_guest(114, "dev-ct", "pve1", config={
                    "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
                    "dev0": "/dev/dri/renderD128",
                    "hookscript": "local:snippets/hook.sh",
                }),
            ]
        )
        target = self.default_target()
        self.start_servers(source, target)
        s, t = self.cfg(source), self.cfg(target, mode="token")

        plan = preflight(self.request(s, t, vmid=110, gtype="lxc"))
        self.assertFalse(plan["ok"])
        issue = next(item for item in plan["errors"] if item["code"] == "lxc_root_only_features")
        self.assertIn("keyctl", issue["message"])
        self.assertNotIn("nesting", issue["message"])
        self.assertIn("nesting", issue["hint"])

        plan = preflight(self.request(s, t, vmid=111, gtype="lxc"))
        self.assertTrue(plan["ok"], plan["errors"])

        plan = preflight(self.request(s, t, vmid=112, gtype="lxc"))
        self.assertFalse(plan["ok"])
        issue = next(item for item in plan["errors"] if item["code"] == "lxc_root_only_features")
        self.assertIn("privileged", issue["message"].lower())

        plan = preflight(self.request(s, t, vmid=113, gtype="lxc"))
        self.assertFalse(plan["ok"])
        issue = next(item for item in plan["errors"] if item["code"] == "lxc_root_only_mounts")
        self.assertIn("'mp0'", issue["message"])
        self.assertIn("'mp2'", issue["message"])
        self.assertNotIn("'mp1'", issue["message"])

        plan = preflight(self.request(s, t, vmid=114, gtype="lxc"))
        self.assertFalse(plan["ok"])
        codes = _codes(plan["errors"])
        self.assertIn("lxc_root_only_devices", codes)
        self.assertIn("root_only_hookscript", codes)

    def test_preflight_blocks_root_only_qemu_settings(self):
        source = self.default_source(
            guests=[
                vm_guest(120, "settings-vm", "pve1", config={
                    "net0": "virtio=AA:BB:CC:DD:EE:01,bridge=vmbr0",
                    "args": "-cpu host",
                    "arch": "x86_64",
                    "hookscript": "local:snippets/hook.sh",
                }),
                vm_guest(121, "device-vm", "pve1", config={
                    "net0": "virtio=AA:BB:CC:DD:EE:02,bridge=vmbr0",
                    "hostpci0": "0000:01:00,pcie=1",
                    "usb0": "host=1-1",
                    "serial0": "/dev/ttyS0",
                }),
                vm_guest(122, "mapped-vm", "pve1", config={
                    "net0": "virtio=AA:BB:CC:DD:EE:03,bridge=vmbr0",
                    "hostpci0": "mapping=gpu,pcie=1",
                    "usb0": "mapping=usb1",
                    "serial0": "socket",
                }),
            ]
        )
        target = self.default_target()
        self.start_servers(source, target)
        s, t = self.cfg(source), self.cfg(target, mode="token")

        plan = preflight(self.request(s, t, vmid=120))
        self.assertFalse(plan["ok"])
        codes = _codes(plan["errors"])
        self.assertIn("qemu_root_only_config", codes)
        self.assertIn("root_only_hookscript", codes)
        issue = next(item for item in plan["errors"] if item["code"] == "qemu_root_only_config")
        self.assertIn("'args'", issue["message"])
        self.assertIn("'arch'", issue["message"])

        plan = preflight(self.request(s, t, vmid=121))
        self.assertFalse(plan["ok"])
        issue = next(item for item in plan["errors"] if item["code"] == "qemu_local_devices")
        for name in ("'hostpci0'", "'usb0'", "'serial0'"):
            self.assertIn(name, issue["message"])

        plan = preflight(self.request(s, t, vmid=122))
        self.assertTrue(plan["ok"], plan["errors"])


    def test_preflight_remove_root_only_requires_credentials(self):
        source = self.default_source(
            guests=[
                ct_guest(110, "docker-ct", "pve1", config={
                    "features": "keyctl=1,nesting=1",
                    "unprivileged": 1,
                    "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
                }),
            ]
        )
        source.tokens = {TOKEN_ID: TOKEN_SECRET}
        target = self.default_target()
        self.start_servers(source, target)
        s, t = self.cfg(source), self.cfg(target, mode="token")

        plan = preflight(self.request(s, t, vmid=110, gtype="lxc"))
        self.assertEqual(_codes(plan["errors"]), ["lxc_root_only_features"])
        self.assertEqual(_codes(plan["root_only"]), ["lxc_root_only_features"])

        plan = preflight(self.request(s, t, vmid=110, gtype="lxc", remove_root_only=True))
        self.assertEqual(_codes(plan["errors"]), ["root_restore_target_auth"])
        self.assertTrue(plan["effective"]["remove_root_only"])
        self.assertNotIn("root_only_removed", _codes(plan["warnings"]))

        plan = preflight(self.request(
            s, {**t, "restore_password": "wrong"}, vmid=110, gtype="lxc", remove_root_only=True
        ))
        self.assertEqual(_codes(plan["errors"]), ["root_restore_target_auth"])
        self.assertIn("rejected", plan["errors"][0]["title"])

        plan = preflight(self.request(
            s, {**t, "restore_username": "admin@pve", "restore_password": "secret"},
            vmid=110, gtype="lxc", remove_root_only=True,
        ))
        self.assertEqual(_codes(plan["errors"]), ["root_restore_target_auth"])
        self.assertIn("root@pam", plan["errors"][0]["title"])

        plan = preflight(self.request(
            s, {**t, "restore_username": "", "restore_password": "secret"},
            vmid=110, gtype="lxc", remove_root_only=True,
        ))
        self.assertEqual(_codes(plan["errors"]), ["root_restore_target_auth"])
        self.assertIn("needed", plan["errors"][0]["title"])

        plan = preflight(self.request(
            self.cfg(source, mode="token"), {**t, "restore_password": "secret"},
            vmid=110, gtype="lxc", remove_root_only=True,
        ))
        self.assertEqual(_codes(plan["errors"]), ["root_restore_source_auth"])

    def test_preflight_remove_root_only_with_credentials(self):
        source = self.default_source(
            guests=[
                ct_guest(110, "docker-ct", "pve1", config={
                    "features": "keyctl=1,nesting=1",
                    "unprivileged": 1,
                    "hookscript": "local:snippets/hook.sh",
                    "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
                }),
                ct_guest(111, "plain-ct", "pve1"),
            ]
        )
        target = self.default_target()
        self.start_servers(source, target)
        s, t = self.cfg(source), self.cfg(target, mode="token")

        plan = preflight(self.request(
            s, {**t, "restore_password": "secret"}, vmid=110, gtype="lxc", remove_root_only=True
        ))
        self.assertTrue(plan["ok"], plan["errors"])
        self.assertTrue(plan["effective"]["remove_root_only"])
        self.assertEqual(_codes(plan["warnings"]), ["root_only_removed"])
        self.assertIn("container feature flags 'keyctl'", plan["warnings"][0]["message"])
        self.assertIn("hookscript", plan["warnings"][0]["message"])
        self.assertIn("Copy the hookscript file", plan["warnings"][0]["hint"])
        notice_codes = _codes(plan["notices"])
        self.assertIn("source_cold", notice_codes)
        self.assertNotIn("source_live", notice_codes)
        self.assertNotIn("source_restart", notice_codes)
        cold = next(item for item in plan["notices"] if item["code"] == "source_cold")
        self.assertIn("started on the target", cold["message"])

        # A guest without restricted settings needs no extra password.
        plan = preflight(self.request(s, t, vmid=111, gtype="lxc", remove_root_only=True))
        self.assertTrue(plan["ok"], plan["errors"])
        self.assertFalse(plan["effective"]["remove_root_only"])
        self.assertEqual(plan["root_only"], [])
        self.assertNotIn("root_only_removed", _codes(plan["warnings"]))


class MigrationJobTests(MigrationTestBase):
    def _job(self, source, target, *, source_cfg=None, target_cfg=None, **overrides):
        manager = JobManager()
        request = self.request(
            source_cfg or self.cfg(source),
            target_cfg or self.cfg(target, mode="token"),
            **overrides,
        )
        created = manager.create(request)
        return manager, created, self.wait_job(manager, created["id"])

    def test_live_qemu_move_cluster_to_single(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        manager = JobManager()
        created = manager.create(self.request(self.cfg(source), self.cfg(target, mode="token")))
        self.assertEqual(created["status"], "running")
        self.assertEqual([s["id"] for s in created["steps"]], ["shutdown", "migrate", "start", "verify"])
        job = self.wait_job(manager, created["id"])

        self.assertEqual(job["status"], "success", json.dumps(job["error"], indent=2))
        result = job["result"]
        self.assertEqual(result["target_node"], "pve3")
        self.assertEqual(result["source_node"], "pve1")
        self.assertEqual(result["target_vmid"], 100)
        self.assertTrue(result["running"])
        self.assertTrue(result["start_after"])
        self.assertFalse(result["source_deleted"])
        self.assertTrue(result["source_kept"])
        self.assertEqual(result["target_storage"], "local-lvm")
        self.assertEqual(result["target_bridge"], "vmbr0")
        self.assertIsNotNone(result["elapsed_seconds"])
        steps = {s["id"]: s for s in job["steps"]}
        self.assertEqual(steps["shutdown"]["state"], "skipped")
        self.assertEqual(steps["migrate"]["state"], "done")
        self.assertEqual(steps["start"]["state"], "done")
        self.assertEqual(steps["verify"]["state"], "done")
        self.assertIn("Live migration", steps["shutdown"]["detail"])
        self.assertIn("Kept running", steps["start"]["detail"])

        self.assertEqual(source._find_guest(100)["status"], "stopped")
        target_guest = target._find_guest(100)
        self.assertIsNotNone(target_guest)
        self.assertEqual(target_guest["status"], "running")
        self.assertEqual(target_guest["name"], "web-01")
        self.assertEqual(target_guest["node"], "pve3")

        self.assertEqual(len(source.remote_migrations), 1)
        record = source.remote_migrations[0]
        self.assertEqual(record["node"], "pve1")
        self.assertEqual(record["gtype"], "qemu")
        self.assertEqual(record["vmid"], 100)
        self.assertEqual(record["target_node"], "pve3")
        self.assertEqual(record["target_vmid"], 100)
        self.assertEqual(record["target_storage"], "local-lvm")
        self.assertEqual(record["target_bridge"], "vmbr0")
        params = record["params"]
        self.assertEqual(params["online"], "1")
        self.assertEqual(params["delete"], "0")
        self.assertEqual(params["target-vmid"], "100")
        self.assertEqual(params["target-storage"], "local-lvm")
        self.assertEqual(params["target-bridge"], "vmbr0")
        self.assertNotIn("restart", params)
        endpoint = params["target-endpoint"]
        self.assertIn(f"PVEAPIToken={TOKEN_ID}={TOKEN_SECRET}", endpoint)
        self.assertIn("host=10.0.0.13", endpoint)
        self.assertIn(f"port={target.port}", endpoint)
        self.assertIn(f"fingerprint={target.fingerprint}", endpoint)

        log_text = "\n".join(line["text"] for line in job["logs"])
        self.assertIn("Starting Proxmox remote migration", log_text)
        self.assertIn("Finished remote migration", log_text)
        self.assertNotIn("vzdump", log_text.lower())
        self.assertNotIn("ssh", log_text.lower())
        serialized = json.dumps(job)
        self.assertNotIn(TOKEN_SECRET, serialized)
        self.assertNotIn(TOKEN_ID, serialized)
        self.assertNotIn("source-pass", serialized)

    def test_stopped_qemu_move_starts_on_target(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        _, _, job = self._job(source, target, vmid=105, target_vmid=106)
        self.assertEqual(job["status"], "success", job["error"])
        result = job["result"]
        self.assertTrue(result["running"])
        self.assertTrue(result["source_kept"])
        self.assertEqual(result["target_vmid"], 106)
        steps = {s["id"]: s for s in job["steps"]}
        self.assertEqual(steps["shutdown"]["state"], "skipped")
        self.assertIn("Already stopped", steps["shutdown"]["detail"])
        self.assertEqual(steps["start"]["state"], "done")
        self.assertEqual(steps["verify"]["state"], "done")
        params = source.remote_migrations[0]["params"]
        self.assertEqual(params["online"], "0")
        self.assertEqual(params["target-vmid"], "106")
        # The old target guest stays untouched and the new guest runs.
        self.assertEqual(target._find_guest(105)["name"], "old-legacy")
        self.assertEqual(target._find_guest(106)["name"], "legacy-app")
        self.assertEqual(target._find_guest(106)["status"], "running")
        self.assertEqual(source._find_guest(105)["status"], "stopped")
        target_task_types = [task["type"] for task in target.tasks.values()]
        self.assertIn("qmstart", target_task_types)

    def test_stopped_guest_start_after_off_leaves_target_stopped(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        _, _, job = self._job(source, target, vmid=105, target_vmid=106, start_after=False)
        self.assertEqual(job["status"], "success", job["error"])
        self.assertFalse(job["result"]["running"])
        steps = {s["id"]: s for s in job["steps"]}
        self.assertEqual(steps["shutdown"]["state"], "skipped")
        self.assertEqual(steps["start"]["state"], "skipped")
        self.assertEqual(steps["verify"]["state"], "done")
        self.assertEqual(target._find_guest(106)["status"], "stopped")
        self.assertEqual(source.remote_migrations[0]["params"]["online"], "0")
        self.assertNotIn("qmstart", [task["type"] for task in target.tasks.values()])

    def test_running_qemu_cold_move_shuts_down_and_leaves_target_stopped(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        _, _, job = self._job(source, target, start_after=False)
        self.assertEqual(job["status"], "success", job["error"])
        self.assertFalse(job["result"]["running"])
        self.assertTrue(job["result"]["source_kept"])
        steps = {s["id"]: s for s in job["steps"]}
        self.assertEqual(steps["shutdown"]["state"], "done")
        self.assertEqual(steps["migrate"]["state"], "done")
        self.assertEqual(steps["start"]["state"], "skipped")
        self.assertEqual(steps["verify"]["state"], "done")
        self.assertEqual(source.remote_migrations[0]["params"]["online"], "0")
        self.assertEqual(source._find_guest(100)["status"], "stopped")
        self.assertEqual(target._find_guest(100)["status"], "stopped")
        self.assertIn("qmshutdown", [task["type"] for task in source.tasks.values()])
        self.assertNotIn("qmstart", [task["type"] for task in target.tasks.values()])

    def test_running_lxc_uses_restart_migration(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        _, _, job = self._job(source, target, vmid=101, gtype="lxc")
        self.assertEqual(job["status"], "success", job["error"])
        self.assertTrue(job["result"]["running"])
        self.assertTrue(job["result"]["source_kept"])
        steps = {s["id"]: s for s in job["steps"]}
        self.assertEqual(steps["shutdown"]["state"], "skipped")
        self.assertIn("restart migration", steps["shutdown"]["detail"].lower())
        self.assertEqual(steps["start"]["state"], "done")
        self.assertIn("Restarted", steps["start"]["detail"])
        params = source.remote_migrations[0]["params"]
        self.assertEqual(params["restart"], "1")
        self.assertEqual(params["timeout"], "180")
        self.assertNotIn("online", params)
        self.assertEqual(target._find_guest(101)["type"], "lxc")
        self.assertEqual(target._find_guest(101)["status"], "running")
        self.assertEqual(source._find_guest(101)["status"], "stopped")

    def test_running_lxc_start_after_off_does_manual_shutdown(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        _, _, job = self._job(source, target, vmid=101, gtype="lxc", start_after=False)
        self.assertEqual(job["status"], "success", job["error"])
        self.assertFalse(job["result"]["running"])
        steps = {s["id"]: s for s in job["steps"]}
        self.assertEqual(steps["shutdown"]["state"], "done")
        self.assertEqual(steps["start"]["state"], "skipped")
        params = source.remote_migrations[0]["params"]
        self.assertEqual(params["restart"], "0")
        self.assertEqual(params["timeout"], "180")
        self.assertEqual(source._find_guest(101)["status"], "stopped")
        self.assertEqual(target._find_guest(101)["status"], "stopped")

    def test_delete_source_removes_source_after_success(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        _, _, job = self._job(source, target, delete_source=True)
        self.assertEqual(job["status"], "success", job["error"])
        self.assertTrue(job["result"]["source_deleted"])
        self.assertFalse(job["result"]["source_kept"])
        self.assertTrue(job["result"]["running"])
        params = source.remote_migrations[0]["params"]
        self.assertEqual(params["delete"], "1")
        self.assertIsNone(source._find_guest(100))
        self.assertEqual(target._find_guest(100)["status"], "running")
        log_text = "\n".join(line["text"] for line in job["logs"])
        self.assertIn("removed the source guest", log_text)
        self.assertEqual(job["warnings"], [])

    def test_delete_source_off_keeps_source_stopped(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        _, _, job = self._job(source, target, delete_source=False)
        self.assertEqual(job["status"], "success", job["error"])
        self.assertFalse(job["result"]["source_deleted"])
        self.assertTrue(job["result"]["source_kept"])
        self.assertEqual(source.remote_migrations[0]["params"]["delete"], "0")
        self.assertEqual(source._find_guest(100)["status"], "stopped")

    def test_single_to_single_lxc_move_with_url_host_fallback(self):
        source = FakePve(
            "single-s", self.root / "single-s",
            nodes=[{"node": "pve40", "ip": "10.0.0.40"}],
            cluster={"enabled": False, "id": "cluster-single-s"},
            guests=[
                ct_guest(300, "running-ct", "pve40", status="stopped"),
                ct_guest(301, "small-ct", "pve40", status="stopped"),
            ],
            storages=storages_for(["pve40"]),
            networks={"pve40": ["vmbr0"]},
            username="root@pam", password="source-pass",
        )
        target = FakePve(
            "single-t", self.root / "single-t",
            nodes=[{"node": "pve50", "ip": ""}],
            cluster={"enabled": False, "id": "cluster-single-t"},
            guests=[],
            storages=storages_for(["pve50"]),
            networks={"pve50": ["vmbr0"]},
            tokens={TOKEN_ID: TOKEN_SECRET},
        )
        self.start_servers(source, target)
        _, _, job = self._job(source, target, vmid=301, gtype="lxc", target_node="pve50")
        self.assertEqual(job["status"], "success", job["error"])
        self.assertTrue(job["result"]["running"])
        record = source.remote_migrations[0]
        self.assertEqual(record["target_node"], "pve50")
        self.assertIn("host=127.0.0.1", record["params"]["target-endpoint"])
        self.assertIn(f"port={target.port}", record["params"]["target-endpoint"])
        self.assertEqual(target._find_guest(301)["status"], "running")
        self.assertEqual(target._find_guest(301)["node"], "pve50")

    def test_cluster_to_cluster_move_lands_on_selected_target_node(self):
        source = self.default_source(
            name="cc-src",
            nodes=[{"node": "pve-a1", "ip": "10.0.1.1"}, {"node": "pve-a2", "ip": "10.0.1.2"}],
            cluster={"enabled": True, "name": "cluster-a", "id": "cluster-a"},
        )
        target = self.default_target(
            name="cc-tgt",
            nodes=[{"node": "pve-b1", "ip": "10.0.2.1"}, {"node": "pve-b2", "ip": "10.0.2.2"}],
            cluster={"enabled": True, "name": "cluster-b", "id": "cluster-b"},
            guests=[],
        )
        self.start_servers(source, target)
        _, _, job = self._job(source, target, target_node="pve-b2", start_after=False)
        self.assertEqual(job["status"], "success", job["error"])
        self.assertEqual(source.remote_migrations[0]["target_node"], "pve-b2")
        self.assertEqual(target._find_guest(100)["node"], "pve-b2")

    def test_migrate_host_override_is_used_in_endpoint(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        _, _, job = self._job(
            source, target,
            target_cfg=self.cfg(target, mode="token", migrate_host="127.0.0.1"),
        )
        self.assertEqual(job["status"], "success", job["error"])
        endpoint = source.remote_migrations[0]["params"]["target-endpoint"]
        self.assertIn("host=127.0.0.1", endpoint)
        self.assertIn(f"port={target.port}", endpoint)

    def test_cold_migrate_failure_restarts_source(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        source.fail_next_remote_migrate = "unable to create image: No space left on device"
        _, _, job = self._job(source, target, start_after=False)
        self.assertEqual(job["status"], "failed")
        error = job["error"]
        self.assertEqual(error["title"], "Migration failed")
        self.assertEqual(error["step"], "migrate")
        self.assertIn("No space left on device", error["message"])
        self.assertIn("storage is full or too small", error["hint"].lower())
        self.assertFalse(error["target_exists"])
        self.assertFalse(error["source_deleted"])
        self.assertTrue(error["source_restarted"])
        self.assertTrue(any("started again on pve1" in note for note in error["notes"]))
        self.assertEqual(source._find_guest(100)["status"], "running")
        self.assertIsNone(target._find_guest(100))
        steps = {s["id"]: s["state"] for s in job["steps"]}
        self.assertEqual(steps["shutdown"], "done")
        self.assertEqual(steps["migrate"], "failed")
        self.assertEqual(steps["start"], "skipped")
        self.assertEqual(steps["verify"], "skipped")
        log_text = "\n".join(line["text"] for line in job["logs"])
        self.assertIn("No space left on device", log_text)

    def test_live_migrate_task_failure_leaves_source_running(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        source.fail_next_remote_migrate = "can't migrate VM - local CD-ROM image 'local:iso/install.iso'"
        _, _, job = self._job(source, target)
        self.assertEqual(job["status"], "failed")
        error = job["error"]
        self.assertEqual(error["title"], "Migration failed")
        self.assertIn("local CD-ROM", error["message"])
        self.assertIn("local-only", error["hint"].lower())
        self.assertFalse(error["source_restarted"])
        self.assertTrue(any("still running on pve1" in note for note in error["notes"]))
        self.assertEqual(source._find_guest(100)["status"], "running")
        self.assertIsNone(target._find_guest(100))
        steps = {s["id"]: s["state"] for s in job["steps"]}
        self.assertEqual(steps["shutdown"], "skipped")
        self.assertEqual(steps["migrate"], "failed")
        self.assertEqual(steps["start"], "skipped")
        self.assertEqual(steps["verify"], "skipped")

    def test_synchronous_remote_migrate_error_maps_replication_hint(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        source.fail_next_remote_migrate_immediate = "cannot remote-migrate VM 100 - VM is replicated"
        _, _, job = self._job(source, target)
        self.assertEqual(job["status"], "failed")
        error = job["error"]
        self.assertEqual(error["title"], "Migration did not start")
        self.assertEqual(error["step"], "migrate")
        self.assertIn("replicated", error["message"])
        self.assertIn("replication", error["hint"].lower())
        self.assertEqual(source._find_guest(100)["status"], "running")
        self.assertTrue(any("still running on pve1" in note for note in error["notes"]))
        self.assertEqual(source.remote_migrations, [])

    def test_unreachable_target_endpoint_gives_address_hint(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        _, _, job = self._job(
            source, target,
            target_cfg=self.cfg(target, mode="token", migrate_host="192.0.2.50"),
        )
        self.assertEqual(job["status"], "failed")
        error = job["error"]
        self.assertEqual(error["title"], "Migration did not start")
        self.assertIn("Connection refused", error["message"])
        self.assertIn("could not reach the target at the migration address", error["hint"].lower())
        self.assertEqual(source._find_guest(100)["status"], "running")

    def test_rejected_target_token_and_bad_fingerprint_hints(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)

        source.fail_next_remote_migrate_immediate = "authentication failure - failed to authenticate to remote host"
        _, _, job = self._job(source, target)
        self.assertEqual(job["status"], "failed")
        error = job["error"]
        self.assertEqual(error["title"], "Migration did not start")
        self.assertIn("authentication failure", error["message"])
        self.assertIn("rejected the API token", error["hint"])

        source.fail_next_remote_migrate_immediate = "fingerprint 'AA:BB' not verified, abort!"
        _, _, job = self._job(source, target)
        self.assertEqual(job["status"], "failed")
        self.assertIn("TLS certificate", job["error"]["hint"])

    def test_source_shutdown_failure_stops_job_before_migration(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        source.fail_next_shutdown = "guest did not shut down in time"
        _, _, job = self._job(source, target, start_after=False)
        self.assertEqual(job["status"], "failed")
        error = job["error"]
        self.assertEqual(error["title"], "Source guest did not shut down")
        self.assertEqual(error["step"], "shutdown")
        self.assertIn("manual", error["hint"].lower())
        self.assertFalse(error["source_restarted"])
        self.assertIn("still running on pve1", " ".join(error["notes"]))
        self.assertEqual(source._find_guest(100)["status"], "running")
        self.assertEqual(source.remote_migrations, [])
        steps = {s["id"]: s["state"] for s in job["steps"]}
        self.assertEqual(steps["shutdown"], "failed")
        self.assertEqual(steps["migrate"], "skipped")
        self.assertEqual(steps["start"], "skipped")
        self.assertEqual(steps["verify"], "skipped")

    def test_target_start_failure_after_offline_migration(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        target.fail_next_start = "bridge 'vmbr0' does not exist"
        _, _, job = self._job(source, target, vmid=105, target_vmid=106)
        self.assertEqual(job["status"], "failed")
        error = job["error"]
        self.assertEqual(error["title"], "Guest did not start")
        self.assertEqual(error["step"], "start")
        self.assertIn("bridge 'vmbr0' does not exist", error["message"])
        self.assertIn("bridge", error["hint"].lower())
        self.assertTrue(error["target_exists"])
        self.assertFalse(error["source_restarted"])
        self.assertTrue(any("is on pve3" in note for note in error["notes"]))
        self.assertEqual(target._find_guest(106)["status"], "stopped")
        self.assertEqual(source._find_guest(105)["status"], "stopped")
        steps = {s["id"]: s["state"] for s in job["steps"]}
        self.assertEqual(steps["shutdown"], "skipped")
        self.assertEqual(steps["migrate"], "done")
        self.assertEqual(steps["start"], "failed")
        self.assertEqual(steps["verify"], "skipped")

    def test_verify_failure_when_target_is_not_running_restarts_source(self):
        source = self.default_source()
        target = self.default_target()
        target.force_migrated_status = "stopped"
        self.start_servers(source, target)
        _, _, job = self._job(source, target)
        self.assertEqual(job["status"], "failed")
        error = job["error"]
        self.assertEqual(error["title"], "Guest is not running on the target")
        self.assertEqual(error["step"], "verify")
        self.assertIn("stopped", error["message"])
        self.assertTrue(error["target_exists"])
        self.assertTrue(error["source_restarted"])
        notes = " ".join(error["notes"])
        self.assertIn("was started again on pve1", notes)
        self.assertIn("is on pve3", notes)
        self.assertEqual(target._find_guest(100)["status"], "stopped")
        self.assertEqual(source._find_guest(100)["status"], "running")
        steps = {s["id"]: s["state"] for s in job["steps"]}
        self.assertEqual(steps["shutdown"], "skipped")
        self.assertEqual(steps["migrate"], "done")
        self.assertEqual(steps["start"], "done")
        self.assertEqual(steps["verify"], "failed")

    def test_root_only_ct_failure_reports_real_error_and_hint(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        specific = (
            "error - tunnel command '{\"conf\":\"features: keyctl=1,nesting=1\\n\",\"cmd\":\"config\"}' "
            "failed - failed to handle 'config' command - 403 Permission check failed "
            "(changing feature flags (except nesting) is only allowed for root@pam)"
        )
        source.fail_next_remote_migrate = specific
        source.fail_next_remote_migrate_exitstatus = "migration aborted"
        _, _, job = self._job(source, target, vmid=101, gtype="lxc")
        self.assertEqual(job["status"], "failed")
        error = job["error"]
        self.assertEqual(error["title"], "Migration failed")
        self.assertEqual(
            error["message"],
            "403 Permission check failed (changing feature flags (except nesting) is only allowed for root@pam)",
        )
        self.assertIn("root@pam", error["hint"])
        self.assertIn("feature", error["hint"].lower())
        self.assertIn("nesting", error["hint"])
        self.assertFalse(error["source_restarted"])
        self.assertTrue(any("still running on pve1" in note for note in error["notes"]))
        self.assertEqual(source._find_guest(101)["status"], "running")

    def test_ct_remove_and_restore_root_only_settings(self):
        target_pass = "target-root-pass-91"
        source = self.default_source(
            guests=[
                ct_guest(110, "docker-ct", "pve1", config={
                    "features": "keyctl=1,nesting=1",
                    "unprivileged": 1,
                    "mp0": "/mnt/data,mp=/data",
                    "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
                }),
            ]
        )
        target = self.default_target(password=target_pass)
        self.start_servers(source, target)
        s = self.cfg(source)
        t = {
            **self.cfg(target, mode="token"),
            "restore_username": "root@pam",
            "restore_password": target_pass,
        }
        manager = JobManager()
        created = manager.create(self.request(s, t, vmid=110, gtype="lxc", remove_root_only=True))
        self.assertEqual(
            [step["id"] for step in created["steps"]],
            ["shutdown", "unset", "migrate", "restore", "start", "verify"],
        )
        job = self.wait_job(manager, created["id"])
        self.assertEqual(job["status"], "success", json.dumps(job["error"], indent=2))
        result = job["result"]
        self.assertTrue(result["running"])
        self.assertTrue(result["settings_removed"])
        self.assertTrue(result["target_settings_restored"])
        self.assertTrue(result["source_settings_restored"])
        self.assertTrue(result["source_kept"])
        steps = {step["id"]: step for step in job["steps"]}
        self.assertEqual(steps["shutdown"]["state"], "done")
        self.assertEqual(steps["unset"]["state"], "done")
        self.assertIn("feature flags 'keyctl'", steps["unset"]["detail"])
        self.assertEqual(steps["migrate"]["state"], "done")
        self.assertEqual(steps["restore"]["state"], "done")
        self.assertEqual(steps["start"]["state"], "done")
        record = source.remote_migrations[-1]
        self.assertFalse(record["online"])
        self.assertFalse(record["restart"])

        src_guest = source._find_guest(110)
        tgt_guest = target._find_guest(110)
        self.assertEqual(src_guest["status"], "stopped")
        self.assertEqual(tgt_guest["status"], "running")
        for guest in (src_guest, tgt_guest):
            self.assertEqual(guest["config"]["features"], "keyctl=1,nesting=1")
            self.assertEqual(guest["config"]["mp0"], "/mnt/data,mp=/data")

        self.assertEqual([u["auth_user"] for u in source.config_updates], ["root@pam", "root@pam"])
        self.assertEqual(source.config_updates[0]["values"], {"features": "nesting=1"})
        self.assertEqual(source.config_updates[0]["delete"], ["mp0"])
        self.assertEqual([u["auth_user"] for u in target.config_updates], ["root@pam"])
        self.assertEqual(
            target.config_updates[0]["values"],
            {"features": "keyctl=1,nesting=1", "mp0": "/mnt/data,mp=/data"},
        )
        self.assertNotIn(target_pass, json.dumps(job))

    def test_root_only_migration_failure_restores_source(self):
        source = self.default_source(
            guests=[
                ct_guest(110, "docker-ct", "pve1", config={
                    "features": "keyctl=1,nesting=1",
                    "unprivileged": 1,
                    "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
                }),
            ]
        )
        target = self.default_target()
        self.start_servers(source, target)
        source.fail_next_remote_migrate_immediate = "cannot remote-migrate CT: storage error"
        s = self.cfg(source)
        t = {**self.cfg(target, mode="token"), "restore_password": "secret"}
        manager = JobManager()
        created = manager.create(self.request(s, t, vmid=110, gtype="lxc", remove_root_only=True))
        job = self.wait_job(manager, created["id"])
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["error"]["title"], "Migration did not start")
        self.assertEqual(job["error"]["step"], "migrate")
        steps = {step["id"]: step for step in job["steps"]}
        self.assertEqual(steps["unset"]["state"], "done")
        self.assertEqual(steps["restore"]["state"], "skipped")
        src_guest = source._find_guest(110)
        self.assertEqual(src_guest["status"], "running")
        self.assertEqual(src_guest["config"]["features"], "keyctl=1,nesting=1")
        self.assertTrue(job["error"]["source_restarted"])

    def test_restore_failure_restores_source_and_reports_target(self):
        source = self.default_source(
            guests=[
                ct_guest(110, "docker-ct", "pve1", config={
                    "features": "keyctl=1,nesting=1",
                    "unprivileged": 1,
                    "net0": "name=eth0,bridge=vmbr0,ip=dhcp",
                }),
            ]
        )
        target = self.default_target()
        self.start_servers(source, target)
        target.fail_next_config_update = (
            "Permission check failed (changing feature flags (except nesting) is only allowed for root@pam)"
        )
        s = self.cfg(source)
        t = {**self.cfg(target, mode="token"), "restore_password": "secret"}
        manager = JobManager()
        created = manager.create(self.request(s, t, vmid=110, gtype="lxc", remove_root_only=True))
        job = self.wait_job(manager, created["id"])
        self.assertEqual(job["status"], "failed")
        error = job["error"]
        self.assertEqual(error["title"], "Could not restore guest settings")
        self.assertEqual(error["step"], "restore")
        self.assertIn("root@pam", error["hint"])
        self.assertTrue(any("does not have the removed settings" in note for note in error["notes"]))
        self.assertTrue(any("saved values are in the log" in note for note in error["notes"]))
        src_guest = source._find_guest(110)
        self.assertEqual(src_guest["status"], "running")
        self.assertEqual(src_guest["config"]["features"], "keyctl=1,nesting=1")
        tgt_guest = target._find_guest(110)
        self.assertEqual(tgt_guest["status"], "stopped")
        self.assertNotIn("keyctl", tgt_guest["config"].get("features", ""))

    def test_qemu_remove_and_restore_root_only_settings(self):
        source = self.default_source(
            guests=[
                vm_guest(120, "args-vm", "pve1", config={
                    "net0": "virtio=AA:BB:CC:DD:EE:20,bridge=vmbr0",
                    "args": "-cpu host",
                    "hookscript": "local:snippets/hook.sh",
                }),
            ]
        )
        target = self.default_target()
        self.start_servers(source, target)
        s = self.cfg(source)
        t = {**self.cfg(target, mode="token"), "restore_password": "secret"}
        manager = JobManager()
        created = manager.create(self.request(s, t, vmid=120, gtype="qemu", remove_root_only=True))
        job = self.wait_job(manager, created["id"])
        self.assertEqual(job["status"], "success", json.dumps(job["error"], indent=2))
        record = source.remote_migrations[-1]
        self.assertFalse(record["online"])
        tgt_guest = target._find_guest(120)
        src_guest = source._find_guest(120)
        self.assertEqual(tgt_guest["status"], "running")
        for guest in (src_guest, tgt_guest):
            self.assertEqual(guest["config"]["args"], "-cpu host")
            self.assertEqual(guest["config"]["hookscript"], "local:snippets/hook.sh")

    def test_concurrent_job_for_same_guest_is_blocked(self):
        source = self.default_source()
        target = self.default_target()
        source.remote_migrate_delay = 0.8
        self.start_servers(source, target)
        manager = JobManager()
        request = self.request(self.cfg(source), self.cfg(target, mode="token"))
        created = manager.create(request)
        with self.assertRaises(PveMigrateError) as caught:
            manager.create(request)
        self.assertEqual(caught.exception.code, "job_active")
        self.assertEqual(caught.exception.status, 409)
        job = self.wait_job(manager, created["id"])
        self.assertEqual(job["status"], "success", job["error"])

    def test_create_job_refuses_failed_preflight(self):
        source = self.default_source()
        target = self.default_target()
        self.start_servers(source, target)
        manager = JobManager()
        with self.assertRaises(PveMigrateError) as caught:
            manager.create(self.request(self.cfg(source), self.cfg(target, mode="token"), vmid=105))
        self.assertEqual(caught.exception.code, "target_vmid_exists")
        self.assertEqual(caught.exception.status, 409)
        self.assertTrue(caught.exception.errors)
        self.assertEqual(caught.exception.errors[0]["code"], "target_vmid_exists")

    def test_unknown_job_and_bad_id(self):
        manager = JobManager()
        for job_id in ("not-a-job", "0" * 32, "../x"):
            with self.assertRaises(PveMigrateError) as caught:
                manager.get(job_id)
            self.assertEqual(caught.exception.status, 404)


if __name__ == "__main__":
    unittest.main()
