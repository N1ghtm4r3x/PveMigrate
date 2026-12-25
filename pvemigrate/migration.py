"""Planning and running native Proxmox remote migrations between installations.

The move uses Proxmox's own ``remote_migrate`` API on the source node. Proxmox
then copies disks, configuration, and optionally memory state directly to the
target node. PveMigrate does not create backup files and does not use SSH.
"""

from __future__ import annotations

import logging
import re
import threading
import time
import urllib.parse
import uuid

from .errors import ProxmoxAPIError, PveMigrateError, StepFailure
from .pve import PveClient, normalize_url

VMID_MIN = 100
VMID_MAX = 999999999
MAX_JOB_LOGS = 800
MAX_TASK_LOG_LINES = 5000

# Native remote migration was added in Proxmox VE 7.3. Live migration through
# the API was fixed in qemu-server 8.2.5. Proxmox VE 9.3 sources refuse
# remote migrations to targets older than 9.3 because of guest identity.
MIN_PVE_VERSION = (7, 3, 0)
LIVE_API_FIX_VERSION = (8, 2, 5)
GUEST_UID_VERSION = (9, 3, 0)

STEP_ORDER = ["shutdown", "migrate", "start", "verify"]
STEP_ORDER_WITH_SETTINGS = ["shutdown", "unset", "migrate", "restore", "start", "verify"]
STEP_TITLES = {
    "shutdown": "Shut down source",
    "unset": "Remove restricted settings",
    "migrate": "Migrate to target",
    "restore": "Restore guest settings",
    "start": "Start on target",
    "verify": "Check the result",
}
STEP_FAIL_TITLES = {
    "shutdown": "Source guest did not shut down",
    "unset": "Could not remove restricted settings",
    "migrate": "Migration failed",
    "restore": "Could not restore guest settings",
    "start": "Guest did not start",
    "verify": "Guest check failed",
}
_GENERIC_TITLES = {"Something went wrong", "Proxmox API error"}


# ---------------------------------------------------------------------------
# Small helpers


def _bool(value: object, default: bool = False) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _maybe_int(value: object) -> int | None:
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _human_size(value: int | None) -> str:
    if value is None:
        return "unknown size"
    size = float(max(0, value))
    units = ["B", "KB", "MB", "GB", "TB", "PB"]
    index = 0
    while size >= 1024 and index < len(units) - 1:
        size /= 1024.0
        index += 1
    if index == 0:
        return f"{int(size)} B"
    if size >= 10:
        return f"{size:.0f} {units[index]}"
    return f"{size:.1f} {units[index]}"


def _kind_word(guest_type: str) -> str:
    return "VM" if guest_type == "qemu" else "container"


def _kind_short(guest_type: str) -> str:
    return "VM" if guest_type == "qemu" else "CT"


def _parse_pve_version(value: object) -> tuple[int, int, int] | None:
    match = re.match(r"^\s*(\d+)(?:\.(\d+))?(?:\.(\d+))?", str(value or ""))
    if not match:
        return None
    return tuple(int(part or 0) for part in match.groups())  # type: ignore[return-value]


def _issue(code: str, title: str, message: str, hint: str | None = None) -> dict:
    item = {"code": code, "title": title, "message": message}
    if hint:
        item["hint"] = hint
    return item


def _issue_from_error(exc: PveMigrateError, *, prefix: str | None = None) -> dict:
    title = exc.title if exc.title not in _GENERIC_TITLES else "Proxmox error"
    if prefix:
        title = f"{prefix}: {title}"
    return _issue(exc.code, title, exc.message, exc.hint)


# ---------------------------------------------------------------------------
# Side configuration


def validate_side_config(raw: object) -> dict:
    """Validate and normalize one Proxmox host configuration."""

    if not isinstance(raw, dict):
        raise PveMigrateError(
            "The host settings are missing.",
            code="invalid_request",
            title="Host settings are missing",
            hint="Fill in the Proxmox address and sign-in details, then connect again.",
        )
    url = normalize_url(str(raw.get("url") or ""))
    auth_type = str(raw.get("auth_type") or "password").strip().lower()
    if auth_type not in ("password", "token"):
        raise PveMigrateError(
            "Unknown sign-in method.",
            code="invalid_auth_type",
            title="Check the sign-in method",
            hint="Choose Password or API token.",
        )
    migrate_host = str(raw.get("migrate_host") or "").strip()
    if migrate_host.startswith("[") and migrate_host.endswith("]"):
        migrate_host = migrate_host[1:-1].strip()
    if migrate_host and re.search(r"[\s,=/]", migrate_host):
        raise PveMigrateError(
            "The target node address is not valid.",
            code="invalid_migrate_host",
            title="Check the target node address",
            hint="Enter only a host name or IP address. Do not add a path, comma, or equals sign.",
        )
    cfg: dict = {
        "url": url,
        "auth_type": auth_type,
        "verify_tls": _bool(raw.get("verify_tls"), True),
        "migrate_host": migrate_host,
        "restore_username": (
            str(raw.get("restore_username") or "").strip()
            if "restore_username" in raw
            else "root@pam"
        ),
        "restore_password": str(raw.get("restore_password") or ""),
    }

    if auth_type == "password":
        username = str(raw.get("username") or "root@pam").strip()
        password = str(raw.get("password") or "")
        if not username:
            raise PveMigrateError(
                "Enter the Proxmox user name.",
                code="missing_credentials",
                title="User name is missing",
                hint="Use a user such as root@pam, or switch to an API token.",
            )
        if not password:
            raise PveMigrateError(
                "Enter the Proxmox password.",
                code="missing_credentials",
                title="Password is missing",
                hint="Enter the password for the Proxmox user, or switch to an API token.",
            )
        cfg["username"] = username
        cfg["password"] = password
        cfg["token_id"] = ""
        cfg["token_secret"] = ""
    else:
        token_id = str(raw.get("token_id") or "").strip()
        token_secret = str(raw.get("token_secret") or "").strip()
        if not re.fullmatch(r"[^!\s,=]+@[^!\s,=]+![^!\s,=]+", token_id):
            raise PveMigrateError(
                "The API token ID is not valid.",
                code="invalid_token",
                title="Check the API token ID",
                hint="Use the full token ID, for example root@pam!pve-migrate. It cannot contain spaces, commas, or equals signs.",
            )
        if not token_secret:
            raise PveMigrateError(
                "Enter the API token secret.",
                code="missing_credentials",
                title="Token secret is missing",
                hint="Paste the secret that Proxmox showed when you created the token.",
            )
        if re.search(r"[\s,=]", token_secret):
            raise PveMigrateError(
                "The API token secret contains characters that cannot be used in a migration endpoint.",
                code="invalid_token",
                title="Check the API token secret",
                hint="Paste only the token secret that Proxmox showed when you created the token.",
            )
        cfg["token_id"] = token_id
        cfg["token_secret"] = token_secret
        cfg["username"] = token_id.split("!", 1)[0]
        cfg["password"] = ""
    return cfg


def build_client(cfg: dict) -> PveClient:
    return PveClient(
        cfg["url"],
        auth_type=cfg["auth_type"],
        username=cfg.get("username", ""),
        password=cfg.get("password", ""),
        token_id=cfg.get("token_id", ""),
        token_secret=cfg.get("token_secret", ""),
        verify_tls=cfg.get("verify_tls", True),
    )


# ---------------------------------------------------------------------------
# Discovery


def _summarize_cluster(status: list) -> dict:
    node_entries = [entry for entry in status if isinstance(entry, dict) and entry.get("type") == "node"]
    cluster_entry = next(
        (entry for entry in status if isinstance(entry, dict) and entry.get("type") == "cluster"),
        None,
    )
    cluster_id = None
    for entry in ([cluster_entry] if cluster_entry else []) + node_entries:
        if isinstance(entry, dict) and entry.get("cluster-id"):
            cluster_id = str(entry["cluster-id"])
            break
    return {
        "name": str(cluster_entry.get("name")) if cluster_entry and cluster_entry.get("name") else None,
        "has_cluster_entry": cluster_entry is not None,
        "cluster_id": cluster_id,
        "nodes": [
            {"name": str(entry.get("name") or ""), "ip": str(entry.get("ip") or "")}
            for entry in node_entries
        ],
    }


def _public_guest(item: dict) -> dict:
    return {
        "vmid": int(item["vmid"]),
        "name": str(item.get("name") or ""),
        "type": str(item.get("type")),
        "node": str(item.get("node") or ""),
        "status": str(item.get("status") or "unknown"),
        "maxdisk": _maybe_int(item.get("maxdisk")) or 0,
        "lock": str(item.get("lock") or ""),
        "hastate": str(item.get("hastate") or ""),
        "template": bool(item.get("template")),
    }


def _probe_from_clients(client: PveClient) -> dict:
    version = client.version()
    nodes_raw = client.nodes()
    status = client.cluster_status()
    resources = client.resources("vm")
    nodes = []
    for item in nodes_raw:
        if not isinstance(item, dict) or not item.get("node"):
            continue
        nodes.append(
            {
                "node": str(item["node"]),
                "status": str(item.get("status") or "unknown"),
                "online": str(item.get("status") or "") == "online",
            }
        )
    guests = []
    for item in resources:
        if not isinstance(item, dict):
            continue
        if item.get("type") not in ("qemu", "lxc"):
            continue
        if item.get("template"):
            continue
        if _maybe_int(item.get("vmid")) is None:
            continue
        guests.append(_public_guest(item))
    guests.sort(key=lambda g: (g["node"], g["vmid"]))
    cluster = _summarize_cluster(status)
    topology = "cluster" if len(nodes) > 1 else "single"
    return {
        "version": str(version.get("version") or "unknown"),
        "release": str(version.get("release") or ""),
        "nodes": nodes,
        "node_count": len(nodes),
        "cluster": cluster,
        "topology": topology,
        "guests": guests,
        "guest_count": len(guests),
    }


def probe_side(raw_config: object) -> dict:
    cfg = validate_side_config(raw_config)
    client = build_client(cfg)
    try:
        return _probe_from_clients(client)
    except ProxmoxAPIError as exc:
        if exc.upstream_status == 401:
            if cfg["auth_type"] == "token":
                hint = "Check the API token ID and secret. The token must belong to a user that can sign in to this host."
            else:
                hint = "Check the user name and password. The account needs permission to read and migrate guests."
            raise PveMigrateError(
                exc.message if exc.api_message and exc.api_message != "authentication failure" else "Proxmox rejected the sign-in details.",
                code="auth_failed",
                title="Sign-in failed",
                hint=hint,
            ) from exc
        raise


# ---------------------------------------------------------------------------
# Preflight helpers


def _split_content(value: object) -> set[str]:
    if isinstance(value, (list, tuple)):
        return {str(part).strip() for part in value if str(part).strip()}
    if isinstance(value, str):
        return {part.strip() for part in value.split(",") if part.strip()}
    return set()


def _storage_options(raw_list: list, required_content: str) -> list[dict]:
    options: list[dict] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        sid = str(item.get("storage") or "").strip()
        if not sid:
            continue
        contents = _split_content(item.get("content"))
        if required_content not in contents:
            continue
        enabled = _maybe_int(item.get("enabled"))
        if enabled == 0:
            continue
        active_raw = _maybe_int(item.get("active"))
        options.append(
            {
                "storage": sid,
                "active": True if active_raw is None else bool(active_raw),
                "avail": _maybe_int(item.get("avail")),
            }
        )
    options.sort(key=lambda o: (not o["active"], -(o["avail"] or 0), o["storage"]))
    return options


def _pick_storage(
    options: list[dict],
    requested: object,
    *,
    node: str,
    errors: list[dict],
) -> str | None:
    active = [opt for opt in options if opt["active"]]
    default = active[0]["storage"] if active else None
    wanted = str(requested or "").strip()
    if not wanted:
        return default
    match = next((opt for opt in options if opt["storage"] == wanted), None)
    if match is None:
        errors.append(
            _issue(
                "storage_unavailable",
                "Target storage is not available",
                f"Storage '{wanted}' is not available for this guest on node '{node}'.",
                "Choose another target storage from the list.",
            )
        )
        return None
    if not match["active"]:
        errors.append(
            _issue(
                "storage_inactive",
                "Target storage is inactive",
                f"Storage '{wanted}' is not active on node '{node}'.",
                "Activate the storage on that node, or choose another storage from the list.",
            )
        )
        return None
    return wanted


def _parse_vmid(value: object, *, default: int | None = None) -> int:
    if value is None or value == "":
        if default is None:
            raise ValueError("missing")
        value = default
    if isinstance(value, bool):
        raise ValueError("bool")
    if isinstance(value, int):
        vmid = value
    elif isinstance(value, str) and value.strip().isdigit():
        vmid = int(value.strip())
    else:
        raise ValueError("not a number")
    if not VMID_MIN <= vmid <= VMID_MAX:
        raise ValueError("range")
    return vmid


def _same_cluster(src_probe: dict, tgt_probe: dict, src_url: str, tgt_url: str) -> bool:
    if src_url == tgt_url:
        return True
    sc = src_probe["cluster"]
    tc = tgt_probe["cluster"]
    if sc.get("cluster_id") and sc.get("cluster_id") == tc.get("cluster_id"):
        return True
    if (
        sc.get("has_cluster_entry")
        and tc.get("has_cluster_entry")
        and sc.get("name")
        and sc.get("name") == tc.get("name")
    ):
        s_nodes = {n["name"] for n in sc.get("nodes", []) if n.get("name")}
        t_nodes = {n["name"] for n in tc.get("nodes", []) if n.get("name")}
        if s_nodes & t_nodes:
            return True
    if not sc.get("has_cluster_entry") and not tc.get("has_cluster_entry"):
        sn = sc.get("nodes", [])
        tn = tc.get("nodes", [])
        if (
            len(sn) == 1
            and len(tn) == 1
            and sn[0].get("name") == tn[0].get("name")
            and sn[0].get("ip")
            and sn[0].get("ip") == tn[0].get("ip")
        ):
            return True
    return False


def _extract_bridges(config: dict) -> list[str]:
    bridges: set[str] = set()
    for key, value in config.items():
        if not re.fullmatch(r"net\d+", str(key)):
            continue
        if isinstance(value, dict):
            bridge = value.get("bridge")
            if bridge:
                bridges.add(str(bridge).strip().strip('"'))
            continue
        if not isinstance(value, str):
            continue
        for part in value.split(","):
            piece = part.strip()
            if piece.startswith("bridge="):
                name = piece.split("=", 1)[1].strip().strip('"')
                if name:
                    bridges.add(name)
    return sorted(b for b in bridges if b)


def _network_bridges(interfaces: list) -> list[str]:
    result: set[str] = set()
    for item in interfaces:
        if not isinstance(item, dict):
            continue
        iface = str(item.get("iface") or "").strip()
        itype = str(item.get("type") or "")
        if iface and itype in ("bridge", "OVSBridge", "vnet"):
            result.add(iface)
    return sorted(result)


def _space_warning(storage: dict, guest: dict) -> dict | None:
    avail = storage.get("avail")
    disk = guest.get("maxdisk") or 0
    if avail is None or avail < 0 or disk <= 0 or avail >= disk:
        return None
    return _issue(
        "space_target_disk",
        "Target storage may be too small",
        f"'{storage['storage']}' has {_human_size(avail)} free, but the guest has {_human_size(disk)} of disk space.",
        "Thin provisioning may use less space. If the migration runs out of space, choose a larger target storage or free space.",
    )


def _pick_bridge(
    bridges: list[str],
    requested: object,
    guest_bridges: list[str],
    *,
    node: str,
    errors: list[dict],
) -> str | None:
    wanted = str(requested or "").strip()
    if wanted:
        if wanted in bridges:
            return wanted
        errors.append(
            _issue(
                "bridge_unavailable",
                "Target network bridge is not available",
                f"Bridge '{wanted}' does not exist on target node '{node}'.",
                "Choose another bridge from the list, or create this bridge on the target first.",
            )
        )
        return None
    if not bridges:
        return None
    for bridge in guest_bridges:
        if bridge in bridges:
            return bridge
    if "vmbr0" in bridges:
        return "vmbr0"
    return bridges[0]


def _target_fingerprint(client: PveClient, node: str) -> str:
    """Read the TLS fingerprint of the target node's API certificate."""

    info = client.certificate_info(node)
    preferred = None
    fallback = None
    for cert in info:
        if not isinstance(cert, dict):
            continue
        filename = str(cert.get("filename") or "")
        fingerprint = str(cert.get("fingerprint") or "").strip()
        if not fingerprint:
            continue
        if filename == "pveproxy-ssl.pem":
            preferred = fingerprint
        elif filename == "pve-ssl.pem" and fallback is None:
            fallback = fingerprint
    fingerprint = preferred or fallback
    if not fingerprint:
        raise PveMigrateError(
            f"The target did not return a TLS certificate fingerprint for node '{node}'.",
            code="fingerprint_missing",
            title="Target certificate fingerprint is missing",
            hint="Check the target host and API token permissions, then connect again.",
        )
    return fingerprint


def _build_target_endpoint(cfg: dict, endpoint: dict) -> str:
    token = f"PVEAPIToken={cfg['token_id']}={cfg['token_secret']}"
    return (
        f"apitoken={token},host={endpoint['host']},"
        f"fingerprint={endpoint['fingerprint']},port={int(endpoint['port'])}"
    )


def _lxc_feature_names(value: object) -> list[str]:
    names: list[str] = []
    for part in str(value or "").split(","):
        piece = part.strip()
        if not piece:
            continue
        name = piece.split("=", 1)[0].strip()
        if name and name not in names:
            names.append(name)
    return names


def _lxc_mount_is_host_path(value: object) -> bool:
    """Return True when a mount point volume is a host path (bind or device mount)."""

    tokens = [part.strip() for part in str(value or "").split(",") if part.strip()]
    volume = ""
    for index, token in enumerate(tokens):
        if token.startswith("volume="):
            volume = token.split("=", 1)[1].strip()
            break
        if index == 0 and "=" not in token:
            volume = token
    return volume.startswith("/")


def _root_only_changes(guest_type: str, config: dict) -> list[dict]:
    """Find guest settings that Proxmox only lets a root@pam session set on the target.

    Remote migration applies the guest config on the target with the API token.
    Proxmox checks the literal user name ``root@pam`` for these settings, so an
    API token (even one with Administrator on '/') gets HTTP 403 during the move.

    Each entry has display text and the config changes that remove the setting
    on the source and restore it later.
    """

    changes: list[dict] = []

    if guest_type == "lxc":
        features_raw = str(config.get("features") or "").strip()
        feature_names = _lxc_feature_names(features_raw)
        unprivileged = _bool(config.get("unprivileged"), False)
        blocked = [name for name in feature_names if not (unprivileged and name == "nesting")]
        if blocked:
            names = ", ".join(f"'{name}'" for name in blocked)
            privileged_note = (
                "" if unprivileged else " A privileged container cannot set any feature flag with an API token."
            )
            kept = [
                part.strip()
                for part in features_raw.split(",")
                if part.strip() and part.strip().split("=", 1)[0].strip() not in blocked
            ]
            changes.append(
                {
                    "code": "lxc_root_only_features",
                    "title": "Container feature flags need root@pam",
                    "message": f"Container feature flags {names} can only be set on the target by a root@pam password session.{privileged_note} The target API token cannot apply them, so Proxmox rejects the move.",
                    "hint": "Turn on 'Temporarily remove settings that need root@pam', or remove these flags in the container's Options → Features in the Proxmox web interface. Keep 'nesting' alone if the container is unprivileged. Run the move, then set the flags again on the target.",
                    "summary": f"container feature flags {names}",
                    "restore": {"features": features_raw},
                    "set": {"features": ",".join(kept)} if kept else {},
                    "delete": [] if kept else ["features"],
                }
            )

        mount_values: dict[str, str] = {}
        for key, value in config.items():
            key_text = str(key)
            text = str(value or "")
            if re.fullmatch(r"(?:mp|unused)\d+", key_text) and _lxc_mount_is_host_path(text):
                mount_values[key_text] = text
        if mount_values:
            mount_keys = sorted(mount_values)
            names = ", ".join(f"'{key}'" for key in mount_keys)
            changes.append(
                {
                    "code": "lxc_root_only_mounts",
                    "title": "Bind or device mounts need root@pam",
                    "message": f"Container mount points {names} are host paths, not normal volumes. Proxmox only lets a root@pam password session set them on the target, so the API token cannot apply them during the move.",
                    "hint": "Turn on 'Temporarily remove settings that need root@pam', or remove these mount points in the container's Resources settings in the Proxmox web interface. Run the move, then add them again on the target.",
                    "summary": f"mount points {names}",
                    "restore": {key: mount_values[key] for key in mount_keys},
                    "set": {},
                    "delete": mount_keys,
                }
            )

        device_keys = sorted(str(key) for key in config if re.fullmatch(r"dev\d+", str(key)))
        if device_keys:
            names = ", ".join(f"'{key}'" for key in device_keys)
            changes.append(
                {
                    "code": "lxc_root_only_devices",
                    "title": "Device passthrough needs root@pam",
                    "message": f"Container device passthrough entries {names} can only be set on the target by a root@pam password session. The target API token cannot apply them, so Proxmox rejects the move.",
                    "hint": "Turn on 'Temporarily remove settings that need root@pam', or remove these entries in the container's Resources settings in the Proxmox web interface. Run the move, then add them again on the target.",
                    "summary": f"device passthrough {names}",
                    "restore": {key: str(config[key]) for key in device_keys},
                    "set": {},
                    "delete": device_keys,
                }
            )

    elif guest_type == "qemu":
        root_only = [name for name in ("arch", "args") if str(config.get(name) or "").strip()]
        if root_only:
            names = ", ".join(f"'{name}'" for name in root_only)
            changes.append(
                {
                    "code": "qemu_root_only_config",
                    "title": "VM settings need root@pam",
                    "message": f"VM settings {names} can only be set on the target by a root@pam password session. The target API token cannot apply them, so Proxmox rejects the move.",
                    "hint": "Turn on 'Temporarily remove settings that need root@pam', or remove these settings from the VM (in the VM's Options or with 'qm set') and add them again on the target after the move.",
                    "summary": f"VM settings {names}",
                    "restore": {name: str(config[name]) for name in root_only},
                    "set": {},
                    "delete": root_only,
                }
            )

        local_keys: list[str] = []
        for key, value in config.items():
            key_text = str(key)
            text = str(value or "").strip()
            if re.fullmatch(r"hostpci\d+", key_text):
                if not re.search(r"(?:^|,)\s*mapping=", text):
                    local_keys.append(key_text)
            elif re.fullmatch(r"usb\d+", key_text):
                if not re.search(r"(?:^|,)\s*mapping=", text) and not re.fullmatch(r"(?:host=)?spice", text, re.I):
                    local_keys.append(key_text)
            elif re.fullmatch(r"serial\d+", key_text) and text != "socket":
                local_keys.append(key_text)
        local_keys.sort()
        if local_keys:
            names = ", ".join(f"'{key}'" for key in local_keys)
            changes.append(
                {
                    "code": "qemu_local_devices",
                    "title": "VM uses local hardware that cannot move",
                    "message": f"The VM has local hardware settings {names}. Native remote migration cannot move host devices, and Proxmox only lets a root@pam password session set them on the target.",
                    "hint": "Turn on 'Temporarily remove settings that need root@pam', or remove these devices from the VM's Hardware in the Proxmox web interface and add them again on the target after the move.",
                    "summary": f"local hardware {names}",
                    "restore": {key: str(config[key]) for key in local_keys},
                    "set": {},
                    "delete": local_keys,
                }
            )

    if str(config.get("hookscript") or "").strip():
        changes.append(
            {
                "code": "root_only_hookscript",
                "title": "Hookscript needs root@pam",
                "message": "The guest has a hookscript. Proxmox only lets a root@pam password session set it on the target, and the move does not copy the script file. The target API token cannot apply it.",
                "hint": "Copy the hookscript to the target and note its path. Turn on 'Temporarily remove settings that need root@pam', or remove the hookscript setting from the guest and add it again on the target after the move.",
                "summary": "hookscript",
                "restore": {"hookscript": str(config["hookscript"])},
                "set": {},
                "delete": ["hookscript"],
            }
        )

    return changes


def _root_only_removal(changes: list[dict]) -> dict:
    """Merge root-only changes into one restore map and one unset change set."""

    restore: dict[str, str] = {}
    set_values: dict[str, str] = {}
    delete: list[str] = []
    for change in changes:
        restore.update(change["restore"])
        set_values.update(change["set"])
        for key in change["delete"]:
            if key not in delete:
                delete.append(key)
    for key in delete:
        set_values.pop(key, None)
    return {"restore": restore, "set": set_values, "delete": delete}


# ---------------------------------------------------------------------------
# Preflight


def preflight(raw_request: object) -> dict:
    """Check both hosts and return options, errors, warnings and notices."""

    if not isinstance(raw_request, dict):
        raise PveMigrateError(
            "The request is not valid.",
            code="invalid_request",
            title="Invalid request",
        )
    src_cfg = validate_side_config(raw_request.get("source"))
    tgt_cfg = validate_side_config(raw_request.get("target"))

    guest_req = raw_request.get("guest")
    if not isinstance(guest_req, dict):
        raise PveMigrateError(
            "Choose a guest to move.",
            code="invalid_request",
            title="No guest selected",
            hint="Connect to the source host and pick a VM or container.",
        )
    try:
        src_vmid = _parse_vmid(guest_req.get("vmid"))
    except ValueError as exc:
        raise PveMigrateError(
            "The source guest ID is not valid.",
            code="invalid_request",
            title="Invalid guest ID",
        ) from exc
    guest_type = str(guest_req.get("type") or "").strip()
    if guest_type not in ("qemu", "lxc"):
        raise PveMigrateError(
            "The guest type must be a VM (qemu) or container (lxc).",
            code="invalid_request",
            title="Invalid guest type",
        )
    start_after = _bool(raw_request.get("start_after"), True)
    delete_source = _bool(raw_request.get("delete_source"), False)
    remove_root_only = _bool(raw_request.get("remove_root_only"), False)

    src_client = build_client(src_cfg)
    tgt_client = build_client(tgt_cfg)

    src_nodes_raw = src_client.nodes()
    src_status = src_client.cluster_status()
    src_resources = src_client.resources("vm")
    tgt_nodes_raw = tgt_client.nodes()
    tgt_status = tgt_client.cluster_status()
    tgt_resources = tgt_client.resources("vm")
    src_version = str(src_client.version().get("version") or "unknown")
    tgt_version = str(tgt_client.version().get("version") or "unknown")

    src_probe = {
        "cluster": _summarize_cluster(src_status),
        "topology": "cluster" if len([n for n in src_nodes_raw if isinstance(n, dict)]) > 1 else "single",
    }
    tgt_probe = {
        "cluster": _summarize_cluster(tgt_status),
        "topology": "cluster" if len([n for n in tgt_nodes_raw if isinstance(n, dict)]) > 1 else "single",
    }

    errors: list[dict] = []
    warnings: list[dict] = []
    notices: list[dict] = []

    # Find the real guest from the source cluster resources.
    any_match = None
    guest_match = None
    for item in src_resources:
        if not isinstance(item, dict) or _maybe_int(item.get("vmid")) != src_vmid:
            continue
        if item.get("type") in ("qemu", "lxc"):
            any_match = any_match or item
        if item.get("type") == guest_type:
            guest_match = item
            break
    if guest_match is None:
        if any_match is not None:
            actual = "a container (LXC)" if any_match.get("type") == "lxc" else "a VM (QEMU)"
            raise PveMigrateError(
                f"Guest ID {src_vmid} is {actual} on the source, not {'a container' if guest_type == 'lxc' else 'a VM'}.",
                code="guest_type_mismatch",
                title="Guest type changed",
                hint="Refresh the source connection and choose the guest again.",
                status=404,
            )
        raise PveMigrateError(
            f"Guest {src_vmid} was not found on the source.",
            code="guest_not_found",
            title="Guest not found",
            hint="It may have been removed or moved. Refresh the source connection and choose the guest again.",
            status=404,
        )
    if guest_match.get("template"):
        raise PveMigrateError(
            f"Guest {src_vmid} is a template. PveMigrate moves VMs and containers, not templates.",
            code="guest_template",
            title="Guest is a template",
            hint="Clone the template into a VM or container first, then move the clone.",
            status=400,
        )

    guest = _public_guest(guest_match)
    actual_src_node = guest["node"]
    src_topology = src_probe["topology"]
    tgt_topology = tgt_probe["topology"]

    target_node_raw = str(raw_request.get("target_node") or "").strip()
    target_nodes: list[dict] = []
    for item in tgt_nodes_raw:
        if not isinstance(item, dict) or not item.get("node"):
            continue
        target_nodes.append(
            {
                "node": str(item["node"]),
                "status": str(item.get("status") or "unknown"),
                "online": str(item.get("status") or "") == "online",
            }
        )
    online_nodes = [n for n in target_nodes if n["online"]]
    effective_target_node = target_node_raw
    if target_node_raw and not any(n["node"] == target_node_raw for n in target_nodes):
        effective_target_node = online_nodes[0]["node"] if online_nodes else ""
    elif not target_node_raw:
        effective_target_node = online_nodes[0]["node"] if online_nodes else ""

    # Parse the target VMID, if possible.
    effective_target_vmid: int | None
    try:
        effective_target_vmid = _parse_vmid(raw_request.get("target_vmid"), default=src_vmid)
    except ValueError:
        effective_target_vmid = None
        errors.append(
            _issue(
                "invalid_vmid",
                "Target VM ID is not valid",
                f"Enter a whole number between {VMID_MIN} and {VMID_MAX}.",
                "Use a free guest ID on the target, for example the source ID if it is free there.",
            )
        )

    # Same-installation guard.
    if _same_cluster(src_probe, tgt_probe, src_cfg["url"], tgt_cfg["url"]):
        errors.insert(
            0,
            _issue(
                "same_cluster",
                "Source and target are the same Proxmox installation",
                "PveMigrate moves guests between different Proxmox clusters or single nodes.",
                "For a move inside one cluster, use Proxmox's built-in Migrate button. For a different target, check the target address.",
            ),
        )
        return {
            "ok": False,
            "errors": errors,
            "warnings": warnings,
            "notices": notices,
            "guest": guest,
            "source": {
                "url": src_cfg["url"],
                "topology": src_topology,
                "node": actual_src_node,
            },
            "target": {
                "url": tgt_cfg["url"],
                "topology": tgt_topology,
                "nodes": target_nodes,
                "disk_storages": [],
                "bridges": [],
                "endpoint": None,
            },
            "effective": {
                "target_node": effective_target_node,
                "target_vmid": effective_target_vmid,
                "target_storage": "",
                "target_bridge": "",
                "start_after": start_after,
                "delete_source": delete_source,
                "remove_root_only": False,
            },
            "root_only": [],
            "target_conflict": None,
            "suggested_vmid": None,
        }

    # Native remote migration always authenticates to the target with a token.
    if tgt_cfg["auth_type"] != "token":
        errors.append(
            _issue(
                "target_token_required",
                "Target API token is required",
                "Proxmox remote migration signs in to the target with an API token. Password sign-in cannot be used for the target.",
                "Create an API token on the target and connect to the target with the token ID and secret.",
            )
        )

    # --- Guest safety checks -------------------------------------------------
    if guest.get("hastate"):
        errors.append(
            _issue(
                "ha_managed",
                "Guest is managed by Proxmox HA",
                f"Guest {src_vmid} is HA-managed on the source (state: {guest['hastate']}).",
                "Remove the guest from HA management before moving it. Proxmox refuses remote migrations for HA-managed guests.",
            )
        )

    guest_config: dict = {}
    try:
        guest_config = src_client.guest_config(actual_src_node, guest_type, src_vmid)
    except PveMigrateError as exc:
        errors.append(_issue_from_error(exc, prefix="Source"))
    guest_bridges = _extract_bridges(guest_config)
    nic_count = len([k for k in guest_config if re.fullmatch(r"net\d+", str(k))])
    lock = str(guest_config.get("lock") or guest.get("lock") or "").strip()
    if lock:
        errors.append(
            _issue(
                "guest_locked",
                "Source guest is locked",
                f"Guest {src_vmid} is locked by another Proxmox task ({lock}).",
                "Wait for the running task to finish, then check again. If no task is still running, clear the stale lock with 'qm unlock <vmid>' or 'pct unlock <vmid>' on the source node.",
            )
        )

    # Settings that Proxmox only lets a root@pam session set on the target.
    root_only_changes = _root_only_changes(guest_type, guest_config)
    root_only_issues = [
        _issue(change["code"], change["title"], change["message"], change["hint"])
        for change in root_only_changes
    ]
    remove_root_only_active = remove_root_only and bool(root_only_changes)
    if root_only_changes and not remove_root_only:
        errors.extend(root_only_issues)
    elif remove_root_only_active:
        errors_before_root_only_auth = len(errors)
        if src_cfg["auth_type"] != "password" or src_cfg["username"] != "root@pam":
            errors.append(
                _issue(
                    "root_restore_source_auth",
                    "Source needs root@pam password sign-in",
                    "To remove and restore these settings, PveMigrate must change the guest config as root@pam. Proxmox does not accept an API token or another user for this change, even with Administrator rights.",
                    "Edit the source connection and sign in with the user name root@pam and its password, then reconnect. Select the guest again and turn on the option. If root@pam uses two-factor sign-in, remove the settings by hand instead.",
                )
            )
        restore_username = str(tgt_cfg.get("restore_username") or "")
        restore_password = str(tgt_cfg.get("restore_password") or "")
        if not restore_username:
            errors.append(
                _issue(
                    "root_restore_target_auth",
                    "Target user name is needed",
                    "Enter the target user for the restore sign-in. Proxmox accepts only root@pam for these config changes.",
                    "Enter root@pam as the target user name in the fields below the option, then check again.",
                )
            )
        elif restore_username != "root@pam":
            errors.append(
                _issue(
                    "root_restore_target_auth",
                    "Target user must be root@pam",
                    "Proxmox only accepts the user root@pam for these config changes. No other user or API token can change them, even with Administrator rights.",
                    "Enter root@pam as the target user name, or remove the settings by hand.",
                )
            )
        elif not restore_password:
            errors.append(
                _issue(
                    "root_restore_target_auth",
                    "Target root@pam password is needed",
                    "To restore these settings on the target, PveMigrate needs a root@pam password sign-in on the target. The target API token cannot change them, even with Administrator rights.",
                    "Enter the target root@pam password in the fields below the option, then wait for the check to finish. If root@pam uses two-factor sign-in, remove the settings by hand instead.",
                )
            )
        else:
            try:
                restore_client = PveClient(
                    tgt_cfg["url"],
                    auth_type="password",
                    username=restore_username,
                    password=restore_password,
                    verify_tls=tgt_cfg.get("verify_tls", True),
                )
                restore_client.authenticate()
            except PveMigrateError as exc:
                if exc.code == "auth_failed":
                    errors.append(
                        _issue(
                            "root_restore_target_auth",
                            "Target root@pam password was rejected",
                            "Proxmox rejected the root@pam password for the target.",
                            "Check the root@pam password for the target, then check again. If root@pam uses two-factor sign-in, remove the settings by hand instead.",
                        )
                    )
                else:
                    errors.append(_issue_from_error(exc, prefix="Target root@pam sign-in"))
        if len(errors) == errors_before_root_only_auth:
            summaries = "; ".join(change["summary"] for change in root_only_changes)
            warning_hint = (
                "Keep the guest stopped until the job finishes. If the move fails, PveMigrate tries to "
                "restore the settings on the source before it starts the guest again."
            )
            if any(change["code"] == "root_only_hookscript" for change in root_only_changes):
                warning_hint += " Copy the hookscript file to the target before the move."
            warnings.append(
                _issue(
                    "root_only_removed",
                    "Restricted settings will be removed and restored",
                    f"Before the move, PveMigrate will remove: {summaries}. It restores them on the target before the guest starts and on the source if the source copy is kept. The guest must be stopped for these changes, so this move runs offline.",
                    warning_hint,
                )
            )

    # --- Proxmox version checks ---------------------------------------------
    src_ver = _parse_pve_version(src_version)
    tgt_ver = _parse_pve_version(tgt_version)
    too_old = [label for label, ver in (("source", src_ver), ("target", tgt_ver)) if ver and ver < MIN_PVE_VERSION]
    if too_old:
        errors.append(
            _issue(
                "version_too_old",
                "Proxmox version is too old",
                f"Native remote migration needs Proxmox VE 7.3 or newer. Source: {src_version}; target: {tgt_version}.",
                f"Upgrade the {' and '.join(too_old)} Proxmox host first, then connect again.",
            )
        )
    elif src_ver and tgt_ver and src_ver >= GUEST_UID_VERSION and tgt_ver < GUEST_UID_VERSION:
        errors.append(
            _issue(
                "target_too_old_for_source",
                "Target Proxmox version is too old",
                f"The source runs Proxmox VE {src_version} and the target runs {tgt_version}. A 9.3 or newer source refuses remote migration to a target older than 9.3.",
                "Upgrade the target host to Proxmox VE 9.3 or newer first, then try again.",
            )
        )
    if (
        guest_type == "qemu"
        and guest["status"] == "running"
        and start_after
        and not remove_root_only_active
        and ((src_ver and src_ver < LIVE_API_FIX_VERSION) or (tgt_ver and tgt_ver < LIVE_API_FIX_VERSION))
    ):
        warnings.append(
            _issue(
                "live_api_version",
                "Live migration may need a Proxmox update",
                f"Proxmox fixed live remote migration through the API in qemu-server 8.2.5 (Proxmox VE 8.3 and newer include the fix). Source: {src_version}; target: {tgt_version}.",
                "If the live move fails, turn off 'Start the guest on the target' for a cold move, or upgrade Proxmox first.",
            )
        )

    # --- Source state notices ------------------------------------------------
    if guest["status"] == "running":
        if remove_root_only_active:
            outcome = (
                "After the move, the settings are restored and the guest is started on the target."
                if start_after
                else "After the move, the settings are restored on the target and the guest stays stopped there."
            )
            notices.append(
                _issue(
                    "source_cold",
                    "Source guest will be shut down",
                    f"{_kind_short(guest_type)} {src_vmid} is running on {actual_src_node}. It will be shut down gracefully, then PveMigrate removes the restricted settings before the offline migration. {outcome}",
                )
            )
        elif start_after and guest_type == "qemu":
            notices.append(
                _issue(
                    "source_live",
                    "Live migration keeps the guest running",
                    f"{_kind_short(guest_type)} {src_vmid} is running on {actual_src_node}. Proxmox will migrate it live to the target with little or no downtime.",
                )
            )
        elif start_after and guest_type == "lxc":
            notices.append(
                _issue(
                    "source_restart",
                    "Container restarts during the move",
                    f"CT {src_vmid} is running on {actual_src_node}. Proxmox remote migration restarts the container during the move and starts it on the target.",
                )
            )
        else:
            notices.append(
                _issue(
                    "source_cold",
                    "Source guest will be shut down",
                    f"{_kind_short(guest_type)} {src_vmid} is running on {actual_src_node}. It will be shut down gracefully before the offline migration and stay stopped on the target.",
                )
            )
    else:
        message = f"{_kind_short(guest_type)} {src_vmid} is already stopped on {actual_src_node}."
        if remove_root_only_active:
            message += " PveMigrate removes the restricted settings before the offline migration and restores them on the target."
        if start_after:
            message += " It will be started on the target after the migration."
        notices.append(_issue("source_stopped", "Source guest is stopped", message))

    if delete_source:
        warnings.append(
            _issue(
                "source_delete",
                "Source guest will be deleted",
                f"{_kind_short(guest_type)} {src_vmid} and its disks on {actual_src_node} will be deleted after the migration succeeds.",
                "Leave 'Delete the source guest' off to keep a stopped copy on the source.",
            )
        )
    else:
        notices.append(
            _issue(
                "source_kept",
                "Source guest stays after the move",
                f"Proxmox keeps {_kind_word(guest_type)} {src_vmid} on {actual_src_node} in a stopped state after the move.",
                "Turn on 'Delete the source guest' if Proxmox should remove the source after a successful migration.",
            )
        )

    # --- Target node checks ---------------------------------------------------
    if not target_nodes:
        errors.append(
            _issue(
                "no_target_nodes",
                "No target nodes found",
                "The target Proxmox host reported no nodes.",
                "Check the target account's permissions and the target host.",
            )
        )
    elif target_node_raw and not any(n["node"] == target_node_raw for n in target_nodes):
        errors.append(
            _issue(
                "target_node_missing",
                "Target node not found",
                f"Node '{target_node_raw}' is not part of the target Proxmox host.",
                "Choose a node from the list.",
            )
        )
    target_node_obj = next((n for n in target_nodes if n["node"] == effective_target_node), None)
    target_online = bool(target_node_obj and target_node_obj["online"])
    if target_node_obj and not target_node_obj["online"]:
        errors.append(
            _issue(
                "target_node_offline",
                "Target node is offline",
                f"Node '{effective_target_node}' is offline on the target.",
                "Bring the node online, or choose another target node.",
            )
        )
    elif target_nodes and not target_node_obj:
        errors.append(
            _issue(
                "no_target_node",
                "No online target node is available",
                "The target has no online node to receive the guest.",
                "Bring a target node online, then check again.",
            )
        )

    # --- Target VMID conflict ------------------------------------------------
    used_vmids = {
        int(item["vmid"])
        for item in tgt_resources
        if isinstance(item, dict) and _maybe_int(item.get("vmid")) is not None
    }
    existing = None
    if effective_target_vmid is not None:
        existing = next(
            (
                item
                for item in tgt_resources
                if isinstance(item, dict)
                and _maybe_int(item.get("vmid")) == effective_target_vmid
                and item.get("type") in ("qemu", "lxc")
            ),
            None,
        )
    target_conflict = None
    suggested_vmid: int | None = None

    def _next_free_vmid() -> int:
        candidate = max(VMID_MIN, (effective_target_vmid or src_vmid) + 1)
        if candidate > VMID_MAX:
            candidate = VMID_MIN
        while candidate in used_vmids and candidate < VMID_MAX:
            candidate += 1
        return candidate

    if existing is not None:
        target_conflict = _public_guest(existing)
        existing_label = f"{_kind_word(target_conflict['type'])} {target_conflict['vmid']}" + (
            f" ({target_conflict['name']})" if target_conflict["name"] else ""
        )
        suggested_vmid = _next_free_vmid()
        errors.append(
            _issue(
                "target_vmid_exists",
                "Target VM ID is already in use",
                f"VMID {target_conflict['vmid']} on the target is {existing_label}.",
                f"Choose another target VM ID, for example {suggested_vmid}. Proxmox remote migration creates a new guest and cannot replace an existing one.",
            )
        )

    # --- Source node check ----------------------------------------------------
    src_node_names = {
        str(n.get("node")) for n in src_nodes_raw if isinstance(n, dict) and n.get("node")
    }
    if actual_src_node not in src_node_names:
        errors.append(
            _issue(
                "source_node_missing",
                "Source node not found",
                f"Guest {src_vmid} is on node '{actual_src_node}', but that node is not listed by the source.",
                "Refresh the source connection and try again.",
            )
        )

    # --- Target storage and network options ----------------------------------
    tgt_disk_storages: list[dict] = []
    tgt_bridges: list[str] = []
    tgt_endpoint: dict | None = None
    network_ok = False
    target_storage_raw: list = []

    if target_online:
        try:
            target_storage_raw = tgt_client.node_storage(effective_target_node)
            tgt_disk_storages = _storage_options(
                target_storage_raw, "images" if guest_type == "qemu" else "rootdir"
            )
        except PveMigrateError as exc:
            errors.append(_issue_from_error(exc, prefix="Target storage"))
        if not any(opt["active"] for opt in tgt_disk_storages):
            errors.append(
                _issue(
                    "no_target_disk_storage",
                    "No target storage for disks",
                    f"Node '{effective_target_node}' has no active, enabled storage that supports {'VM disk images' if guest_type == 'qemu' else 'container root filesystems'}.",
                    "Add or enable a suitable storage on the target, such as local-lvm or a shared storage, then check again.",
                )
            )
        try:
            interfaces = tgt_client.network(effective_target_node)
            tgt_bridges = _network_bridges(interfaces)
            network_ok = True
        except PveMigrateError as exc:
            errors.append(_issue_from_error(exc, prefix="Target network"))
        if network_ok and not tgt_bridges:
            errors.append(
                _issue(
                    "no_target_bridges",
                    "Target node has no network bridges",
                    f"Node '{effective_target_node}' has no network bridge for the guest's network cards.",
                    f"Create a bridge such as vmbr0 on '{effective_target_node}', then check again.",
                )
            )

    effective_tgt_storage = _pick_storage(
        tgt_disk_storages,
        raw_request.get("target_storage"),
        node=effective_target_node or "target",
        errors=errors,
    )
    effective_tgt_bridge = _pick_bridge(
        tgt_bridges,
        raw_request.get("target_bridge"),
        guest_bridges,
        node=effective_target_node or "target",
        errors=errors,
    )

    # --- Space warning --------------------------------------------------------
    if effective_tgt_storage:
        opt = next((o for o in tgt_disk_storages if o["storage"] == effective_tgt_storage), None)
        if opt:
            warning = _space_warning(opt, guest)
            if warning:
                warnings.append(warning)

    # --- Network mapping warnings --------------------------------------------
    if target_online and effective_tgt_bridge and guest_bridges:
        if len(guest_bridges) > 1:
            names = ", ".join(f"'{b}'" for b in guest_bridges)
            warnings.append(
                _issue(
                    "multiple_bridges",
                    "All network cards will use one bridge",
                    f"Guest {src_vmid} uses bridges {names} on the source. All guest network cards will connect to '{effective_tgt_bridge}' on '{effective_target_node}'.",
                    "Check the guest network after the move. Choose another target bridge if it should be different.",
                )
            )
        elif effective_tgt_bridge not in guest_bridges:
            warnings.append(
                _issue(
                    "bridge_changed",
                    "Guest network bridge will change",
                    f"Guest {src_vmid} uses bridge '{guest_bridges[0]}' on the source. It will connect to '{effective_tgt_bridge}' on '{effective_target_node}'.",
                    "Check the guest network after the move. Choose another target bridge if it should be different.",
                )
            )

    # --- Target endpoint for the source node ---------------------------------
    if target_online and effective_target_node:
        status_ips = {
            str(entry.get("name") or ""): str(entry.get("ip") or "")
            for entry in tgt_status
            if isinstance(entry, dict) and entry.get("type") == "node"
        }
        endpoint_host = tgt_cfg.get("migrate_host") or status_ips.get(effective_target_node) or ""
        if not endpoint_host and tgt_topology == "single":
            endpoint_host = urllib.parse.urlsplit(tgt_cfg["url"]).hostname or ""
        endpoint_port = urllib.parse.urlsplit(tgt_cfg["url"]).port or 8006
        if not endpoint_host:
            errors.append(
                _issue(
                    "no_target_address",
                    "Target node address is unknown",
                    f"PveMigrate could not find an address for target node '{effective_target_node}' that the source node can use.",
                    "Enter the target node address under the target connection settings, then connect again.",
                )
            )
        else:
            try:
                fingerprint = _target_fingerprint(tgt_client, effective_target_node)
            except PveMigrateError as exc:
                errors.append(_issue_from_error(exc, prefix="Target certificate"))
            else:
                tgt_endpoint = {
                    "host": endpoint_host,
                    "port": endpoint_port,
                    "fingerprint": fingerprint,
                }

    return {
        "ok": not errors,
        "errors": errors,
        "warnings": warnings,
        "notices": notices,
        "guest": {
            **guest,
            "bridges": guest_bridges,
            "nic_count": nic_count,
        },
        "source": {
            "url": src_cfg["url"],
            "topology": src_topology,
            "node": actual_src_node,
            "version": src_version,
        },
        "target": {
            "url": tgt_cfg["url"],
            "topology": tgt_topology,
            "nodes": target_nodes,
            "version": tgt_version,
            "disk_storages": tgt_disk_storages,
            "bridges": tgt_bridges,
            "endpoint": tgt_endpoint,
        },
        "effective": {
            "target_node": effective_target_node,
            "target_vmid": effective_target_vmid,
            "target_storage": effective_tgt_storage or "",
            "target_bridge": effective_tgt_bridge or "",
            "start_after": start_after,
            "delete_source": delete_source,
            "remove_root_only": remove_root_only_active,
        },
        "root_only": root_only_issues,
        "target_conflict": target_conflict,
        "suggested_vmid": suggested_vmid,
    }


# ---------------------------------------------------------------------------
# Task helpers


def _task_ok(exitstatus: object) -> bool:
    text = str(exitstatus or "")
    return text == "OK" or text.startswith("WARNINGS")


_GENERIC_TASK_ERRORS = (
    "",
    "job errors",
    "errors",
    "migration aborted",
    "migration failed",
    "move failed",
    "task failed",
    "command failed",
)


def _shorten_task_error(text: str) -> str:
    match = re.search(r"failed to handle '[^']+' command - (.+)$", text)
    if match:
        return match.group(1).strip()
    if len(text) > 500:
        return text[:499].rstrip() + "…"
    return text


def _task_error_text(exitstatus: object, log_lines: list[str]) -> str:
    text = str(exitstatus or "").strip()
    if text.startswith("TASK ERROR:"):
        text = text.split(":", 1)[1].strip()

    candidates: list[str] = []
    for line in log_lines[-160:]:
        clean = line.strip()
        if clean.startswith("TASK ERROR:"):
            clean = clean.split(":", 1)[1].strip()
        elif clean.startswith("ERROR:"):
            clean = clean.split(":", 1)[1].strip()
        else:
            continue
        if clean and clean not in candidates:
            candidates.append(clean)

    def _specific(item: str) -> bool:
        lower = item.lower()
        return (
            lower not in _GENERIC_TASK_ERRORS
            and not lower.startswith("migration aborted")
            and not lower.startswith("found stale volume copy")
        )

    if text.lower() in _GENERIC_TASK_ERRORS or text.lower().startswith("migration aborted"):
        chosen = next((item for item in candidates if _specific(item)), None)
        if chosen:
            return _shorten_task_error(chosen)
        return text or "The Proxmox task reported errors."
    return _shorten_task_error(text)


def _friendly_task_hint(context: str, exitstatus: str, log_lines: list[str]) -> str:
    blob = (exitstatus + "\n" + "\n".join(log_lines[-160:])).lower()
    if context == "settings":
        if any(
            phrase in blob
            for phrase in (
                "only allowed for root@pam",
                "only root",
                "permission check failed",
                "permission denied",
                "403",
            )
        ):
            return "Proxmox only lets a root@pam password session change this setting, even with Administrator on '/'. Check that the root@pam password for that host works and that root@pam can sign in through the API."
        if "locked" in blob:
            return "The guest is locked by another Proxmox task. Wait for the task to finish, then try again."
        return "Proxmox rejected the guest setting change. Check that the guest is stopped and that the host connection works, then try again."
    if context == "migrate":
        if "tunnel endpoint too old" in blob or ("too old" in blob and "upgrade" in blob):
            return "The target Proxmox version is too old for this source. Upgrade the target host, then try again."
        root_only = (
            "only allowed for root@pam" in blob
            or "user != root@pam" in blob
            or "only root can set" in blob
            or "only root can modify" in blob
            or "only root can delete" in blob
            or "only root may use" in blob
            or "only root@pam can set" in blob
        )
        if root_only:
            if "feature" in blob:
                return "Proxmox only lets a root@pam password session set this container feature flag on the target, even with Administrator on '/'. This is a Proxmox limit, not a missing permission. Remove the flag (keep 'nesting' alone if the container is unprivileged), run the move, then set the flag again on the target."
            if "hookscript" in blob:
                return "Proxmox only lets a root@pam password session set a hookscript, and the move does not copy the script file. Copy the script to the target, remove the hookscript setting from the guest, run the move, then set it again on the target."
            if "mount point" in blob:
                return "Proxmox only lets a root@pam password session set bind or device mounts on the target, even with Administrator on '/'. Remove the mount point from the container, run the move, then add it again on the target."
            if "device passthrough" in blob:
                return "Proxmox only lets a root@pam password session set device passthrough on the target, even with Administrator on '/'. Remove the device from the container, run the move, then add it again on the target."
            return "Proxmox only lets a root@pam password session set this guest setting on the target, even with Administrator on '/'. This is a Proxmox limit, not a missing permission. Remove the setting before the move, run the move, then set it again on the target."
        if "replicat" in blob:
            return "Remove the replication job for this guest on the source before the remote migration, then try again."
        if "configured for ha" in blob or "ha-managed" in blob:
            return "Remove the guest from Proxmox HA management before moving it, then try again."
        if ("running vm" in blob or "running container" in blob) and ("without --online" in blob or "without --restart" in blob):
            return "The guest state changed while the move was being prepared. Refresh the source connection and try again."
        if "authentication failure" in blob or "authentication failed" in blob:
            return "The target rejected the API token from the source node. Check that the target token ID and secret are current, that the token is not expired, and that its user can sign in to the target."
        if "fingerprint" in blob or "certificate" in blob or "ssl" in blob or "not verified" in blob:
            return "The source node could not verify the target TLS certificate. Check the target node address, port, and certificate, then connect again."
        if any(
            phrase in blob
            for phrase in (
                "connection refused",
                "unable to connect",
                "failed to connect",
                "could not connect",
                "no route to host",
                "network is unreachable",
                "name or service not known",
                "could not resolve",
                "timed out",
                "timeout expired",
            )
        ):
            return "The source node could not reach the target at the migration address. Check the target node address override, the target API port, and firewall rules between the Proxmox nodes."
        if "no space left" in blob or "not enough space" in blob or "out of space" in blob or "insufficient" in blob:
            return "A storage is full or too small. Check free space on the target disk storage and on the source storage, then try again."
        if "does not support" in blob and ("content" in blob or "storage" in blob or "format" in blob):
            return "The target storage does not support this guest's disks. Choose another target storage from the list, then try again."
        if "storage" in blob and ("does not exist" in blob or "not found" in blob or "no such" in blob):
            return "The target storage was not found on the target node. Choose another target storage or check the storage configuration on the target."
        if "bridge" in blob and ("does not exist" in blob or "not found" in blob or "no such" in blob):
            return "The target network bridge was not found. Create it on the target node or choose another bridge, then try again."
        if "already exists" in blob or ("vmid" in blob and "exist" in blob):
            return "The target VM ID is already in use. Refresh the target connection, choose another target VM ID, then try again."
        if "permission denied" in blob or "not allowed" in blob or "forbidden" in blob or "403" in blob:
            return "The source account or target API token lacks permission. The source needs VM.Migrate, VM.Audit and VM.Config.Disk. The target token usually needs Administrator rights on '/', including Sys.Incoming and VM.Allocate."
        if "allow-new-uid" in blob or "guest identity" in blob or re.search(r"\buid\b", blob):
            return "Another guest on the target already uses the same guest identity (UID). Remove that duplicate on the target, then try again."
        if "snapshot" in blob:
            return "Snapshots can block remote migration. Check the Proxmox message above and remove snapshots from the guest before you try again."
        if any(
            phrase in blob
            for phrase in (
                "local resource",
                "local-only",
                "not migratable",
                "cannot migrate",
                "can't migrate",
                "passthrough",
                "mapped device",
                "mapping",
                "iso",
                "cdrom",
                "hostpci",
                "usb",
            )
        ):
            return "This guest may use a device or resource that native migration cannot move. Read the Proxmox message above. Remove local ISOs, physical devices, or other local-only resources, then try again."
        if "parameter" in blob or "invalid" in blob or "missing" in blob:
            return "Proxmox rejected a migration setting. Check the target storage, network bridge, VM ID, and both Proxmox versions, then try again."
        if "not supported" in blob or "unsupported" in blob or "not possible" in blob or "version" in blob:
            return "Proxmox could not migrate this guest on these versions. Read the message above and check that both hosts support native remote migration."
        return "Open the log above for the Proxmox error. Check that both hosts can reach each other, that the target storage and bridge exist, and that the guest uses no local-only hardware, then try again."
    if context == "start":
        if "bridge" in blob and ("does not exist" in blob or "not found" in blob):
            return "A network bridge used by the guest is missing on the target node. Create the bridge on the target, or change the guest's network setting, then start the guest."
        if "permission denied" in blob or "not allowed" in blob or "forbidden" in blob:
            return "The target token needs permission to start guests (VM.PowerMgmt or the Administrator role)."
        if "does not exist" in blob or "not found" in blob or "no such" in blob:
            return "The guest is on the target, but something it needs is missing (for example a bridge or device). Check the log above, fix it on the target, then start the guest manually."
        if "locked" in blob:
            return "The guest or storage is locked. Wait for the target task to finish, then start the guest on the target."
        if "failed to start" in blob or "start failed" in blob or "timeout" in blob:
            return "The guest is on the target but did not start. Check the log above, then inspect the guest console and configuration on the target."
        return "The guest is on the target but did not start. Check the log above, fix the cause, then start the guest on the target manually."
    if context == "shutdown":
        return "Shut the guest down manually on the source, then try again. PveMigrate does not force-stop a running guest."
    return "Open the log above for the Proxmox error, fix the cause, then try again."


def _wait_task(
    job: "Job",
    client: PveClient,
    node: str,
    upid: str,
    *,
    context: str,
    fail_step: str | None = None,
    fail_title: str | None = None,
    raise_on_failure: bool = True,
) -> tuple[str, list[str]]:
    next_start = 0
    collected: list[str] = []
    status: dict = {}
    deadline = time.monotonic() + 24 * 60 * 60
    while True:
        try:
            status = client.task_status(node, upid)
        except PveMigrateError as exc:
            raise PveMigrateError(
                f"Could not check the Proxmox {context} task on '{node}': {exc.message}",
                code=exc.code,
                title="Lost track of the Proxmox task",
                hint=exc.hint or "Check the task list in the Proxmox web interface, then try again.",
            ) from exc
        running = str(status.get("status") or "") == "running"
        page_limit = 20 if not running else 4
        for _ in range(page_limit):
            try:
                entries = client.task_log(node, upid, start=next_start, limit=500)
            except PveMigrateError:
                # Log streaming is helpful but must not hide the task result.
                break
            if not entries:
                break
            for entry in entries:
                if isinstance(entry, dict):
                    text = entry.get("t", entry.get("text", ""))
                else:
                    text = entry
                text = str(text).replace("\r", "").rstrip("\n")
                if not text:
                    continue
                for line in text.split("\n"):
                    job.log(line, "task")
                    if len(collected) < MAX_TASK_LOG_LINES:
                        collected.append(line)
            next_start += len(entries)
            if len(entries) < 500:
                break
        if not running:
            break
        if time.monotonic() > deadline:
            raise PveMigrateError(
                f"The Proxmox {context} task is still running after 24 hours.",
                code="task_timeout",
                title="Proxmox task is taking too long",
                hint="Check the task in the Proxmox web interface.",
            )
        time.sleep(0.6)

    exitstatus = str(status.get("exitstatus") or "")
    ok = _task_ok(exitstatus)
    if ok and exitstatus.startswith("WARNINGS"):
        job.add_warning(f"{context}_warnings", f"Proxmox reported warnings during the {context}: {exitstatus}.")
    if not ok and raise_on_failure:
        message = _task_error_text(exitstatus, collected)
        hint = _friendly_task_hint(context, exitstatus, collected)
        step = fail_step or context
        raise StepFailure(
            step,
            message,
            code=f"{context}_failed",
            title=fail_title or f"{context.capitalize()} failed",
            hint=hint,
        )
    return exitstatus, collected


def _guest_exists(client: PveClient, node: str, guest_type: str, vmid: int) -> bool | None:
    """Return True if the guest exists, False if Proxmox says it is gone, else None."""

    try:
        client.guest_status(node, guest_type, vmid)
        return True
    except ProxmoxAPIError as exc:
        blob = str(exc.message or "").lower()
        if exc.upstream_status in (400, 404, 500) and any(
            phrase in blob
            for phrase in (
                "does not exist",
                "not found",
                "no such",
                "unable to find",
                "configuration file",
                "doesn't exist",
            )
        ):
            return False
        return None
    except PveMigrateError:
        return None


# ---------------------------------------------------------------------------
# Jobs


class Job:
    def __init__(self, lock_keys: set[str], step_ids: list[str] | None = None) -> None:
        self.id = uuid.uuid4().hex
        self._lock = threading.RLock()
        self._lock_keys = lock_keys
        self.created_at = time.time()
        self.started_at = self.created_at
        self.ended_at: float | None = None
        self.updated_at = self.created_at
        self.status = "running"
        self.step_ids = list(step_ids or STEP_ORDER)
        self.steps = [
            {"id": step_id, "title": STEP_TITLES[step_id], "state": "pending", "detail": ""}
            for step_id in self.step_ids
        ]
        self.current_step: str | None = None
        self.logs: list[dict] = []
        self._log_seq = 0
        self.warnings: list[dict] = []
        self.error: dict | None = None
        self.result: dict | None = None

    def log(self, text: object, level: str = "info") -> None:
        lines = str(text).replace("\r", "").split("\n")
        now = time.strftime("%H:%M:%S")
        with self._lock:
            for line in lines:
                if not line.strip():
                    continue
                self._log_seq += 1
                self.logs.append(
                    {
                        "seq": self._log_seq,
                        "time": now,
                        "level": level if level in ("info", "step", "ok", "warn", "error", "task") else "info",
                        "text": line[:4000],
                    }
                )
            if len(self.logs) > MAX_JOB_LOGS:
                self.logs = self.logs[-MAX_JOB_LOGS:]
            self.updated_at = time.time()

    def add_warning(self, code: str, message: str, hint: str | None = None) -> None:
        with self._lock:
            if any(w["code"] == code and w["message"] == message for w in self.warnings):
                return
            item = {"code": code, "message": message}
            if hint:
                item["hint"] = hint
            self.warnings.append(item)
            self.updated_at = time.time()

    def _step(self, step_id: str) -> dict | None:
        return next((step for step in self.steps if step["id"] == step_id), None)

    def has_step(self, step_id: str) -> bool:
        return step_id in self.step_ids

    def step_start(self, step_id: str, detail: str = "") -> None:
        with self._lock:
            step = self._step(step_id)
            if step is not None:
                step["state"] = "running"
                step["detail"] = detail
            self.current_step = step_id
            self.updated_at = time.time()

    def step_detail(self, step_id: str, detail: str) -> None:
        with self._lock:
            step = self._step(step_id)
            if step is not None:
                step["detail"] = detail
            self.updated_at = time.time()

    def step_done(self, step_id: str, detail: str = "", *, state: str = "done") -> None:
        with self._lock:
            step = self._step(step_id)
            if step is not None:
                step["state"] = state
                step["detail"] = detail
            self.updated_at = time.time()

    def step_skip(self, step_id: str, detail: str = "") -> None:
        self.step_done(step_id, detail, state="skipped")

    def step_fail(self, step_id: str, detail: str = "") -> None:
        with self._lock:
            step = self._step(step_id)
            if step is not None:
                if step["state"] not in ("done", "skipped"):
                    step["state"] = "failed"
                    step["detail"] = detail
            self.updated_at = time.time()

    def skip_pending(self) -> None:
        with self._lock:
            for step in self.steps:
                if step["state"] == "pending":
                    step["state"] = "skipped"
                    step["detail"] = ""
            self.updated_at = time.time()

    def current_step_id(self) -> str | None:
        with self._lock:
            return self.current_step

    def snapshot(self) -> dict:
        with self._lock:
            end = self.ended_at or time.time()
            data = {
                "id": self.id,
                "status": self.status,
                "created_at": self.created_at,
                "updated_at": self.updated_at,
                "elapsed_seconds": round(max(0.0, end - self.started_at), 1),
                "current_step": self.current_step,
                "steps": [dict(step) for step in self.steps],
                "logs": [dict(line) for line in self.logs],
                "warnings": [dict(w) for w in self.warnings],
                "error": None,
                "result": dict(self.result) if self.result else None,
            }
            if self.error:
                data["error"] = dict(self.error)
                if isinstance(self.error.get("notes"), list):
                    data["error"]["notes"] = list(self.error["notes"])
            return data


class JobManager:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, Job] = {}
        self._active_keys: set[str] = set()

    def create(self, raw_request: object) -> dict:
        if not isinstance(raw_request, dict):
            raise PveMigrateError("The request is not valid.", code="invalid_request", title="Invalid request")
        plan = preflight(raw_request)
        if not plan["ok"]:
            errs = plan["errors"] or [
                _issue("preflight_failed", "Preflight failed", "The move cannot start because a check failed.")
            ]
            first = errs[0]
            raise PveMigrateError(
                first["message"],
                code=first.get("code", "preflight_failed"),
                title=first.get("title", "Preflight failed"),
                hint=first.get("hint"),
                status=409,
                errors=errs,
            )

        guest = plan["guest"]
        eff = plan["effective"]
        endpoint = plan["target"].get("endpoint") or {}
        keys = {
            f"src:{plan['source']['url']}:{guest['type']}:{guest['vmid']}",
            f"tgt:{plan['target']['url']}:{eff['target_node']}:{eff['target_vmid']}",
        }
        with self._lock:
            if self._active_keys & keys:
                raise PveMigrateError(
                    "Another move for this guest or target VM ID is already running.",
                    code="job_active",
                    title="Move already running",
                    hint="Wait for the current move to finish before starting another one for this guest or target VM ID.",
                    status=409,
                )
            self._active_keys.update(keys)
            req = {
                "source": raw_request.get("source"),
                "target": raw_request.get("target"),
                "guest": {"node": guest["node"], "vmid": guest["vmid"], "type": guest["type"]},
                "target_node": eff["target_node"],
                "target_vmid": eff["target_vmid"],
                "target_storage": eff["target_storage"],
                "target_bridge": eff["target_bridge"],
                "target_endpoint": {
                    "host": endpoint.get("host", ""),
                    "port": endpoint.get("port", 8006),
                    "fingerprint": endpoint.get("fingerprint", ""),
                },
                "start_after": _bool(raw_request.get("start_after"), True),
                "delete_source": _bool(raw_request.get("delete_source"), False),
                "remove_root_only": _bool(raw_request.get("remove_root_only"), False),
            }
            job = Job(keys, STEP_ORDER_WITH_SETTINGS if eff.get("remove_root_only") else None)
            self._jobs[job.id] = job
            self._prune_locked()
        try:
            thread = threading.Thread(
                target=self._run_job_thread,
                args=(job, req, plan),
                daemon=True,
                name=f"pvemigrate-{job.id[:8]}",
            )
            thread.start()
        except Exception:
            with self._lock:
                self._active_keys.difference_update(keys)
                self._jobs.pop(job.id, None)
            raise
        return job.snapshot()

    def _prune_locked(self) -> None:
        finished = [job for job in self._jobs.values() if job.status != "running"]
        if len(finished) <= 30:
            return
        finished.sort(key=lambda j: j.created_at)
        for old in finished[: len(finished) - 30]:
            self._jobs.pop(old.id, None)

    def _run_job_thread(self, job: Job, req: dict, plan: dict) -> None:
        try:
            _run_job(job, req, plan)
        finally:
            with self._lock:
                self._active_keys.difference_update(job._lock_keys)
                self._prune_locked()

    def get(self, job_id: str) -> dict:
        if not re.fullmatch(r"[0-9a-f]{32}", job_id or ""):
            raise PveMigrateError(
                "The move was not found.",
                code="job_not_found",
                title="Move not found",
                hint="The local server may have been restarted.",
                status=404,
            )
        with self._lock:
            job = self._jobs.get(job_id)
        if job is None:
            raise PveMigrateError(
                "The move was not found.",
                code="job_not_found",
                title="Move not found",
                hint="The local server may have been restarted.",
                status=404,
            )
        return job.snapshot()


def _finish_job_with_error(
    job: Job,
    err: PveMigrateError,
    state: dict,
    src: PveClient,
    src_node: str,
    guest: dict,
    guest_label: str,
) -> None:
    step_id = err.step if isinstance(err, StepFailure) else job.current_step_id()
    title = err.title if err.title not in _GENERIC_TITLES else STEP_FAIL_TITLES.get(step_id or "", "Move failed")
    notes: list[str] = []
    gtype = guest["type"]
    src_vmid = int(guest["vmid"])

    if step_id:
        job.step_fail(step_id, "Failed")
    job.skip_pending()
    job.log(f"{title}: {err.message}", "error")

    source_exists = _guest_exists(src, src_node, gtype, src_vmid)
    removed_settings = state.get("removed_settings") or {}
    if state.get("settings_removed") and removed_settings and source_exists is True:
        job.log(f"Trying to restore the removed settings on {guest_label} on {src_node}.", "warn")
        try:
            src.set_guest_config(src_node, gtype, src_vmid, values=removed_settings, delete=[])
            state["source_settings_restored"] = True
            job.log(f"Restored the removed settings on {guest_label} on {src_node}.", "ok")
        except PveMigrateError as exc:
            notes.append(
                f"Could not restore the removed settings on {src_node}: {exc.message} Add them in the Proxmox web interface. The saved values are in the log above."
            )
            job.log(f"Could not restore the removed settings on {src_node}: {exc.message}", "error")
    elif state.get("settings_removed") and removed_settings and source_exists is None:
        notes.append(
            f"Could not check whether the removed settings are missing on the source guest {src_vmid} on {src_node}. Check the source node and add them if needed. The saved values are in the log above."
        )
    if source_exists is False and state.get("source_deleted"):
        notes.append(f"The source guest {src_vmid} was removed from {src_node}.")
    elif source_exists is True and state.get("initial_running"):
        source_status = ""
        try:
            source_status = str(src.guest_status(src_node, gtype, src_vmid).get("status") or "")
        except PveMigrateError:
            source_status = ""
        if source_status == "running":
            notes.append(f"{guest_label} is still running on {src_node}.")
            if state.get("source_stopped_by_us"):
                state["source_restarted"] = True
        else:
            job.log(f"Trying to start the source guest again on {src_node}.", "warn")
            restarted = False
            try:
                upid = src.start_guest(src_node, gtype, src_vmid)
                if upid:
                    _wait_task(job, src, src_node, upid, context="source restart", raise_on_failure=False)
                for _ in range(10):
                    status = str(src.guest_status(src_node, gtype, src_vmid).get("status") or "")
                    if status == "running":
                        restarted = True
                        break
                    time.sleep(0.8)
            except PveMigrateError as exc:
                job.log(f"Could not restart the source guest: {exc.message}", "error")
            if restarted:
                state["source_restarted"] = True
                notes.append(f"{guest_label} was started again on {src_node}.")
                job.log(f"{guest_label} was started again on {src_node}.", "ok")
            else:
                notes.append(f"{guest_label} is still stopped on {src_node}. Start it there manually.")
                job.log(f"{guest_label} is still stopped on {src_node}. Start it there manually.", "error")
    elif source_exists is False and not state.get("source_deleted"):
        notes.append(f"The source guest {src_vmid} is no longer on {src_node}. Check the source node before you try again.")
    elif source_exists is None:
        notes.append(f"Could not check whether {guest_label} is still on {src_node}. Check the source node.")

    if state.get("migrated"):
        target_kind = "VM" if gtype == "qemu" else "CT"
        target_vmid = state.get("target_vmid", src_vmid)
        target_node = state.get("target_node", "the target")
        notes.append(f"{target_kind} {target_vmid} is on {target_node}. Check it there before you try again.")
    if state.get("migrated") and state.get("settings_removed") and not state.get("target_settings_restored"):
        target_kind = "VM" if gtype == "qemu" else "CT"
        target_vmid = state.get("target_vmid", src_vmid)
        target_node = state.get("target_node", "the target")
        notes.append(
            f"{target_kind} {target_vmid} on {target_node} does not have the removed settings. Add them in the Proxmox web interface before you start it. The saved values are in the log above."
        )

    job.error = {
        "code": err.code,
        "title": title,
        "message": err.message,
        "hint": err.hint,
        "step": step_id,
        "notes": notes,
        "source_restarted": bool(state.get("source_restarted")),
        "source_deleted": bool(state.get("source_deleted")),
        "target_exists": bool(state.get("migrated")),
    }
    job.status = "failed"
    job.ended_at = time.time()
    job.log("Move failed.", "error")


def _shutdown_source(
    job: Job,
    src: PveClient,
    src_node: str,
    gtype: str,
    src_vmid: int,
    guest_label: str,
) -> None:
    job.step_detail("shutdown", "Waiting for a graceful shutdown (up to 3 minutes)...")
    job.log(f"Asking {guest_label} to shut down gracefully on {src_node}. This can take up to 3 minutes.", "info")
    try:
        upid = src.shutdown_guest(src_node, gtype, src_vmid, timeout=180)
    except PveMigrateError as exc:
        still = None
        try:
            still = str(src.guest_status(src_node, gtype, src_vmid).get("status") or "")
        except PveMigrateError:
            pass
        if still == "running":
            raise StepFailure(
                "shutdown",
                exc.message,
                code=exc.code,
                title="Shut down failed",
                hint=_friendly_task_hint("shutdown", exc.message, []),
            ) from exc
        upid = ""
    exitstatus = ""
    if upid:
        exitstatus, _ = _wait_task(
            job, src, src_node, upid,
            context="shutdown",
            fail_step="shutdown",
            fail_title="Shut down failed",
            raise_on_failure=False,
        )
    after = None
    for _ in range(10):
        try:
            after = str(src.guest_status(src_node, gtype, src_vmid).get("status") or "")
        except PveMigrateError:
            after = None
        if after != "running":
            break
        time.sleep(1)
    if after == "running":
        detail = _task_error_text(exitstatus, []) if exitstatus and not _task_ok(exitstatus) else ""
        message = f"{guest_label} was still running after waiting for shutdown."
        if detail:
            message = f"{guest_label} did not shut down: {detail}"
        raise StepFailure(
            "shutdown",
            message,
            code="shutdown_failed",
            title="Source guest did not shut down",
            hint="Shut the guest down manually on the source, then try again. PveMigrate does not force-stop a running guest.",
        )
    job.step_done("shutdown", "Stopped gracefully on the source.")
    job.log(f"{guest_label} is stopped on {src_node}.", "ok")


def _run_job(job: Job, req: dict, plan: dict) -> None:
    job.started_at = time.time()
    src_cfg = validate_side_config(req.get("source"))
    tgt_cfg = validate_side_config(req.get("target"))
    src = build_client(src_cfg)
    tgt = build_client(tgt_cfg)

    src_node = plan["source"]["node"]
    guest = plan["guest"]
    gtype = guest["type"]
    src_vmid = int(guest["vmid"])
    kind = _kind_word(gtype)
    kind_short = _kind_short(gtype)
    guest_label = f"{kind} {src_vmid}" + (f" ({guest['name']})" if guest.get("name") else "")
    tgt_node = req["target_node"]
    tgt_vmid = int(req["target_vmid"])
    disk_storage = req["target_storage"]
    target_bridge = req["target_bridge"]
    start_after = bool(req["start_after"])
    delete_source = bool(req["delete_source"])
    remove_root_only = bool(req.get("remove_root_only")) and job.has_step("unset")
    endpoint_info = req["target_endpoint"]
    target_endpoint = _build_target_endpoint(tgt_cfg, endpoint_info)

    state = {
        "initial_running": False,
        "source_stopped_by_us": False,
        "migrated": False,
        "target_started": False,
        "source_restarted": False,
        "source_deleted": False,
        "target_node": tgt_node,
        "target_vmid": tgt_vmid,
    }

    job.log(
        f"Moving {guest_label} from {src_node} to {tgt_node} as {kind_short} {tgt_vmid} "
        "with native Proxmox migration.",
        "step",
    )
    job.log(f"Target migration endpoint: {endpoint_info['host']}:{endpoint_info['port']}.", "info")

    try:
        # --- 1. Shut down source (only for a cold move) ---------------------
        job.step_start("shutdown", "Checking the source guest...")
        try:
            current = str(src.guest_status(src_node, gtype, src_vmid).get("status") or guest.get("status") or "")
        except PveMigrateError:
            current = str(guest.get("status") or "")
        was_running = current == "running"
        state["initial_running"] = was_running
        restrict_changes = (
            _root_only_changes(gtype, src.guest_config(src_node, gtype, src_vmid))
            if remove_root_only
            else []
        )
        removal = _root_only_removal(restrict_changes)
        has_removal = bool(removal["restore"])
        summaries = "; ".join(change["summary"] for change in restrict_changes)
        state["settings_removed"] = False
        state["removed_settings"] = removal["restore"]
        state["source_settings_restored"] = False
        state["target_settings_restored"] = False
        will_online = gtype == "qemu" and was_running and start_after and not has_removal
        will_restart = gtype == "lxc" and was_running and start_after and not has_removal

        if not was_running:
            job.step_skip("shutdown", "Already stopped on the source.")
            job.log(f"{guest_label} is already stopped on {src_node}.", "info")
        elif will_online:
            job.step_skip("shutdown", "Live migration keeps the VM running.")
            job.log(f"{guest_label} is running. It will migrate live to {tgt_node}.", "info")
        elif will_restart:
            job.step_skip("shutdown", "Container restart migration handles the shutdown.")
            job.log(f"{guest_label} is running. Proxmox will restart it during the migration.", "info")
        else:
            if has_removal:
                job.log(
                    f"{guest_label} is running. It must be stopped so PveMigrate can remove the restricted settings before the move.",
                    "info",
                )
            _shutdown_source(job, src, src_node, gtype, src_vmid, guest_label)
            state["source_stopped_by_us"] = True

        # --- 1b. Remove settings that the target token cannot apply ----------
        if job.has_step("unset"):
            if not has_removal:
                job.step_skip("unset", "No restricted settings found.")
            else:
                job.step_start("unset", "Removing settings that need root@pam...")
                job.log(
                    f"Removing restricted settings from {guest_label} on {src_node}: {summaries}.",
                    "info",
                )
                saved = "; ".join(f"{key}={value}" for key, value in removal["restore"].items())
                job.log(f"Saved settings to restore later: {saved}.", "info")
                try:
                    src.set_guest_config(
                        src_node,
                        gtype,
                        src_vmid,
                        values=removal["set"],
                        delete=removal["delete"],
                    )
                except PveMigrateError as exc:
                    hint = _friendly_task_hint("settings", exc.message, [])
                    if exc.code == "auth_failed":
                        hint = "The source rejected the root@pam password. Edit the source connection, sign in again with root@pam, then try again."
                    raise StepFailure(
                        "unset",
                        exc.message,
                        code=exc.code,
                        title="Could not remove restricted settings",
                        hint=hint,
                    ) from exc
                state["settings_removed"] = True
                state["removed_settings"] = removal["restore"]
                job.step_done("unset", f"Removed: {summaries}.")
                job.log(f"Removed the restricted settings from {guest_label} on {src_node}.", "ok")

        # --- 2. Native Proxmox remote migration -----------------------------
        mode_word = "live " if will_online else ("restart " if will_restart else "")
        job.step_start("migrate", f"Starting {mode_word}migration to {tgt_node}...")
        params = {
            "target-vmid": str(tgt_vmid),
            "target-endpoint": target_endpoint,
            "delete": 1 if delete_source else 0,
            "target-storage": disk_storage,
            "target-bridge": target_bridge,
        }
        if gtype == "qemu":
            params["online"] = 1 if will_online else 0
        else:
            params["restart"] = 1 if will_restart else 0
            params["timeout"] = 180
        job.log(
            f"Starting Proxmox remote migration of {guest_label} from {src_node} to {tgt_node} "
            f"as {kind_short} {tgt_vmid}.",
            "info",
        )
        job.log(
            f"Target storage '{disk_storage}', target bridge '{target_bridge}', "
            + ("delete source guest after success." if delete_source else "keep source guest."),
            "info",
        )
        try:
            upid = src.remote_migrate(src_node, gtype, src_vmid, params)
        except PveMigrateError as exc:
            hint = _friendly_task_hint("migrate", exc.message, [])
            if exc.code == "permission_denied":
                hint = (
                    "The source account needs VM.Migrate, VM.Audit and VM.Config.Disk on the guest. "
                    "The target API token needs permission to create guests and use the migration tunnel, "
                    "for example the Administrator role on '/'."
                )
            raise StepFailure(
                "migrate",
                exc.message,
                code=exc.code,
                title="Migration did not start",
                hint=hint,
            ) from exc
        if not upid:
            raise StepFailure(
                "migrate",
                "Proxmox did not return a task ID for the migration.",
                code="no_task",
                title="Migration did not start",
                hint="Check the Proxmox node and try again.",
            )
        _wait_task(
            job, src, src_node, upid,
            context="migrate",
            fail_step="migrate",
            fail_title="Migration failed",
        )
        state["migrated"] = True
        if delete_source:
            # Proxmox deletes the source guest inside the successful migration task.
            state["source_deleted"] = True
        if will_online:
            detail = f"Live migration to {tgt_node} finished"
        elif will_restart:
            detail = f"Migrated to {tgt_node} with restart migration"
        else:
            detail = f"Migrated to {tgt_node} as {kind_short} {tgt_vmid}"
        job.step_done("migrate", detail)
        job.log(f"Proxmox migration task finished. {guest_label} is now on {tgt_node}.", "ok")

        # --- 2b. Restore settings on the target before it starts --------------
        if job.has_step("restore"):
            if not has_removal:
                job.step_skip("restore", "No settings to restore.")
            else:
                job.step_start("restore", "Restoring settings on the target...")
                job.log(
                    f"Restoring restricted settings on {guest_label} on {tgt_node}: {summaries}.",
                    "info",
                )
                restore_client = PveClient(
                    tgt_cfg["url"],
                    auth_type="password",
                    username=tgt_cfg.get("restore_username") or "root@pam",
                    password=tgt_cfg.get("restore_password", ""),
                    verify_tls=tgt_cfg.get("verify_tls", True),
                )
                try:
                    restore_client.set_guest_config(
                        tgt_node,
                        gtype,
                        tgt_vmid,
                        values=removal["restore"],
                        delete=[],
                    )
                    restored_config = restore_client.guest_config(tgt_node, gtype, tgt_vmid)
                except PveMigrateError as exc:
                    hint = _friendly_task_hint("settings", exc.message, [])
                    if exc.code == "auth_failed":
                        hint = "The target rejected the root@pam password. Check the target root@pam password, then try again. The target API token is still needed for the migration itself."
                    raise StepFailure(
                        "restore",
                        exc.message,
                        code=exc.code,
                        title="Could not restore guest settings",
                        hint=hint,
                    ) from exc
                missing = [key for key in removal["restore"] if key not in restored_config]
                if missing:
                    raise StepFailure(
                        "restore",
                        f"Proxmox did not keep these settings on the target: {', '.join(missing)}.",
                        code="settings_restore_missing",
                        title="Guest settings were not restored",
                        hint="Add the missing settings on the target in the Proxmox web interface.",
                    )
                state["target_settings_restored"] = True
                job.step_done("restore", f"Restored on {tgt_node}.")
                job.log(f"Restored the restricted settings on {guest_label} on {tgt_node}.", "ok")

        # --- 3. Start on target ----------------------------------------------
        if not start_after:
            job.step_skip("start", "Guest is left stopped on the target.")
            job.log(f"The guest is left stopped on {tgt_node}.", "info")
        elif will_online:
            state["target_started"] = True
            job.step_done("start", "Kept running by live migration.")
            job.log(f"{guest_label} stayed running during the live migration.", "ok")
        elif will_restart:
            state["target_started"] = True
            job.step_done("start", "Restarted on the target by the migration.")
            job.log(f"{guest_label} was restarted on {tgt_node} by the migration.", "ok")
        else:
            job.step_start("start", f"Starting {kind} {tgt_vmid} on {tgt_node}...")
            job.log(f"Starting {kind} {tgt_vmid} on {tgt_node}.", "info")
            try:
                upid = tgt.start_guest(tgt_node, gtype, tgt_vmid)
            except PveMigrateError as exc:
                raise StepFailure(
                    "start",
                    exc.message,
                    code=exc.code,
                    title="Guest did not start",
                    hint=_friendly_task_hint("start", exc.message, []),
                ) from exc
            if upid:
                _wait_task(
                    job, tgt, tgt_node, upid,
                    context="start",
                    fail_step="start",
                    fail_title="Guest did not start",
                )
            running = False
            for _ in range(10):
                status_now = str(tgt.guest_status(tgt_node, gtype, tgt_vmid).get("status") or "")
                if status_now == "running":
                    running = True
                    break
                time.sleep(0.8)
            if not running:
                raise StepFailure(
                    "start",
                    f"{guest_label} was migrated to {tgt_node}, but it did not reach the running state.",
                    code="start_failed",
                    title="Guest did not start",
                    hint=(
                        "The guest is on the target but stopped. Check the log above, fix the cause, "
                        "then start it on the target. A missing network bridge or unavailable device can stop a start."
                    ),
                )
            state["target_started"] = True
            job.step_done("start", f"Running on {tgt_node}")
            job.log(f"{guest_label} is running on {tgt_node}.", "ok")

        # --- 4. Verify the target guest and the source state -----------------
        job.step_start("verify", "Checking the guest on the target...")
        try:
            target_status = str(tgt.guest_status(tgt_node, gtype, tgt_vmid).get("status") or "")
        except PveMigrateError as exc:
            raise StepFailure(
                "verify",
                f"{guest_label} was migrated, but Proxmox did not return {kind_short} {tgt_vmid} on {tgt_node}.",
                code="target_guest_missing",
                title="Guest not found on the target",
                hint="Check the target node and the migration log above. The guest may be on the target under another VM ID.",
            ) from exc
        state["migrated"] = True
        if start_after and target_status != "running":
            raise StepFailure(
                "verify",
                f"{guest_label} is on {tgt_node}, but its state is '{target_status or 'unknown'}' instead of running.",
                code="target_not_running",
                title="Guest is not running on the target",
                hint="The guest is on the target. Check its console and start it manually, or inspect the migration log above.",
            )

        source_exists = _guest_exists(src, src_node, gtype, src_vmid)
        if delete_source:
            if source_exists is True:
                state["source_deleted"] = False
                job.add_warning(
                    "source_not_deleted",
                    f"The source guest {src_vmid} is still on {src_node}.",
                    "Proxmox was asked to delete it. Remove it on the source manually to avoid keeping two copies.",
                )
                job.log(f"{guest_label} is still on {src_node}. Remove it manually if you do not need it.", "warn")
            elif source_exists is False:
                state["source_deleted"] = True
            else:
                state["source_deleted"] = False
                job.add_warning(
                    "source_check_failed",
                    f"PveMigrate could not check whether the source guest {src_vmid} was removed from {src_node}.",
                    "Check the source node and remove the old guest if it is still there.",
                )
        else:
            state["source_deleted"] = False
            if source_exists is False:
                job.add_warning(
                    "source_missing",
                    f"The source guest {src_vmid} is no longer on {src_node}.",
                    "Delete was not requested. Check the source node task log if you expected the source guest to stay.",
                )
            elif source_exists is True:
                job.log(f"The source guest stays stopped on {src_node}.", "info")
                if has_removal:
                    try:
                        src.set_guest_config(src_node, gtype, src_vmid, values=removal["restore"], delete=[])
                        state["source_settings_restored"] = True
                        job.log(f"Restored the restricted settings on the source guest on {src_node}.", "ok")
                    except PveMigrateError as exc:
                        job.add_warning(
                            "source_settings_restore_failed",
                            f"The source guest {src_vmid} on {src_node} is missing the removed settings: {exc.message}",
                            "Add the settings on the source in the Proxmox web interface, or remove the source copy. The saved values are in the log above.",
                        )
                        job.log(f"Could not restore the settings on the source guest: {exc.message}", "warn")
            else:
                job.log(f"Could not check whether the source guest is still on {src_node}.", "warn")
                if has_removal:
                    job.add_warning(
                        "source_settings_not_restored",
                        f"The removed settings were not restored on the source node {src_node} because PveMigrate could not check the source guest.",
                        "Check the source guest and add the settings again if it is still there.",
                    )

        if target_status == "running":
            detail = f"{kind_short} {tgt_vmid} is running on {tgt_node}"
        else:
            detail = f"{kind_short} {tgt_vmid} is {target_status or 'present'} on {tgt_node}"
        job.step_done("verify", detail)
        job.log(detail + ".", "ok")
        if delete_source and source_exists is False:
            job.log(f"Proxmox removed the source guest from {src_node} as requested.", "info")

        job.result = {
            "source_node": src_node,
            "source_vmid": src_vmid,
            "target_node": tgt_node,
            "target_vmid": tgt_vmid,
            "guest_type": gtype,
            "guest_name": guest.get("name") or "",
            "running": target_status == "running",
            "start_after": start_after,
            "source_deleted": bool(state.get("source_deleted")),
            "source_kept": not delete_source and source_exists is True,
            "settings_removed": has_removal,
            "target_settings_restored": bool(state.get("target_settings_restored")),
            "source_settings_restored": bool(state.get("source_settings_restored")),
            "target_storage": disk_storage,
            "target_bridge": target_bridge,
            "elapsed_seconds": None,
        }
    except Exception as exc:
        if isinstance(exc, PveMigrateError):
            err = exc
        else:
            logging.exception("Unexpected error in migration job %s", job.id)
            err = PveMigrateError(
                "An unexpected error stopped the move.",
                code="unexpected_error",
                title="Move failed unexpectedly",
                hint="Open the live log and the terminal where PveMigrate is running for details.",
            )
        _finish_job_with_error(job, err, state, src, src_node, guest, guest_label)
        return

    job.ended_at = time.time()
    job.status = "success"
    if job.result is not None:
        job.result["elapsed_seconds"] = round(max(0.0, job.ended_at - job.started_at), 1)
