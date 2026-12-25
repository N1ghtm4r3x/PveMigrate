"""Small Proxmox VE API client built on the Python standard library."""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .errors import ProxmoxAPIError, PveMigrateError


def normalize_url(raw: str) -> str:
    """Return a clean https://host:port origin for a Proxmox API address."""

    value = (raw or "").strip()
    if not value:
        raise PveMigrateError(
            "Enter the Proxmox address.",
            code="invalid_url",
            title="Proxmox address is missing",
            hint="Use an address like https://192.168.1.10:8006 or just 192.168.1.10.",
        )
    if "://" not in value:
        value = "https://" + value
    try:
        parts = urllib.parse.urlsplit(value)
        port = parts.port or 8006
    except ValueError as exc:
        raise PveMigrateError(
            "The Proxmox address is not valid.",
            code="invalid_url",
            title="Check the Proxmox address",
            hint="Use an address like https://192.168.1.10:8006. Port numbers must be between 1 and 65535.",
        ) from exc

    if parts.scheme.lower() != "https":
        raise PveMigrateError(
            "Proxmox addresses must use https://.",
            code="invalid_url",
            title="Use HTTPS for the Proxmox address",
            hint="PveMigrate does not send credentials over plain HTTP.",
        )
    if not parts.hostname:
        raise PveMigrateError(
            "The Proxmox address has no host name.",
            code="invalid_url",
            title="Check the Proxmox address",
            hint="Use an address like https://192.168.1.10:8006.",
        )
    if parts.username is not None or parts.password is not None:
        raise PveMigrateError(
            "Do not put credentials in the Proxmox address.",
            code="invalid_url",
            title="Remove credentials from the address",
            hint="Enter the user name and password in their own fields.",
        )
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise PveMigrateError(
            "Enter only the Proxmox host address, without a path or query.",
            code="invalid_url",
            title="Check the Proxmox address",
            hint="Use an address like https://192.168.1.10:8006.",
        )

    host = parts.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"https://{host}:{port}"


def _clean_text(value: object, limit: int = 500) -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ")
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text


def _api_error_text(body: bytes) -> str:
    raw = body.decode("utf-8", errors="replace").strip()
    if not raw:
        return ""
    try:
        payload = json.loads(raw)
    except (ValueError, TypeError):
        return _clean_text(raw)
    if isinstance(payload, dict):
        pieces: list[str] = []
        message = payload.get("message")
        if message:
            pieces.append(_clean_text(message))
        errors = payload.get("errors")
        if isinstance(errors, dict):
            for key, value in errors.items():
                pieces.append(_clean_text(f"{key}: {value}"))
        elif errors:
            pieces.append(_clean_text(errors))
        if pieces:
            return _clean_text(" ".join(pieces))
        if payload.get("data"):
            return _clean_text(payload["data"])
    return ""


class PveClient:
    """Minimal Proxmox VE API client supporting ticket and API token auth."""

    def __init__(
        self,
        url: str,
        *,
        auth_type: str = "password",
        username: str = "",
        password: str = "",
        token_id: str = "",
        token_secret: str = "",
        verify_tls: bool = True,
        timeout: float = 30.0,
    ) -> None:
        self.url = normalize_url(url)
        self.auth_type = auth_type
        self.username = username
        self.password = password
        self.token_id = token_id
        self.token_secret = token_secret
        self.verify_tls = bool(verify_tls)
        self.timeout = timeout
        self._ticket: str | None = None
        self._csrf: str | None = None
        if self.verify_tls:
            self._ssl_context = ssl.create_default_context()
        else:
            self._ssl_context = ssl._create_unverified_context()

    # -- connection and authentication -------------------------------------

    def _tls_error(self) -> PveMigrateError:
        return PveMigrateError(
            "The Proxmox HTTPS certificate is not trusted by this computer.",
            code="tls_untrusted",
            title="Certificate is not trusted",
            hint=(
                "Install a trusted certificate on the Proxmox host, or turn on "
                "'Allow self-signed certificate' for this host if you trust the network."
            ),
        )

    def _network_error(self, reason: object) -> PveMigrateError:
        text = str(reason or "")
        lower = text.lower()
        if isinstance(reason, ssl.SSLCertVerificationError) or "certificate_verify_failed" in lower or "certificate verify failed" in lower:
            return self._tls_error()
        if isinstance(reason, (socket.timeout, TimeoutError)) or "timed out" in lower:
            return PveMigrateError(
                f"The Proxmox host at {self.url} did not answer in time.",
                code="timeout",
                title="Connection timed out",
                hint="Check that the host is reachable and not blocked by a firewall, then try again.",
            )
        if isinstance(reason, socket.gaierror) or "name or service not known" in lower or "nodename nor servname" in lower:
            return PveMigrateError(
                f"Could not find the Proxmox host '{urllib.parse.urlsplit(self.url).hostname}'.",
                code="dns_error",
                title="Host name not found",
                hint="Check the address. Use an IP address if DNS does not resolve this host from this computer.",
            )
        return PveMigrateError(
            f"Could not reach the Proxmox API at {self.url}.",
            code="connection_failed",
            title="Could not connect",
            hint="Check the address and port, and make sure the Proxmox web interface is reachable from this computer.",
        )

    def authenticate(self) -> None:
        if self.auth_type == "token":
            return
        if self.auth_type != "password":
            raise PveMigrateError(
                "Unknown sign-in method.",
                code="invalid_auth_type",
                title="Check the sign-in method",
                hint="Choose Password or API token.",
            )
        if not self.username or not self.password:
            raise PveMigrateError(
                "Enter the Proxmox user name and password.",
                code="missing_credentials",
                title="Sign-in details are missing",
                hint="For password sign-in, enter a user such as root@pam and its password.",
            )
        try:
            data = self._raw_request(
                "POST",
                "/access/ticket",
                data={"username": self.username, "password": self.password},
                auth=False,
                timeout=15,
            )
        except ProxmoxAPIError as exc:
            if exc.upstream_status in (401, 403):
                raise PveMigrateError(
                    "Proxmox rejected the user name or password.",
                    code="auth_failed",
                    title="Sign-in failed",
                    hint="Check the user name and password. The account needs permission to read and migrate guests.",
                ) from exc
            raise
        if not isinstance(data, dict) or not data.get("ticket"):
            raise PveMigrateError(
                "Proxmox did not return a login ticket.",
                code="auth_failed",
                title="Sign-in failed",
                hint="Check the Proxmox address and try again.",
            )
        self._ticket = str(data["ticket"])
        self._csrf = str(data.get("CSRFPreventionToken") or "")

    def _auth_headers(self, method: str) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self.auth_type == "token":
            if not self.token_id or not self.token_secret:
                raise PveMigrateError(
                    "Enter the API token ID and secret.",
                    code="missing_credentials",
                    title="Token details are missing",
                    hint="The token ID looks like root@pam!pve-migrate. The secret is shown once when you create the token.",
                )
            headers["Authorization"] = f"PVEAPIToken={self.token_id}={self.token_secret}"
            return headers
        if self._ticket is None:
            self.authenticate()
        headers["Cookie"] = f"PVEAuthCookie={self._ticket}"
        if method.upper() not in ("GET", "HEAD") and self._csrf:
            headers["CSRFPreventionToken"] = self._csrf
        return headers

    def _raw_request(
        self,
        method: str,
        path: str,
        *,
        params: dict | None = None,
        data: dict | None = None,
        auth: bool = True,
        timeout: float | None = None,
    ):
        url = self.url + "/api2/json" + path
        if params:
            query = urllib.parse.urlencode(
                {k: v for k, v in params.items() if v is not None}, doseq=True
            )
            if query:
                url += "?" + query

        headers: dict[str, str] = {
            "Accept": "application/json",
            "User-Agent": f"PveMigrate/{__version__}",
        }
        if auth:
            headers.update(self._auth_headers(method))

        body: bytes | None = None
        if data is not None:
            body = urllib.parse.urlencode(data, doseq=True).encode("utf-8")
            headers["Content-Type"] = "application/x-www-form-urlencoded"

        request = urllib.request.Request(url, data=body, headers=headers, method=method.upper())
        effective_timeout = self.timeout if timeout is None else timeout
        try:
            with urllib.request.urlopen(request, timeout=effective_timeout, context=self._ssl_context) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            try:
                error_body = exc.read()
            except Exception:
                error_body = b""
            message = _api_error_text(error_body) or f"Proxmox returned HTTP {exc.code}."
            code = "proxmox_error"
            hint = None
            title = "Proxmox API error"
            status = 400
            if exc.code == 401:
                code = "auth_failed"
                title = "Proxmox sign-in failed"
                hint = "Check the user name, password or API token, and make sure the account can sign in to this host."
            elif exc.code == 403:
                code = "permission_denied"
                title = "Proxmox denied permission"
                hint = (
                    "The account or API token needs permissions to read and migrate guests, such as "
                    "VM.Migrate, VM.Config.Disk, VM.Allocate, Datastore.AllocateSpace and Sys.Incoming."
                )
            elif exc.code >= 500:
                status = 502
                hint = "Proxmox returned a server error. Check the task log on the Proxmox host for details."
            raise ProxmoxAPIError(
                message,
                upstream_status=exc.code,
                code=code,
                title=title,
                hint=hint,
                status=status,
            ) from exc
        except urllib.error.URLError as exc:
            raise self._network_error(exc.reason) from exc
        except (socket.timeout, TimeoutError) as exc:
            raise self._network_error(exc) from exc
        except ssl.SSLError as exc:
            raise self._network_error(exc) from exc
        except (http.client.HTTPException, OSError) as exc:
            raise self._network_error(exc) from exc

        if not raw:
            return None
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise PveMigrateError(
                "Proxmox returned a response that is not valid JSON.",
                code="bad_response",
                title="Unexpected response from Proxmox",
                hint="Check that the address points to a Proxmox VE host, not another web service.",
                status=502,
            ) from exc
        if isinstance(payload, dict) and "data" in payload:
            return payload["data"]
        return payload

    def _get(self, path: str, params: dict | None = None):
        return self._raw_request("GET", path, params=params)

    def _post(self, path: str, data: dict | None = None):
        return self._raw_request("POST", path, data=data or {})

    def _put(self, path: str, data: dict | None = None):
        return self._raw_request("PUT", path, data=data or {})

    # -- paths --------------------------------------------------------------

    @staticmethod
    def _seg(value: object) -> str:
        return urllib.parse.quote(str(value), safe="")

    # -- read-only endpoints ------------------------------------------------

    def version(self) -> dict:
        data = self._get("/version")
        return data if isinstance(data, dict) else {}

    def cluster_status(self) -> list:
        data = self._get("/cluster/status")
        return data if isinstance(data, list) else []

    def nodes(self) -> list:
        data = self._get("/nodes")
        return data if isinstance(data, list) else []

    def resources(self, resource_type: str = "vm") -> list:
        data = self._get("/cluster/resources", {"type": resource_type})
        return data if isinstance(data, list) else []

    def guest_config(self, node: str, guest_type: str, vmid: int) -> dict:
        data = self._get(f"/nodes/{self._seg(node)}/{self._seg(guest_type)}/{int(vmid)}/config")
        return data if isinstance(data, dict) else {}

    def set_guest_config(
        self,
        node: str,
        guest_type: str,
        vmid: int,
        *,
        values: dict | None = None,
        delete: list[str] | None = None,
    ):
        """Set or delete guest config keys. The guest must be stopped for direct changes."""
        data = {str(key): str(value) for key, value in (values or {}).items()}
        if delete:
            data["delete"] = ",".join(str(item) for item in delete)
        return self._put(f"/nodes/{self._seg(node)}/{self._seg(guest_type)}/{int(vmid)}/config", data)

    def guest_status(self, node: str, guest_type: str, vmid: int) -> dict:
        data = self._get(f"/nodes/{self._seg(node)}/{self._seg(guest_type)}/{int(vmid)}/status/current")
        return data if isinstance(data, dict) else {}

    def node_storage(self, node: str) -> list:
        data = self._get(f"/nodes/{self._seg(node)}/storage")
        return data if isinstance(data, list) else []

    def network(self, node: str) -> list:
        data = self._get(f"/nodes/{self._seg(node)}/network")
        return data if isinstance(data, list) else []

    def certificate_info(self, node: str) -> list:
        data = self._get(f"/nodes/{self._seg(node)}/certificates/info")
        return data if isinstance(data, list) else []

    # -- tasks --------------------------------------------------------------

    def task_status(self, node: str, upid: str) -> dict:
        data = self._get(f"/nodes/{self._seg(node)}/tasks/{self._seg(upid)}/status")
        return data if isinstance(data, dict) else {}

    def task_log(self, node: str, upid: str, *, start: int = 0, limit: int = 500) -> list:
        data = self._get(
            f"/nodes/{self._seg(node)}/tasks/{self._seg(upid)}/log",
            {"start": int(start), "limit": int(limit)},
        )
        return data if isinstance(data, list) else []

    # -- guest actions ------------------------------------------------------

    def shutdown_guest(self, node: str, guest_type: str, vmid: int, timeout: int = 180) -> str:
        data = self._post(
            f"/nodes/{self._seg(node)}/{self._seg(guest_type)}/{int(vmid)}/status/shutdown",
            {"timeout": int(timeout), "forceStop": 0},
        )
        return str(data or "")

    def start_guest(self, node: str, guest_type: str, vmid: int) -> str:
        data = self._post(f"/nodes/{self._seg(node)}/{self._seg(guest_type)}/{int(vmid)}/status/start")
        return str(data or "")

    def remote_migrate(
        self, node: str, guest_type: str, vmid: int, params: dict
    ) -> str:
        """Start a native Proxmox remote migration and return its task UPID."""
        data = self._post(
            f"/nodes/{self._seg(node)}/{self._seg(guest_type)}/{int(vmid)}/remote_migrate",
            params,
        )
        return str(data or "")
