"""Per-installation identity and heartbeat support for MonClub Access."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import socket
import threading
import time
from typing import Any, Callable, Mapping
import uuid

import requests

from app.core.secure_store import SecureStoreError, protect_bytes, unprotect_bytes


_log = logging.getLogger(__name__)
DEFAULT_REQUEST_TIMEOUT_SECONDS = 10
DEFAULT_HEARTBEAT_INTERVAL_SECONDS = 5 * 60
DEFAULT_RATE_LIMIT_BACKOFF_SECONDS = 5 * 60
TOKEN_REFRESH_LEAD_SECONDS = 60 * 60


@dataclass(frozen=True)
class PcCredentials:
    pc_uuid: str
    pc_secret: str


class PcCredentialStore:
    """Store one PC credential pair as a single DPAPI-protected file."""

    def __init__(
        self,
        path: Path | str | None = None,
        *,
        protect: Callable[[bytes], bytes] = protect_bytes,
        unprotect: Callable[[bytes], bytes] = unprotect_bytes,
    ) -> None:
        if path is None:
            from access.storage import get_access_storage_paths

            path = get_access_storage_paths().data_dir / "pc_identity.dat"
        self.path = Path(path)
        self._protect = protect
        self._unprotect = unprotect

    def load(self) -> PcCredentials | None:
        if not self.path.is_file():
            return None
        try:
            protected = self.path.read_bytes()
            plain = self._unprotect(protected)
            payload = json.loads(plain.decode("utf-8"))
            pc_uuid = str(payload.get("pcUuid") or "").strip()
            pc_secret = str(payload.get("pcSecret") or "").strip()
            if not pc_uuid or not pc_secret:
                return None
            return PcCredentials(pc_uuid=pc_uuid, pc_secret=pc_secret)
        except Exception as exc:
            _log.warning("PC credential store is unreadable; returning first-run state: %s", exc)
            return None

    def save(self, credentials: PcCredentials) -> None:
        if not credentials.pc_uuid.strip() or not credentials.pc_secret.strip():
            raise ValueError("Both pcUuid and pcSecret are required")

        plain = json.dumps(
            {"pcUuid": credentials.pc_uuid, "pcSecret": credentials.pc_secret},
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        protected = self._protect(plain)
        if not protected or protected == plain:
            raise SecureStoreError("DPAPI did not produce a protected credential blob")

        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary_path = self.path.with_name(f"{self.path.name}.tmp")
        try:
            temporary_path.write_bytes(protected)
            os.replace(temporary_path, self.path)
        finally:
            try:
                temporary_path.unlink(missing_ok=True)
            except OSError:
                pass


class PcIdentityApiError(RuntimeError):
    def __init__(
        self,
        *,
        status_code: int,
        code: str,
        message: str,
        details: Mapping[str, Any] | None = None,
        retry_after_seconds: int | None = None,
    ) -> None:
        super().__init__(message or code or f"HTTP {status_code}")
        self.status_code = int(status_code)
        self.code = str(code or "")
        self.details = dict(details or {})
        self.retry_after_seconds = retry_after_seconds


def _error_fields(payload: Any) -> tuple[str, str, dict[str, Any]]:
    if not isinstance(payload, dict):
        return "", str(payload or ""), {}
    nested_error = payload.get("error")
    nested = nested_error if isinstance(nested_error, dict) else {}
    code = str(
        payload.get("code")
        or payload.get("errorCode")
        or nested.get("code")
        or nested.get("errorCode")
        or ""
    ).strip()
    message_value = payload.get("message") or nested.get("message")
    if not message_value and isinstance(nested_error, str):
        message_value = nested_error
    message = str(message_value or code or "Backend request failed")
    details_value = payload.get("details") or nested.get("details")
    details = dict(details_value) if isinstance(details_value, dict) else {}
    return code, message, details


def _retry_after_seconds(headers: Mapping[str, Any]) -> int | None:
    value = str(headers.get("Retry-After") or "").strip()
    if not value:
        return None
    try:
        return max(0, int(float(value)))
    except (TypeError, ValueError):
        return None


class PcIdentityApiClient:
    def __init__(
        self,
        *,
        base_url: str,
        session: Any | None = None,
        timeout_seconds: int = DEFAULT_REQUEST_TIMEOUT_SECONDS,
    ) -> None:
        self._base_url = str(base_url).rstrip("/")
        self._session = session or requests.Session()
        self._timeout_seconds = max(1, int(timeout_seconds))

    def _request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        payload: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        headers = {"Accept": "application/json"}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"Bearer {token}"
        kwargs: dict[str, Any] = {"headers": headers, "timeout": self._timeout_seconds}
        if payload is not None:
            kwargs["json"] = dict(payload)
        response = self._session.request(method, f"{self._base_url}/api/v1{path}", **kwargs)
        try:
            body = response.json()
        except Exception:
            body = {}
        if not (200 <= int(response.status_code) < 300):
            code, message, details = _error_fields(body)
            raise PcIdentityApiError(
                status_code=int(response.status_code),
                code=code,
                message=message,
                details=details,
                retry_after_seconds=_retry_after_seconds(response.headers),
            )
        if not isinstance(body, dict):
            raise PcIdentityApiError(
                status_code=int(response.status_code),
                code="ACCESS_PC_INVALID_RESPONSE",
                message="Backend returned an invalid PC identity response",
            )
        return body

    def list_pcs(self, *, gym_token: str) -> dict[str, Any]:
        return self._request("GET", "/manager/gym/access/v1/pcs", token=gym_token)

    def register_pc(
        self,
        *,
        gym_token: str,
        name: str,
        mac: str | None = None,
        hostname: str | None = None,
        app_version: str | None = None,
    ) -> dict[str, Any]:
        payload = {"name": name}
        optional = {"mac": mac, "hostname": hostname, "appVersion": app_version}
        payload.update({key: value for key, value in optional.items() if value})
        return self._request(
            "POST",
            "/manager/gym/access/v1/pcs/register",
            token=gym_token,
            payload=payload,
        )

    def adopt_pc(self, *, gym_token: str, pc_id: int) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/manager/gym/access/v1/pcs/{int(pc_id)}/adopt",
            token=gym_token,
            payload={},
        )

    def revoke_pc(self, *, gym_token: str, pc_id: int) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/manager/gym/access/v1/pcs/{int(pc_id)}/revoke",
            token=gym_token,
            payload={},
        )

    def mint_token(self, credentials: PcCredentials) -> dict[str, Any]:
        return self._request(
            "POST",
            "/public/access/v1/pc/token",
            payload={"pcUuid": credentials.pc_uuid, "pcSecret": credentials.pc_secret},
        )

    def send_heartbeat(self, *, pc_token: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST",
            "/public/access/v1/pc/heartbeat",
            token=pc_token,
            payload=payload,
        )


def _default_hostname() -> str:
    try:
        return socket.gethostname().strip()
    except Exception:
        return ""


def _default_mac() -> str:
    try:
        value = uuid.getnode()
        return ":".join(f"{value:012X}"[index : index + 2] for index in range(0, 12, 2))
    except Exception:
        return ""


def _iso_utc(epoch_seconds: float | None) -> str | None:
    if epoch_seconds is None:
        return None
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat().replace("+00:00", "Z")


class PcIdentityService:
    def __init__(
        self,
        *,
        credential_store: Any,
        api_client: Any,
        gym_token_provider: Callable[[], Any],
        app_version_provider: Callable[[], str] = lambda: "",
        hostname_provider: Callable[[], str] = _default_hostname,
        mac_provider: Callable[[], str] = _default_mac,
        heartbeat_payload_provider: Callable[[], Mapping[str, Any]] = lambda: {},
        heartbeat_response_handler: Callable[[Mapping[str, Any]], None] = lambda _r: None,
        clock: Callable[[], float] = time.time,
        logger: logging.Logger = _log,
    ) -> None:
        self._store = credential_store
        self._api = api_client
        self._gym_token_provider = gym_token_provider
        self._app_version_provider = app_version_provider
        self._hostname_provider = hostname_provider
        self._mac_provider = mac_provider
        self._heartbeat_payload_provider = heartbeat_payload_provider
        self._heartbeat_response_handler = heartbeat_response_handler
        self._clock = clock
        self._logger = logger
        self._lock = threading.RLock()
        self._credentials: PcCredentials | None = self._store.load()
        self._pc_token: str | None = None
        self._token_expires_at: float | None = None
        self._state = "active" if self._credentials else "first_run"
        self._last_heartbeat_at: float | None = None
        self._last_error: str | None = None
        self._backoff_until = 0.0
        self._invalid_token_failures = 0

    def _gym_token(self) -> str:
        value = self._gym_token_provider()
        token = str(getattr(value, "token", value) or "").strip()
        if not token:
            raise PcIdentityApiError(
                status_code=401,
                code="ACCESS_PC_GYM_AUTH_REQUIRED",
                message="Gym authentication is required",
            )
        return token

    @staticmethod
    def _credentials_from_response(payload: Mapping[str, Any]) -> PcCredentials:
        credentials = PcCredentials(
            pc_uuid=str(payload.get("pcUuid") or "").strip(),
            pc_secret=str(payload.get("pcSecret") or "").strip(),
        )
        if not credentials.pc_uuid or not credentials.pc_secret:
            raise PcIdentityApiError(
                status_code=502,
                code="ACCESS_PC_INVALID_RESPONSE",
                message="Backend omitted PC credentials",
            )
        return credentials

    def list_pcs(self) -> dict[str, Any]:
        return self._api.list_pcs(gym_token=self._gym_token())

    def register(self, *, name: str) -> dict[str, Any]:
        normalized_name = str(name or "").strip()
        if not normalized_name:
            raise ValueError("PC name is required")
        payload = self._api.register_pc(
            gym_token=self._gym_token(),
            name=normalized_name,
            mac=self._mac_provider() or None,
            hostname=self._hostname_provider() or None,
            app_version=self._app_version_provider() or None,
        )
        return self._accept_credentials(payload)

    def adopt(self, *, pc_id: int) -> dict[str, Any]:
        payload = self._api.adopt_pc(gym_token=self._gym_token(), pc_id=int(pc_id))
        return self._accept_credentials(payload)

    def _accept_credentials(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        credentials = self._credentials_from_response(payload)
        self._store.save(credentials)
        with self._lock:
            self._credentials = credentials
            self._pc_token = None
            self._token_expires_at = None
            self._state = "active"
            self._last_error = None
            self._backoff_until = 0.0
            self._invalid_token_failures = 0
        try:
            self.ensure_token()
        except Exception as exc:
            self._logger.warning("PC registered but first token mint failed: %s", exc)
        result = dict(payload)
        result["tokenReady"] = bool(self._pc_token)
        return result

    def ensure_token(self) -> str | None:
        with self._lock:
            if self._state in {"revoked", "invalid_credentials", "invalid_token"}:
                return None
            credentials = self._credentials
            if credentials is None:
                self._state = "first_run"
                return None
            now = self._clock()
            if (
                self._pc_token
                and self._token_expires_at is not None
                and now < self._token_expires_at - TOKEN_REFRESH_LEAD_SECONDS
            ):
                return self._pc_token
            try:
                response = self._api.mint_token(credentials)
                token = str(response.get("token") or "").strip()
                expires_in = int(response.get("expiresInSeconds") or 0)
                if not token or expires_in <= 0:
                    raise PcIdentityApiError(
                        status_code=502,
                        code="ACCESS_PC_INVALID_RESPONSE",
                        message="Backend returned an invalid PC token",
                    )
                self._pc_token = token
                self._token_expires_at = now + expires_in
                self._state = "active"
                self._last_error = None
                return token
            except PcIdentityApiError as exc:
                if exc.code == "ACCESS_PC_REVOKED":
                    self._state = "revoked"
                elif exc.code == "ACCESS_PC_INVALID_CREDENTIALS":
                    self._state = "invalid_credentials"
                self._last_error = str(exc)
                raise

    def invalidate_token(self) -> None:
        """P3b-2: the server closed the notice socket with 4001 (token expired): mint anew
        at the next ``ensure_token`` instead of reusing the cached one."""
        with self._lock:
            self._pc_token = None
            self._token_expires_at = None

    def heartbeat_once(self) -> bool:
        """Attempt one heartbeat without allowing any failure to escape."""

        try:
            with self._lock:
                if self._state in {"revoked", "invalid_credentials", "invalid_token"}:
                    return False
                if self._clock() < self._backoff_until:
                    return False

            token = self.ensure_token()
            if not token:
                return False
            payload = dict(self._heartbeat_payload_provider())
            response = self._api.send_heartbeat(pc_token=token, payload=payload)
            try:
                self._heartbeat_response_handler(response)
            except Exception:
                self._logger.warning("PC heartbeat response handler failed", exc_info=True)
            with self._lock:
                self._last_heartbeat_at = self._clock()
                self._last_error = None
                self._invalid_token_failures = 0
                self._state = "active"
            return True
        except PcIdentityApiError as exc:
            with self._lock:
                self._last_error = str(exc)
                if exc.code == "ACCESS_PC_REVOKED":
                    self._state = "revoked"
                    self._pc_token = None
                    self._token_expires_at = None
                elif exc.code == "ACCESS_PC_INVALID_CREDENTIALS":
                    self._state = "invalid_credentials"
                    self._pc_token = None
                    self._token_expires_at = None
                elif exc.code == "ACCESS_PC_TOKEN_INVALID":
                    self._invalid_token_failures += 1
                    self._pc_token = None
                    self._token_expires_at = None
                    if self._invalid_token_failures >= 2:
                        self._state = "invalid_token"
                elif exc.status_code == 429:
                    retry_seconds = (
                        exc.retry_after_seconds
                        if exc.retry_after_seconds is not None
                        else DEFAULT_RATE_LIMIT_BACKOFF_SECONDS
                    )
                    self._backoff_until = self._clock() + max(1, retry_seconds)
            self._logger.warning("PC heartbeat rejected (%s): %s", exc.code or exc.status_code, exc)
            return False
        except Exception as exc:
            with self._lock:
                self._last_error = str(exc)
            self._logger.warning("PC heartbeat failed without affecting access control: %s", exc)
            return False

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "registered": self._credentials is not None,
                "state": self._state,
                "pcUuid": self._credentials.pc_uuid if self._credentials else None,
                "tokenReady": bool(self._pc_token),
                "tokenExpiresAt": _iso_utc(self._token_expires_at),
                "lastHeartbeatAt": _iso_utc(self._last_heartbeat_at),
                "lastError": self._last_error,
            }


def _failed_pin_count(value: Any) -> int:
    if isinstance(value, (list, tuple, set, dict)):
        return len(value)
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _device_mode(device: Mapping[str, Any], default: str = "DEVICE") -> str:
    value = str(device.get("accessDataMode") or device.get("access_data_mode") or default).upper()
    return value if value in {"DEVICE", "AGENT", "ULTRA"} else default


# totp_roster_check_counts() key -> heartbeat key. Verdict counts only (guide §3.1b).
_QR_ROSTER_REPORT_KEYS = (
    ("in_roster", "inRoster"),
    ("in_roster_by_account", "inRosterByAccount"),
    ("not_in_roster", "notInRoster"),
    ("roster_empty", "rosterEmpty"),
    ("roster_behind", "rosterBehind"),
    ("refused", "refused"),
)


def _qr_roster_check_report() -> dict[str, Any] | None:
    """The QR roster-check counts since this process started, for the heartbeat.

    Only the verdict counts and when they started -- no member id, name or credential.
    ``since`` goes out in UTC ``Z`` form, the shape the heartbeat's ``lastSyncAt`` has
    always had. Anything unreadable returns None and the key is left out whole.
    """
    try:
        from app.core.access_verification import totp_roster_check_counts

        counts = totp_roster_check_counts()
        since = datetime.fromisoformat(str(counts["since"]))
        if since.tzinfo is None:
            since = since.astimezone()
        report: dict[str, Any] = {
            "since": since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        for source_key, wire_key in _QR_ROSTER_REPORT_KEYS:
            value = counts[source_key]
            if isinstance(value, bool) or not isinstance(value, int):
                return None
            report[wire_key] = value
        return report
    except Exception:
        return None


def _report_held_turnstiles(devices: dict[int, dict[str, Any]]) -> None:
    """A turnstile the Erase wizard holds (``device_hold``: loaded from the durable hold at
    start-up, so this survives a restart; EVERY turnstile while the holds could not be read)
    writes nothing until Refill: every member its refill would write is waiting. So its line
    carries ``held: true`` and ``failedPins`` = that roster's size, recomputed at each heartbeat
    from memory (lane 1b, review F0/F7/F14/F26) -- the pass that would count it cannot run while
    held, and the worker's own figure would read 0. Unknown size: the figure is left as it is.
    Only held lines get the key. Never raises."""
    try:
        from app.core import device_hold
        from app.core.erase_wizard import held_waiting_count
    except Exception:
        return
    for device_id, line in devices.items():
        try:
            if not device_hold.is_held(device_id) or line.get("mode") == "AGENT":
                # AGENT: no engine writes a pin to it (§3.10), so no hold concerns it.
                continue
            line["held"] = True
            waiting = held_waiting_count(device_id)
            if waiting is not None:
                line["failedPins"] = _failed_pin_count(waiting)
        except Exception:
            continue


def build_heartbeat_payload(app: Any) -> dict[str, Any]:
    """Build telemetry only from existing in-memory app snapshots."""

    try:
        app_version = str(app._update_manager.get_current_version() or "0.0.0")
    except Exception:
        app_version = "0.0.0"

    devices: dict[int, dict[str, Any]] = {}
    try:
        from app.core.db import peek_sync_cache

        cache = peek_sync_cache()
        for raw_device in list(getattr(cache, "devices", []) or []):
            if not isinstance(raw_device, dict):
                continue
            try:
                device_id = int(raw_device.get("id"))
            except (TypeError, ValueError):
                continue
            devices[device_id] = {
                "gymDeviceId": device_id,
                "reachable": False,
                "failedPins": _failed_pin_count(raw_device.get("failedPins")),
                "mode": _device_mode(raw_device),
            }
    except Exception:
        pass

    try:
        agent_snapshot = app._agent_engine.get_status_snapshot()
        for raw_id, snapshot in dict(agent_snapshot or {}).items():
            device_id = int(raw_id)
            current = devices.setdefault(
                device_id,
                {"gymDeviceId": device_id, "reachable": False, "failedPins": 0, "mode": "AGENT"},
            )
            current["mode"] = "AGENT"
            current["reachable"] = bool((snapshot or {}).get("connected"))
            current["failedPins"] = _failed_pin_count((snapshot or {}).get("failedPins"))
    except Exception:
        pass

    try:
        ultra_snapshot = app._ultra_engine.get_status()
        for raw_id, snapshot in dict((ultra_snapshot or {}).get("devices") or {}).items():
            device_id = int(raw_id)
            current = devices.setdefault(
                device_id,
                {"gymDeviceId": device_id, "reachable": False, "failedPins": 0, "mode": "ULTRA"},
            )
            current["mode"] = "ULTRA"
            current["reachable"] = bool((snapshot or {}).get("connected"))
            failed = (snapshot or {}).get("failedPins", (snapshot or {}).get("failed_pins"))
            current["failedPins"] = _failed_pin_count(failed)
    except Exception:
        pass

    # Guarded here too, like the three blocks above (lane 1c, review F7): the v1 heartbeat is live
    # for every gym, and a payload that raises sends nothing -- the PC would look silent.
    try:
        _report_held_turnstiles(devices)
    except Exception:
        pass

    payload: dict[str, Any] = {
        "appVersion": app_version,
        "lastSyncAt": getattr(app, "_last_sync_at", None),
        "lastSyncOk": bool(getattr(app, "_last_sync_ok", False)),
        "turnstiles": [devices[device_id] for device_id in sorted(devices)],
    }
    qr_roster_check = _qr_roster_check_report()
    if qr_roster_check is not None:
        payload["qrRosterCheck"] = qr_roster_check
    clock_offset = _clock_offset_report()
    if clock_offset is not None:
        payload["clockOffset"] = clock_offset
    try:
        platform_report = _platform_report()
    except Exception:
        platform_report = None
    if platform_report is not None:
        payload["platform"] = platform_report
    return payload


# The longest string ``_platform_report`` sends per field; the backend keeps up to 32 characters.
_PLATFORM_FIELD_MAX = 32
# The last COMPLETE report (all four keys). A failed or partial read is never cached, so one
# transient failure does not silence the report for the life of the process.
_platform_cache: dict[str, Any] | None = None


def _bounded_platform_text(value: Any) -> str | None:
    text = str(value or "").strip()
    return text[:_PLATFORM_FIELD_MAX] if text else None


def _machine_architecture() -> str:
    import platform

    machine = platform.machine()
    if machine or os.name != "nt":
        return machine

    # A service or sandbox can strip PROCESSOR_ARCHITECTURE and PROCESSOR_ARCHITEW6432.
    # Read the machine-level value; this Python process may be 32-bit on a 64-bit OS.
    import winreg

    with winreg.OpenKey(
        winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"
    ) as environment:
        value, _ = winreg.QueryValueEx(environment, "PROCESSOR_ARCHITECTURE")
    return value if isinstance(value, str) else ""


def _read_platform() -> dict[str, Any]:
    """The Windows this PC runs and the bitness of this Python, each field read on its own:
    one that raises or is empty is left out, the others still go.

    ``platform.machine()`` honours ``PROCESSOR_ARCHITEW6432``, so the 32-bit Access Python on
    64-bit Windows reports ``AMD64``; ``x86`` means 32-bit Windows. ``platform.version()`` is
    ``major.minor.build`` (``10.0.26200``; build >= 22000 is Windows 11, ``6.3.x`` Windows 8.1).
    On Python 3.11 both go through ``platform.uname()``, which runs ``cmd /c ver`` once per
    process and caches it; ``app.py``'s start-up ``platform_summary()`` log line already does."""
    import platform

    from app.core.arch import is_64bit_python

    report: dict[str, Any] = {}
    for key, reader in (
        ("osArch", _machine_architecture),
        ("osVersion", platform.version),
        ("osRelease", platform.release),
    ):
        try:
            value = _bounded_platform_text(reader())
        except Exception:
            value = None
        if value is not None:
            report[key] = value
    try:
        report["pythonBits"] = 64 if is_64bit_python() else 32
    except Exception:
        pass
    return report


def _platform_report() -> dict[str, Any] | None:
    """``{osArch, osVersion, osRelease, pythonBits}`` for the heartbeat, or None when nothing
    could be read (the key is then left out). Why: a Python 3.14 / 64-bit Access build cannot
    start on 32-bit Windows or on Windows older than 10, and this is how the fleet is known
    before one ships. Names the machine's software only. A backend without the field ignores
    the key (Jackson's default, guide §3.1b)."""
    global _platform_cache
    cached = _platform_cache
    if cached is not None:
        return dict(cached)
    try:
        report = _read_platform()
    except Exception:
        return None
    if not report:
        return None
    if len(report) == 4:
        _platform_cache = dict(report)
    return report


def _clock_offset_report() -> dict[str, Any] | None:
    """P3b-2 (owner decision 5a): the PC's measured offset to the server clock
    ``{offsetSec, samples, source}`` (+ ``ageSec``, lane 1: a view over the samples of the last
    30 minutes, server_clock.report) -- ``offsetSec`` = server - PC, seconds. Absent before the
    first measurement. Backend main c7d4b532's HeartbeatRequest has no field for it; Jackson's
    default drops an unknown key (guide §3.1b), so an old backend ignores it."""
    try:
        from app.core.v2.runtime import default_clock

        clock = default_clock()
        return clock.report() if clock is not None else None
    except Exception:
        return None


class PcHeartbeatWorker:
    def __init__(
        self,
        *,
        service: PcIdentityService,
        interval_seconds: float = DEFAULT_HEARTBEAT_INTERVAL_SECONDS,
        logger: logging.Logger = _log,
    ) -> None:
        self._service = service
        self.interval_seconds = float(interval_seconds)
        self._logger = logger
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def thread_name(self) -> str:
        return "pc-heartbeat"

    @property
    def is_daemon(self) -> bool:
        return True if self._thread is None else self._thread.daemon

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, name=self.thread_name, daemon=True)
        self._thread.start()

    def wake(self) -> None:
        self._wake_event.set()

    def stop(self, *, timeout: float = 2.0) -> None:
        self._stop_event.set()
        self._wake_event.set()
        if self._thread is not None:
            self._thread.join(timeout=max(0.0, timeout))

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self._service.heartbeat_once()
            except Exception as exc:
                self._logger.warning("Unexpected PC heartbeat worker failure: %s", exc)
            self._wake_event.wait(timeout=max(1.0, self.interval_seconds))
            self._wake_event.clear()


_runtime_lock = threading.RLock()


def _heartbeat_payload_after_date_check(app: Any) -> Any:
    """P3b-1: every heartbeat first lets the app apply a new gym date (a read-only precheck
    unless the date moved), so the payload never reports yesterday's roster. The date check
    must never cost the heartbeat."""
    check = getattr(app, "_maybe_apply_date_flips", None)
    if callable(check):
        try:
            check("heartbeat")
        except Exception as exc:
            try:
                getattr(app, "logger", _log).debug("[PC-IDENTITY] heartbeat date check failed: %s", exc)
            except Exception:
                pass
    return build_heartbeat_payload(app)


def get_pc_identity_service(app: Any) -> PcIdentityService:
    with _runtime_lock:
        existing = getattr(app, "_pc_identity_service", None)
        if isinstance(existing, PcIdentityService):
            return existing

        from access.store import load_auth_token
        from app.core.app_const import MONCLUB_BASE_URL
        from app.core import refused_info
        from app.core import desk_notify

        def heartbeat_response(response):
            refused_info.on_heartbeat_response(response)
            desk_notify.on_heartbeat_response(response)

        service = PcIdentityService(
            credential_store=PcCredentialStore(),
            api_client=PcIdentityApiClient(base_url=MONCLUB_BASE_URL),
            gym_token_provider=load_auth_token,
            app_version_provider=lambda: str(app._update_manager.get_current_version() or "0.0.0"),
            heartbeat_payload_provider=lambda: _heartbeat_payload_after_date_check(app),
            heartbeat_response_handler=heartbeat_response,
            logger=getattr(app, "logger", _log),
        )
        app._pc_identity_service = service
        return service


def start_pc_identity_runtime(app: Any) -> PcHeartbeatWorker:
    with _runtime_lock:
        existing = getattr(app, "_pc_heartbeat_worker", None)
        if isinstance(existing, PcHeartbeatWorker):
            existing.start()
            return existing
        worker = PcHeartbeatWorker(
            service=get_pc_identity_service(app),
            logger=getattr(app, "logger", _log),
        )
        app._pc_heartbeat_worker = worker
        worker.start()
        return worker


def wake_pc_identity_runtime(app: Any) -> None:
    worker = getattr(app, "_pc_heartbeat_worker", None)
    if isinstance(worker, PcHeartbeatWorker):
        worker.wake()


__all__ = [
    "DEFAULT_HEARTBEAT_INTERVAL_SECONDS",
    "DEFAULT_REQUEST_TIMEOUT_SECONDS",
    "PcCredentialStore",
    "PcCredentials",
    "PcHeartbeatWorker",
    "PcIdentityApiClient",
    "PcIdentityApiError",
    "PcIdentityService",
    "SecureStoreError",
    "TOKEN_REFRESH_LEAD_SECONDS",
    "build_heartbeat_payload",
    "get_pc_identity_service",
    "start_pc_identity_runtime",
    "wake_pc_identity_runtime",
]
