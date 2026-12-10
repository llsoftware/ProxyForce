"""
ProxyForce — NCSI (Windows' "do I have internet?" indicator) helpers.

Three jobs:

  * web_probe() — what NCSI's active HTTP probe asks for and what it expects
    back, read from the registry. core/local_proxy answers that one request
    itself (see LocalForwardProxy.local_answers) so the verdict cannot depend on
    how the corporate proxy happens to treat a single GET at one instant.
  * interface_level() / interface_guid() — a native, subprocess-free read of
    what Windows currently believes about ONE adapter. Cheap enough to poll, so
    the engine can watch the ProxyForce adapter for its whole run instead of
    sampling it once at start.
  * restore()/current_state() — legacy. v2.2.2 briefly disabled
    EnableActiveProbing and saved the previous registry value here. Current
    versions keep active probing enabled; these remain only to restore a backup
    left by an interrupted older run and to report the value in diagnostics.

WHY THE VERDICT MATTERS (diagnosed 2026-12-09 from the NCSI Operational log):
  NCSI's passive detection can never rate the ProxyForce adapter above "Local"
  — every packet on a TUN comes from zero hops away — so the adapter only
  reaches "Internet" when an ACTIVE web probe succeeds. NCSI runs that probe
  when the adapter appears and roughly once more ~25 s later, then stops. If
  that one retry failed, the adapter stayed at "Local" indefinitely (11 days,
  2026-11-11 → 11-22, on the development machine). While it is "Local",
  Windows' own "internet connection" is whatever OTHER adapter still claims
  Internet, or nothing at all — which is exactly what the Mobile Hotspot shares
  from, so the hotspot either shared the physical NIC (traffic never entered
  the tunnel) or refused to turn on.
"""

import os
import json
import uuid
import ctypes
import winreg

_NCSI_KEY = r"SYSTEM\CurrentControlSet\Services\NlaSvc\Parameters\Internet"
_VALUE = "EnableActiveProbing"

# Stock Windows 10/11 values, used when the key or a value is missing.
_WEB_HOST_DEFAULT = "www.msftconnecttest.com"
_WEB_PATH_DEFAULT = "connecttest.txt"
_WEB_CONTENT_DEFAULT = "Microsoft Connect Test"

# NL_NETWORK_CONNECTIVITY_LEVEL_HINT (netioapi.h).
LEVEL_UNKNOWN = 0
LEVEL_NONE = 1
LEVEL_LOCAL = 2
LEVEL_INTERNET = 3
LEVEL_CONSTRAINED = 4
LEVEL_HIDDEN = 5
_LEVEL_NAMES = {
    LEVEL_UNKNOWN: "unknown", LEVEL_NONE: "no network", LEVEL_LOCAL: "local only",
    LEVEL_INTERNET: "Internet", LEVEL_CONSTRAINED: "Internet (constrained)",
    LEVEL_HIDDEN: "hidden",
}


def level_name(level) -> str:
    """Human-readable name for a connectivity level (None = could not be read)."""
    if level is None:
        return "unavailable"
    return _LEVEL_NAMES.get(level, f"level {level}")


def is_internet(level) -> bool:
    return level in (LEVEL_INTERNET, LEVEL_CONSTRAINED)


# ── active web probe ────────────────────────────────────────────────────────────

def web_probe():
    """Return (host, path, content) for NCSI's IPv4 active web probe.

    `path` always starts with "/". Read from the registry rather than hardcoded
    for the same reason the DNS probe is (singbox_controller._ncsi_dns_probe): a
    corporate image can retarget NCSI at an internal server."""
    host, path, content = _WEB_HOST_DEFAULT, _WEB_PATH_DEFAULT, _WEB_CONTENT_DEFAULT
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _NCSI_KEY) as k:
            def _read(name, fallback):
                try:
                    val = winreg.QueryValueEx(k, name)[0]
                    return str(val) if val else fallback
                except OSError:
                    return fallback
            host = _read("ActiveWebProbeHost", host)
            path = _read("ActiveWebProbePath", path)
            content = _read("ActiveWebProbeContent", content)
    except OSError:
        pass
    return host.strip(), "/" + path.strip().lstrip("/"), content


# ── native per-adapter state ────────────────────────────────────────────────────

class _ConnectivityHint(ctypes.Structure):
    _fields_ = [("level", ctypes.c_int), ("cost", ctypes.c_int),
                ("approaching_limit", ctypes.c_ubyte),
                ("over_limit", ctypes.c_ubyte), ("roaming", ctypes.c_ubyte)]


class _Guid(ctypes.Structure):
    _fields_ = [("d1", ctypes.c_ulong), ("d2", ctypes.c_ushort),
                ("d3", ctypes.c_ushort), ("d4", ctypes.c_ubyte * 8)]


def _alias_to_luid(alias: str):
    """NET_LUID for the adapter with this friendly name, or None."""
    luid = ctypes.c_ulonglong(0)
    rc = ctypes.windll.iphlpapi.ConvertInterfaceAliasToLuid(
        ctypes.c_wchar_p(alias), ctypes.byref(luid))
    return luid if rc == 0 else None


def interface_level(alias: str):
    """What Windows currently believes about ONE adapter: a LEVEL_* constant, or
    None if the adapter does not exist or the call is unavailable (it needs
    Windows 10 2004+). One in-process call — safe to poll."""
    try:
        luid = _alias_to_luid(alias)
        if luid is None:
            return None
        iph = ctypes.windll.iphlpapi
        idx = ctypes.c_ulong(0)
        if iph.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(idx)):
            return None
        hint = _ConnectivityHint()
        if iph.GetNetworkConnectivityHintForInterface(idx, ctypes.byref(hint)):
            return None
        return int(hint.level)
    except Exception:
        return None


def interface_guid(alias: str) -> str:
    """The adapter's interface GUID, lowercase and without braces ('' if the
    adapter does not exist). This is the id WinRT connection profiles and the
    ICS configuration store both use for it."""
    try:
        luid = _alias_to_luid(alias)
        if luid is None:
            return ""
        g = _Guid()
        if ctypes.windll.iphlpapi.ConvertInterfaceLuidToGuid(
                ctypes.byref(luid), ctypes.byref(g)):
            return ""
        return str(uuid.UUID(bytes_le=bytes(g)))
    except Exception:
        return ""


def _data_dir() -> str:
    base = os.environ.get("ProgramData", r"C:\ProgramData")
    return os.path.join(base, "ProxyForce")


def _backup_path() -> str:
    return os.path.join(_data_dir(), "ncsi_backup.json")


# ── snapshot / serialize ────────────────────────────────────────────────────────

def _snapshot() -> dict:
    """Read the current EnableActiveProbing value. {"value": None} means the value
    doesn't exist (Windows treats absence as enabled=1) — restore() must delete it
    again rather than writing a value that was never really there."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _NCSI_KEY) as k:
            try:
                val, typ = winreg.QueryValueEx(k, _VALUE)
                return {"value": [val, typ]}
            except FileNotFoundError:
                return {"value": None}
    except OSError:
        return {"value": None}


def _write_backup(snap: dict):
    try:
        os.makedirs(_data_dir(), exist_ok=True)
        with open(_backup_path(), "w", encoding="utf-8") as f:
            json.dump(snap, f)
    except Exception:
        pass


def _read_backup():
    try:
        with open(_backup_path(), "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def _clear_backup():
    try:
        os.remove(_backup_path())
    except OSError:
        pass


# ── public API ───────────────────────────────────────────────────────────────────

def _write_entry(entry):
    """Restore None (delete) or a saved [value, registry_type] pair."""
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _NCSI_KEY, 0,
                        winreg.KEY_SET_VALUE) as k:
        if entry is None:
            try:
                winreg.DeleteValue(k, _VALUE)
            except FileNotFoundError:
                pass
        else:
            val, typ = entry
            winreg.SetValueEx(k, _VALUE, 0, typ, val)


def restore() -> bool:
    """Restore the snapshotted EnableActiveProbing value (or delete it if it never
    existed). Idempotent: no backup -> no-op. Returns True if a restore ran."""
    snap = _read_backup()
    if snap is None:
        return False
    try:
        _write_entry(snap.get("value"))
    except OSError:
        pass
    _clear_backup()
    return True


def current_state() -> str:
    """One-line human-readable current NCSI active-probing state (for diagnostics)."""
    snap = _snapshot()
    entry = snap.get("value")
    if entry is None:
        return f"{_VALUE}=<not set> (default: active probing enabled)"
    return f"{_VALUE}={entry[0]}"
