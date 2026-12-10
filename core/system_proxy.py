"""
ProxyForce — Windows system-proxy takeover.

ProxyForce is a TRANSPARENT interceptor: it captures traffic at the network layer
(the TUN) and forwards it to the corporate proxy itself. Windows also has an
EXPLICIT proxy mechanism, in two independent places:

  * WinINET — the per-user proxy in Settings ▸ Network ▸ Proxy
    (HKCU\\…\\Internet Settings: ProxyEnable / ProxyServer / AutoConfigURL).
    Honored by browsers, Office, most desktop apps.
  * WinHTTP — the per-machine proxy set via `netsh winhttp set proxy`
    (HKLM\\…\\Connections\\WinHttpSettings, a binary blob). Honored by services
    and system components.

Any app that honors either of those sends its traffic STRAIGHT to the configured
proxy, bypassing the TUN entirely — the two mechanisms cannot coexist for the
same app. So to capture EVERYTHING regardless of whether an app cooperates,
ProxyForce must OWN the system proxy while it runs: snapshot the current config,
disable it (every app then falls back to "direct" → into the TUN → forwarded to
the corporate proxy by us), and restore the exact original on stop.

The snapshot is also written to disk (proxy_backup.json) so a crashed run can be
rolled back on the next start — the original is never lost.
"""

import os
import json
import ctypes
import logging
import winreg
import subprocess

from core import takeover_state

_LOG = logging.getLogger("proxyforce.system_proxy")

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

# WinINET per-user proxy.
_INET_SETTINGS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
_INET_VALUES = ("ProxyEnable", "ProxyServer", "ProxyOverride", "AutoConfigURL")

# WinHTTP per-machine proxy (binary blob).
_WINHTTP_CONN = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections"
_WINHTTP_VALUE = "WinHttpSettings"


def _data_dir() -> str:
    base = os.environ.get("ProgramData", r"C:\ProgramData")
    return os.path.join(base, "ProxyForce")


def _backup_path() -> str:
    return os.path.join(_data_dir(), "proxy_backup.json")


# ── snapshot / serialize ──────────────────────────────────────────────────────

def _snapshot() -> dict:
    """Read the current WinINET + WinHTTP proxy config into a JSON-safe dict.

    A part that cannot be READ is recorded as such, never as "nothing set":
    "wininet" is None, and "winhttp" is left out of the dict altogether (None
    there means the value genuinely does not exist). Restoring an unreadable
    part used to switch the proxy off and delete the real settings."""
    snap = {"wininet": None}
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INET_SETTINGS) as k:
            wi = {}
            for name in _INET_VALUES:
                try:
                    val, typ = winreg.QueryValueEx(k, name)
                    wi[name] = [val, typ]
                except FileNotFoundError:
                    wi[name] = None
            snap["wininet"] = wi
    except OSError:
        pass
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _WINHTTP_CONN) as k:
            try:
                val, typ = winreg.QueryValueEx(k, _WINHTTP_VALUE)
                # REG_BINARY → hex string for JSON.
                snap["winhttp"] = [bytes(val).hex(), typ]
            except FileNotFoundError:
                snap["winhttp"] = None
    except OSError:
        pass
    return snap


def _wininet_proxy_on(snap: dict) -> str:
    """Return the proxy server string if WinINET proxy was enabled, else ''."""
    wi = snap.get("wininet") or {}
    en = wi.get("ProxyEnable")
    srv = wi.get("ProxyServer")
    if en and en[0] and srv and srv[0]:
        return str(srv[0])
    pac = wi.get("AutoConfigURL")
    if pac and pac[0]:
        return f"PAC {pac[0]}"
    return ""


# ── disable / restore ─────────────────────────────────────────────────────────

def _disable():
    """Turn off WinINET (per-user) and WinHTTP (per-machine) proxies."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INET_SETTINGS, 0,
                            winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            # AutoConfigURL (PAC) is NOT gated by ProxyEnable — must be removed
            # explicitly or PAC-driven apps keep using the old proxy.
            for name in ("ProxyServer", "AutoConfigURL"):
                try:
                    winreg.DeleteValue(k, name)
                except FileNotFoundError:
                    pass
    except OSError:
        pass
    # WinHTTP → direct.
    try:
        subprocess.run(["netsh", "winhttp", "reset", "proxy"],
                       capture_output=True, creationflags=_NO_WINDOW, timeout=15)
    except Exception:
        pass
    _broadcast()


def _restore(snap: dict):
    """Write a restore PLAN back. Only what is in it is touched: a WinINET value
    that is left out, or a plan with no "winhttp" key, stays exactly as it is."""
    wi = snap.get("wininet") or {}
    if wi:
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INET_SETTINGS, 0,
                                winreg.KEY_SET_VALUE) as k:
                for name, entry in wi.items():
                    if entry is None:
                        if name == "ProxyEnable":
                            winreg.SetValueEx(k, name, 0, winreg.REG_DWORD, 0)
                        else:
                            try:
                                winreg.DeleteValue(k, name)
                            except FileNotFoundError:
                                pass
                    else:
                        val, typ = entry
                        winreg.SetValueEx(k, name, 0, typ, val)
        except OSError:
            pass
    if "winhttp" in snap:
        wh = snap["winhttp"]
        if wh is not None:
            try:
                blob_hex, typ = wh
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _WINHTTP_CONN, 0,
                                    winreg.KEY_SET_VALUE) as k:
                    winreg.SetValueEx(k, _WINHTTP_VALUE, 0, typ, bytes.fromhex(blob_hex))
            except OSError:
                pass
        else:
            try:
                subprocess.run(["netsh", "winhttp", "reset", "proxy"],
                               capture_output=True, creationflags=_NO_WINDOW, timeout=15)
            except Exception:
                pass
    _broadcast()


# ── deciding what is the original, and what may be put back ───────────────────
# See core/takeover_state for the reasoning; this is the same three decisions for
# the proxy settings' own shape.

_SERVER_GROUP = ("ProxyEnable", "ProxyServer", "ProxyOverride")


def _val(entry):
    return entry[0] if entry else None


def _blob_mentions(winhttp_entry, server: str) -> bool:
    """Does a saved WinHTTP settings blob name `server` as its proxy?"""
    try:
        return bool(server) and server.encode("ascii") in bytes.fromhex(winhttp_entry[0])
    except Exception:
        return False


def _fresh_original(current: dict, server: str) -> dict:
    """The original to record when nothing is saved yet. Settings that already
    point at `server` — ProxyForce's own listener — are not anybody's choice:
    they are left over from a run whose saved state was lost. Recording them
    would make every later Stop "restore" a proxy nothing is listening on, so
    they are recorded as "no proxy" instead."""
    original = {}
    wi = current.get("wininet")
    if wi is None:
        original["wininet"] = None
    else:
        wi = dict(wi)
        if server and _val(wi.get("ProxyServer")) == server:
            _LOG.warning("system proxy already points at ProxyForce (%s) with no "
                         "saved original — recording 'no proxy' as the original",
                         server)
            wi["ProxyEnable"] = [0, winreg.REG_DWORD]
            wi["ProxyServer"] = None
            wi["ProxyOverride"] = None
        original["wininet"] = wi
    if "winhttp" in current:
        wh = current["winhttp"]
        original["winhttp"] = None if (wh and _blob_mentions(wh, server)) else wh
    return original


def _adopt(original: dict, old_applied, current: dict, server: str) -> dict:
    """Bring a saved original up to date at the start of a new run (the previous
    one was killed before it could restore). Whatever is live now and is not what
    ProxyForce wrote was set by someone else since — an administrator, a policy,
    the user — and is what must come back on Stop."""
    if not old_applied:
        return original         # saved by an older version: nothing to compare
    out = dict(original)
    wi_o, wi_a, wi_c = (original.get("wininet"), old_applied.get("wininet"),
                        current.get("wininet"))
    if wi_o and wi_a and wi_c:
        wi_new = dict(wi_o)
        ours = {server, _val(wi_a.get("ProxyServer"))}
        if any(_val(wi_c.get(n)) != _val(wi_a.get(n))
               for n in ("ProxyEnable", "ProxyServer")):
            for n in _SERVER_GROUP:
                wi_new[n] = wi_c.get(n)
            if _val(wi_new.get("ProxyServer")) in ours:
                wi_new["ProxyServer"] = None
                wi_new["ProxyOverride"] = None
        if _val(wi_c.get("AutoConfigURL")) != _val(wi_a.get("AutoConfigURL")):
            wi_new["AutoConfigURL"] = wi_c.get("AutoConfigURL")
        out["wininet"] = wi_new
    if ("winhttp" in original and "winhttp" in old_applied and "winhttp" in current
            and current["winhttp"] != old_applied["winhttp"]
            and not (current["winhttp"] and _blob_mentions(current["winhttp"], server))):
        out["winhttp"] = current["winhttp"]
    return out


def _plan_restore(original: dict, applied, current: dict):
    """(plan, left): what to write back on Stop, and which parts are being left
    alone because they no longer hold what ProxyForce wrote."""
    if not applied:
        return original, []
    plan, left = {}, []
    wi_o, wi_a, wi_c = (original.get("wininet"), applied.get("wininet"),
                        current.get("wininet"))
    if wi_o:
        if not wi_a or not wi_c:
            plan["wininet"] = dict(wi_o)
        else:
            part = {}
            if all(_val(wi_c.get(n)) == _val(wi_a.get(n))
                   for n in ("ProxyEnable", "ProxyServer")):
                part.update({n: wi_o[n] for n in _SERVER_GROUP if n in wi_o})
            else:
                left.append("proxy server")
            if _val(wi_c.get("AutoConfigURL")) == _val(wi_a.get("AutoConfigURL")):
                if "AutoConfigURL" in wi_o:
                    part["AutoConfigURL"] = wi_o["AutoConfigURL"]
            else:
                left.append("automatic configuration script")
            plan["wininet"] = part
    if "winhttp" in original:
        if ("winhttp" in applied and "winhttp" in current
                and current["winhttp"] != applied["winhttp"]):
            left.append("WinHTTP proxy")
        else:
            plan["winhttp"] = original["winhttp"]
    return plan, left


def _broadcast():
    """Tell running WinINET apps the proxy config changed (so they re-read it)."""
    try:
        INTERNET_OPTION_SETTINGS_CHANGED = 39
        INTERNET_OPTION_REFRESH = 37
        wininet = ctypes.windll.wininet
        wininet.InternetSetOptionW(0, INTERNET_OPTION_SETTINGS_CHANGED, 0, 0)
        wininet.InternetSetOptionW(0, INTERNET_OPTION_REFRESH, 0, 0)
    except Exception:
        pass


# ── backup file ───────────────────────────────────────────────────────────────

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


# ── public API ────────────────────────────────────────────────────────────────

def take_over() -> str:
    """Snapshot + disable the system proxy. Returns the previous proxy (for the
    log), or '' if none was set. Crash-safe: if a backup already exists (a prior
    run disabled it and never restored), the existing backup is kept as the true
    original and the proxy is merely re-asserted disabled."""
    original, _applied = takeover_state.load(_backup_path())
    if original is None:
        original = _fresh_original(_snapshot(), "")
        takeover_state.save(_backup_path(), original, None)
        prev = _wininet_proxy_on(original)
    else:
        prev = ""   # mid-takeover from a previous run; original already saved
    _disable()
    return prev


def _set(server: str, bypass: str):
    """Point WinINET (per-user) + WinHTTP (per-machine) at `server`."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, _INET_SETTINGS, 0,
                            winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "ProxyServer", 0, winreg.REG_SZ, server)
            if bypass:
                winreg.SetValueEx(k, "ProxyOverride", 0, winreg.REG_SZ, bypass)
            # A leftover PAC (AutoConfigURL) is NOT gated by ProxyEnable and would
            # override our fixed proxy — remove it.
            try:
                winreg.DeleteValue(k, "AutoConfigURL")
            except FileNotFoundError:
                pass
    except OSError:
        pass
    try:
        args = ["netsh", "winhttp", "set", "proxy", f"proxy-server={server}"]
        if bypass:
            args.append(f"bypass-list={bypass}")
        subprocess.run(args, capture_output=True, creationflags=_NO_WINDOW, timeout=15)
    except Exception:
        pass
    _broadcast()


def point_at(server: str, bypass: str = "") -> str:
    """Snapshot (crash-safe) then POINT the WinINET + WinHTTP proxy at `server`
    (ProxyForce's local sing-box listener, e.g. 127.0.0.1:18080) instead of
    disabling it. Proxy-aware apps then use it over TCP CONNECT and never attempt
    the direct/QUIC path — which is what was breaking the Edge updater. Non-proxy
    apps are still caught by the TUN. Returns the previous proxy string."""
    current = _snapshot()
    original, old_applied = takeover_state.load(_backup_path())
    if original is None:
        original = _fresh_original(current, server)
        prev = _wininet_proxy_on(original)
    else:
        original = _adopt(original, old_applied, current, server)
        prev = ""   # mid-takeover from a previous run; original already saved
    # Saved BEFORE anything is changed, and it must succeed (raises otherwise):
    # without the original there is no way back.
    takeover_state.save(_backup_path(), original, None)
    _set(server, bypass)
    # Then what was actually written, so Stop can tell "still ours" from "changed
    # by someone else since". Read back rather than assumed: the WinHTTP half is
    # produced by netsh.
    try:
        takeover_state.save(_backup_path(), original, _snapshot())
    except OSError:
        pass                    # the original is already safe on disk
    return prev


def restore() -> bool:
    """Put the saved system proxy back — every part of it that still holds what
    ProxyForce wrote. A part that has been changed since is somebody else's
    setting now and is left alone. Idempotent: nothing saved → no-op.
    Returns True if a restore was performed."""
    original, applied = takeover_state.load(_backup_path())
    if original is None:
        _clear_backup()
        return False
    plan, left = _plan_restore(original, applied, _snapshot())
    if left:
        _LOG.info("system proxy: left as found, changed by something else while "
                  "ProxyForce was connected: %s", ", ".join(left))
    _restore(plan)
    _clear_backup()
    return True


def current_state() -> str:
    """One-line human-readable current system-proxy state (for diagnostics)."""
    snap = _snapshot()
    wi = snap.get("wininet") or {}
    en = (wi.get("ProxyEnable") or [0])[0]
    srv = (wi.get("ProxyServer") or [""])[0]
    pac = (wi.get("AutoConfigURL") or [""])[0]
    try:
        r = subprocess.run(["netsh", "winhttp", "show", "proxy"],
                           capture_output=True, text=True,
                           creationflags=_NO_WINDOW, timeout=15)
        wh = (r.stdout or "").strip().replace("\r\n", " ").replace("\n", " ")
    except Exception:
        wh = "<unavailable>"
    return (f"WinINET ProxyEnable={en} ProxyServer='{srv}' AutoConfigURL='{pac}'"
            f"  ||  WinHTTP: {wh}")


def refresh():
    """Re-announce the current proxy configuration without changing it."""
    _broadcast()
