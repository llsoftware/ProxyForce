"""
ProxyForce — route Windows Mobile Hotspot clients through the tunnel.

THE PROBLEM (reported 2026-12-09: "I enabled a Wi-Fi hotspot on the same machine
and the hotspot traffic was not captured"):

  Mobile Hotspot is Internet Connection Sharing (ICS): Windows NATs the hotspot
  adapter onto exactly ONE "public" connection, chosen when the hotspot is
  switched on — the profile Windows currently considers its internet connection.
  Everything that makes ProxyForce work for local apps is tied to the TUN:

    * the DNS answers that matter (fakeip, so the proxy is asked for a HOSTNAME),
    * the capture itself (sing-box only sees packets that enter the TUN).

  When the public connection is the physical NIC instead, a hotspot client is
  handed the same fakeip answers (ICS's DNS proxy resolves through this PC) and
  then NATed straight out of the NIC towards 198.18.x.x — an address that exists
  only inside the tunnel. Nothing is captured and nothing loads. Windows picks
  the physical NIC whenever the TUN is not rated "Internet" at that moment (see
  core/ncsi for why that used to happen), when the hotspot was switched on
  before ProxyForce connected, and after any reconnect — the TUN adapter is
  created anew on every engine start, so a binding made earlier is dead.

THE FIX: make the TUN the public connection, deliberately, instead of hoping
Windows picks it. `bind()` (re)starts tethering through the documented WinRT API
(NetworkOperatorTetheringManager.CreateFromConnectionProfile) with the TUN's
connection profile named explicitly. A hotspot client's packets are then NATed
to the TUN's own address and enter sing-box exactly like a local app's, and its
DNS goes to the TUN's resolver. `HotspotGuard` watches for a hotspot for the
whole engine run and applies that whenever one is on.

It also removes the other half of the report — "Windows sometimes says there is
no internet, so the hotspot cannot be enabled at all": starting tethering
against a named profile does not go through the Settings page's "do I have an
internet connection?" check. That is what the `autostart` option is for.

WHY POWERSHELL: the tethering API is WinRT-only. Windows PowerShell 5.1 (present
on every Windows 10/11) can project it without a new dependency in the frozen
build. The script is passed inline with -Command (not -File, which execution
policy can forbid, and not -EncodedCommand, which antivirus heuristics dislike)
and deliberately contains no double quotes or newlines, so there is nothing for
command-line quoting to get wrong.

LIMITS — things this cannot fix, by design of an HTTP proxy:
  * UDP from hotspot clients is rejected like local UDP (QUIC falls back to TCP;
    VoIP/VPN apps that need UDP will not work).
  * If the corporate proxy inspects TLS, each client device has to trust the
    corporate CA itself. ProxyForce cannot install a certificate on a phone.
"""

import json
import socket
import time
import winreg
import threading
import subprocess

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_ICS_PARAMS = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters"
_ICS_SCOPE_DEFAULT = "192.168.137.1"

_JSON_MARK = "PFJSON:"

# TetheringOperationStatus values that mean the hotspot is up on our profile.
_START_OK = frozenset({"Success", "AlreadyOn"})


# ── cheap presence test ─────────────────────────────────────────────────────────

def scope_address() -> str:
    """The address ICS gives the sharing (private) adapter — 192.168.137.1 unless
    an administrator changed it."""
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _ICS_PARAMS) as k:
            val = winreg.QueryValueEx(k, "ScopeAddress")[0]
            if val:
                return str(val).strip()
    except OSError:
        pass
    return _ICS_SCOPE_DEFAULT


def sharing_address_present(address: str = None) -> bool:
    """True if ICS's private address is currently assigned to an adapter on this
    PC — i.e. a hotspot (or classic ICS) is up. A bind() to an address succeeds
    only if the address is local, so this costs one socket and no subprocess:
    cheap enough for the supervisor loop to ask every few seconds."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind((address or scope_address(), 0))
        return True
    except OSError:
        return False
    finally:
        s.close()


# ── WinRT tethering via PowerShell ──────────────────────────────────────────────

# No double quotes, no newlines (see module docstring). Every statement ends in an
# explicit ';' because the lines are joined with spaces before being run.
_SCRIPT = r"""
$ErrorActionPreference='Stop';
$r=[ordered]@{ok=$false;action='__ACTION__';tun_guid='__GUID__';has_profile=$false;
 capability='';state='';clients=0;public=@();stop='';start='';error=''};
try {
 try {
  $r.public=@(Get-CimInstance -Namespace root/Microsoft/HomeNet -ClassName HNet_ConnectionProperties -ErrorAction Stop |
   Where-Object { $_.IsIcsPublic } |
   ForEach-Object { ([string]$_.Connection.Guid).Trim('{}').ToLower() });
 } catch { };
 Add-Type -AssemblyName System.Runtime.WindowsRuntime;
 [void][Windows.Networking.Connectivity.NetworkInformation,Windows.Networking.Connectivity,ContentType=WindowsRuntime];
 [void][Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager,Windows.Networking.NetworkOperators,ContentType=WindowsRuntime];
 $tm=[Windows.Networking.NetworkOperators.NetworkOperatorTetheringManager];
 $prof=$null;
 foreach($p in [Windows.Networking.Connectivity.NetworkInformation]::GetConnectionProfiles()){
  if($p.NetworkAdapter -and $p.NetworkAdapter.NetworkAdapterId.ToString().ToLower() -eq '__GUID__'){ $prof=$p; break; };
 };
 if($prof){
  $r.has_profile=$true;
  $r.capability=[string]$tm::GetTetheringCapabilityFromConnectionProfile($prof);
  $m=$null;
  try { $m=$tm::CreateFromConnectionProfile($prof); }
  catch { $r.state='Unavailable'; $r.error=[string]$_.Exception.InnerException.Message; };
  if($m){
   $r.state=[string]$m.TetheringOperationalState;
   $r.clients=[int]$m.ClientCount;
  };
  if($m -and '__ACTION__' -eq 'bind'){
   $asTask=([System.WindowsRuntimeSystemExtensions].GetMethods() |
    Where-Object { $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and
     $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0];
   $rt=[Windows.Networking.NetworkOperators.NetworkOperatorTetheringOperationResult];
   $run={ param($op) $t=$asTask.MakeGenericMethod($rt).Invoke($null,@($op));
    if(-not $t.Wait(45000)){ throw 'the tethering operation timed out' }; $t.Result };
   if($r.state -eq 'On'){
    $op=$m.StopTetheringAsync(); $x=& $run $op; $r.stop=[string]$x.Status;
    Start-Sleep -Milliseconds 1500;
    $m=$tm::CreateFromConnectionProfile($prof);
   };
   $op=$m.StartTetheringAsync(); $x=& $run $op; $r.start=[string]$x.Status;
   if($x.AdditionalErrorMessage){ $r.error=[string]$x.AdditionalErrorMessage };
   Start-Sleep -Milliseconds 500;
   $r.state=[string]$m.TetheringOperationalState;
  };
 };
 $r.ok=$true;
} catch { $r.error=[string]$_.Exception.Message };
'PFJSON:'+($r | ConvertTo-Json -Compress)
"""


def _build_script(action: str, guid: str) -> str:
    """Render the one-line PowerShell for `action` ('status' or 'bind')."""
    if action not in ("status", "bind"):
        raise ValueError(action)
    guid = "".join(ch for ch in str(guid).lower() if ch in "0123456789abcdef-")
    body = _SCRIPT.replace("__ACTION__", action).replace("__GUID__", guid)
    return " ".join(ln.strip() for ln in body.splitlines() if ln.strip())


def _parse(output: str) -> dict:
    """Pull the result object out of the script's output. Anything unparseable
    becomes {'ok': False, 'error': ...} — never an exception."""
    for line in reversed((output or "").splitlines()):
        line = line.strip()
        if line.startswith(_JSON_MARK):
            try:
                data = json.loads(line[len(_JSON_MARK):])
            except ValueError:
                break
            if isinstance(data, dict):
                pub = data.get("public")
                if isinstance(pub, str):
                    pub = [pub]
                data["public"] = [str(g).lower() for g in (pub or [])]
                data["ok"] = bool(data.get("ok"))
                return data
            break
    tail = (output or "").strip().splitlines()[-1:] or ["no output"]
    return {"ok": False, "error": f"unexpected output: {tail[0][:200]}",
            "public": [], "state": "", "has_profile": False}


def _run(action: str, guid: str, timeout: int) -> dict:
    if not guid:
        return {"ok": False, "error": "the ProxyForce adapter was not found",
                "public": [], "state": "", "has_profile": False}
    try:
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             _build_script(action, guid)],
            capture_output=True, text=True, creationflags=_NO_WINDOW,
            timeout=timeout)
    except Exception as e:
        return {"ok": False, "error": str(e), "public": [], "state": "",
                "has_profile": False}
    return _parse((r.stdout or "") + "\n" + (r.stderr or ""))


def status(guid: str) -> dict:
    """Read-only: is tethering on, and which connection is ICS's public one?

    Keys: ok, has_profile (the TUN has a connection profile), capability
    ('Enabled' or the reason tethering is unavailable), state ('On'/'Off'/
    'InTransition'/'Unknown'), clients, public (GUIDs flagged as the shared
    connection — may be empty when Windows does not record it), error.
    state is 'Unavailable' when Windows will not create a tethering manager at
    all, which is what a PC with no Wi-Fi adapter present reports."""
    return _run("status", guid, timeout=40)


def bind(guid: str) -> dict:
    """Start tethering with the TUN as the public connection, stopping it first
    if it is already on (a running hotspot cannot be re-pointed in place).
    Same keys as status(), plus stop/start: the API's own status strings."""
    return _run("bind", guid, timeout=120)


def started(result: dict) -> bool:
    """True if a bind() result means the hotspot is up on the tunnel."""
    return bool(result.get("ok")) and result.get("start") in _START_OK


# ── decision logic ──────────────────────────────────────────────────────────────

def decide(st: dict, *, share: bool, fresh: bool, autostart: bool) -> str:
    """What to do about the hotspot, from one status() result.

    Returns 'bind' (make the TUN the shared connection — restarts the hotspot),
    'ok' (it already is), 'wait' (not in a state to act on yet), 'unavailable'
    (this PC cannot tether), or 'off' (nothing to do).

    `fresh` is True until this engine run has dealt with a running hotspot once.
    The TUN adapter is created anew on every engine start, so on the first look
    a hotspot that is already on is rebound even if Windows still lists the TUN
    as its public connection — that record describes an adapter instance that
    no longer exists."""
    if not st.get("ok") or not st.get("has_profile"):
        return "wait"
    state = st.get("state") or ""
    if state == "On":
        if not share:
            return "off"
        if fresh:
            return "bind"
        public = st.get("public") or []
        if public and (st.get("tun_guid") or "").lower() in public:
            return "ok"
        # Either another connection is recorded as public, or Windows recorded
        # nothing. Both mean "not known to be ours": rebind (once per episode —
        # the guard, not this function, enforces that).
        return "bind"
    if state == "Off":
        if autostart:
            cap = st.get("capability") or ""
            return "bind" if cap in ("", "Enabled") else "unavailable"
        return "off"
    if state == "Unavailable":
        return "unavailable" if autostart else "off"
    return "wait"


class HotspotGuard:
    """Keeps a running hotspot pointed at the tunnel for one engine run.

    tick() is called from the supervisor loop every couple of seconds. It does
    one socket bind to see whether a hotspot exists at all and returns; the slow
    part (PowerShell → WinRT) runs on a worker thread and only when there is
    something to look at. Everything it touches is injectable so the logic can
    be tested without a Wi-Fi adapter.

    An "episode" is one stretch during which the sharing address is present.
    Each episode is settled once — bound, verified, or given up on — so a
    hotspot is restarted at most once per episode and a rebind that does not
    take cannot loop.
    """

    CHECK_EVERY = 6.0                 # seconds between presence checks
    RETRY_DELAYS = (10, 20, 45, 90)   # after a status/bind that could not finish
    WAIT_DELAY = 15.0                 # sharing address present, tethering not On
    MAX_WAITS = 8
    GRACE = 75.0                      # our own restart makes the address blink
    READY_WAIT = 60.0                 # how long to wait for the TUN to be "Internet"
    READY_POLL = 5.0

    def __init__(self, guid_fn, log, share: bool = True, autostart: bool = False, *,
                 present_fn=None, status_fn=None, bind_fn=None, ready_fn=None,
                 clock=None, threaded: bool = True):
        self._guid_fn = guid_fn
        self._log = log
        self.share = bool(share)
        self._autostart_pending = bool(autostart)
        self._present = present_fn or sharing_address_present
        self._status = status_fn or status
        self._bind = bind_fn or bind
        # True once Windows rates the TUN as Internet-connected. Windows can
        # refuse to tether a connection it considers limited
        # (NetworkLimitedConnectivity), and re-pointing a RUNNING hotspot means
        # stopping it first — so wait for this before taking one down.
        self._ready = ready_fn or (lambda: True)
        self._ready_since = None
        self._owe_start = False       # we stopped a hotspot and have not restarted it
        self._clock = clock or time.monotonic
        self._threaded = threaded
        self._worker = None
        self._next_at = 0.0
        self._fresh = True
        self._settled = False         # this episode needs no more work
        self._attempts = 0
        self._waits = 0
        self._bound_at = None
        self.binds = 0                # successful (re)binds this run

    # ── options changed in Settings while running ──
    def set_options(self, share: bool, autostart: bool):
        share, autostart = bool(share), bool(autostart)
        if share and not self.share:
            self._settled = False     # look again at a hotspot we were ignoring
            self._attempts = self._waits = 0
            self._next_at = 0.0
        if autostart and not self._autostart_pending and not self.binds:
            self._autostart_pending = True
            self._next_at = 0.0
        if not autostart:
            self._autostart_pending = False
        self.share = share

    def tick(self):
        now = self._clock()
        if self._worker is not None and self._worker.is_alive():
            return
        if now < self._next_at:
            return
        self._next_at = now + self.CHECK_EVERY
        start_due = self._autostart_pending or self._owe_start
        if not (self.share or start_due):
            return
        if self._present():
            if self._settled:
                return
        else:
            # The address vanishing ends the episode — except right after our own
            # rebind, which takes the hotspot down and up again.
            if self._settled and (self._bound_at is None
                                  or now - self._bound_at > self.GRACE):
                self._settled = False
                self._attempts = self._waits = 0
            if not start_due:
                return
        if self._threaded:
            self._worker = threading.Thread(target=self._work, name="pf-hotspot",
                                            daemon=True)
            self._worker.start()
        else:
            self._work()

    def join(self, timeout: float = 5.0):
        w = self._worker
        if w is not None and w.is_alive() and w is not threading.current_thread():
            w.join(timeout)

    # ── worker ──
    def _retry_later(self, why: str):
        """Schedule another look; give up on this episode when out of retries."""
        if self._attempts < len(self.RETRY_DELAYS):
            self._next_at = self._clock() + self.RETRY_DELAYS[self._attempts]
            self._attempts += 1
            return
        self._settled = True
        self._autostart_pending = False
        if self._owe_start:
            self._owe_start = False
            self._log(f"Hotspot: giving up for now — {why}. The hotspot is OFF: "
                      "ProxyForce stopped it to re-point it and Windows would not "
                      "start it again. Switch it back on in Windows Settings.",
                      "error")
            return
        self._log(f"Hotspot: giving up for now — {why}. Hotspot devices will not "
                  "go through ProxyForce until the hotspot is switched off and "
                  "on again.", "warning")

    def _work(self):
        try:
            self._work_inner()
        except Exception as e:          # never let this take the supervisor down
            self._settled = True
            self._log(f"Hotspot: check failed ({e}).", "warning")

    def _work_inner(self):
        guid = self._guid_fn()
        st = self._status(guid)
        action = decide(st, share=self.share, fresh=self._fresh,
                        autostart=self._autostart_pending or self._owe_start)
        if action == "wait":
            if not st.get("ok"):
                return self._retry_later(
                    f"could not read the hotspot state ({st.get('error') or 'no detail'})")
            if not st.get("has_profile"):
                return self._retry_later(
                    "Windows has not registered the ProxyForce adapter as a network yet")
            self._waits += 1
            if self._waits >= self.MAX_WAITS:
                self._settled = True
                return
            self._next_at = self._clock() + self.WAIT_DELAY
            return
        if action == "off":
            # Sharing address present but the Mobile Hotspot is off: that is
            # classic Internet Connection Sharing, set up by hand on an adapter.
            # Not ours to rearrange.
            self._waits += 1
            if self._waits >= self.MAX_WAITS:
                self._settled = True
            else:
                self._next_at = self._clock() + self.WAIT_DELAY
            return
        if action == "unavailable":
            self._settled = True
            self._autostart_pending = False
            why = st.get("error") or st.get("capability") or "no detail"
            self._log("Hotspot: this PC cannot start a mobile hotspot right now "
                      f"({why}) — is the Wi-Fi adapter plugged in and switched "
                      "on?", "warning")
            return
        if action == "ok":
            self._settled = True
            self._fresh = False
            self._autostart_pending = False
            n = st.get("clients") or 0
            self._log("Hotspot is sharing ProxyForce's connection — hotspot "
                      f"devices go through the proxy ({n} connected).")
            return
        # action == "bind"
        was_on = st.get("state") == "On"
        if was_on and not self._ready():
            now = self._clock()
            if self._ready_since is None:
                self._ready_since = now
            if now - self._ready_since < self.READY_WAIT:
                self._next_at = now + self.READY_POLL
                return
        self._ready_since = None
        if was_on:
            self._log("Hotspot is on but not sharing ProxyForce's connection — "
                      "restarting it on the ProxyForce adapter so hotspot devices "
                      "go through the proxy (they reconnect in a few seconds)…")
        else:
            self._log("Starting the Windows mobile hotspot on the ProxyForce "
                      "adapter…")
        res = self._bind(guid)
        if was_on and res.get("stop"):
            self._owe_start = True     # it is down now; getting it back is on us
        if started(res):
            self._settled = True
            self._fresh = False
            self._autostart_pending = False
            self._owe_start = False
            self._attempts = 0
            self._bound_at = self._clock()
            self.binds += 1
            self._log("Hotspot is now sharing ProxyForce's connection — devices "
                      "that join it are captured and sent through the proxy.")
            return
        detail = res.get("start") or res.get("error") or "no detail"
        if res.get("error") and res.get("start"):
            detail = f"{res['start']}: {res['error']}"
        self._retry_later(f"Windows did not start the hotspot on the ProxyForce "
                          f"adapter ({detail})")


def describe(st: dict) -> str:
    """One line for diagnostics.txt from a status() result."""
    if not st.get("ok"):
        return f"hotspot state unavailable: {st.get('error') or 'no detail'}"
    if not st.get("has_profile"):
        return "Windows has no connection profile for the ProxyForce adapter"
    public = st.get("public") or []
    tun = (st.get("tun_guid") or "").lower()
    if not public:
        shared = "none recorded"
    elif tun in public:
        shared = "ProxyForce"
    else:
        shared = "ANOTHER adapter (" + ", ".join(public) + ")"
    return (f"tethering={st.get('state') or '?'} capability={st.get('capability') or '?'} "
            f"clients={st.get('clients') or 0} shared-connection={shared}")
