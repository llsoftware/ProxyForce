"""
ProxyForce v2.0 — Portable Single-Exe Launcher

No Windows service, no install step. Double-click ProxyForce.exe (approve UAC),
configure your proxy in Settings, and click Start. Close the window to minimize
to the system tray — enforcement runs until you Quit from the tray menu.

The elevated GUI owns and runs sing-box directly as a child subprocess.
A Windows Job Object ensures sing-box is killed if the GUI crashes.

Build:  pyinstaller proxyforce_onefile.spec  ->  dist\\ProxyForce\\ProxyForce.exe
        (onedir: ProxyForce.exe alongside its _internal\\ folder — zip the whole
        dist\\ProxyForce\\ folder to distribute)
"""

import sys
import os
import ctypes
import json
import subprocess
import logging
from logging.handlers import RotatingFileHandler

from core._version import __version__ as APP_VERSION

# Global mutex handle — kept alive for the process lifetime to maintain the lock.
_SINGLE_INST_MUTEX = None
# "Global\\" puts it in the machine-wide namespace, so the guard also holds across
# user sessions (fast user switching, RDP). Exactly ONE backslash in the name.
_SINGLE_INST_NAME = "Global\\ProxyForce_SingleInst_v2"
_FAULT_LOG = None          # see _install_crash_logging


# ─── Paths ───────────────────────────────────────────────────────────────────

def get_data_dir() -> str:
    appdata = os.environ.get("ProgramData", "C:\\ProgramData")
    return os.path.join(appdata, "ProxyForce")


def get_exe_path() -> str:
    """Path of the current executable (works both frozen and from source)."""
    if getattr(sys, "frozen", False):
        return sys.executable
    return os.path.abspath(__file__)


# ─── Logging ─────────────────────────────────────────────────────────────────

def setup_logging():
    root = logging.getLogger()
    root.setLevel(logging.INFO)
    # File logging is best-effort: never let a log-file problem (unwritable
    # ProgramData, a locked file, an ACL issue) crash the launcher. The app still
    # runs and logs to nowhere if the handler can't be created.
    try:
        data_dir = get_data_dir()
        os.makedirs(data_dir, exist_ok=True)
        log_file = os.path.join(data_dir, "proxyforce.log")
        # Rotate so the app log can't grow without bound across long-running sessions.
        handler = RotatingFileHandler(
            log_file, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        # Avoid stacking duplicate handlers if setup_logging() runs more than once.
        if not any(isinstance(h, RotatingFileHandler) for h in root.handlers):
            root.addHandler(handler)
        # The per-connection trace gets its own file. It is by far the busiest
        # thing logged (thousands of lines a day), and in the shared file it
        # rotated the start-up, diagnostic and error lines away within hours.
        conn = logging.getLogger("proxyforce.conn")
        if not conn.handlers:
            conn_handler = RotatingFileHandler(
                os.path.join(data_dir, "connections.log"),
                maxBytes=2_000_000, backupCount=2, encoding="utf-8")
            conn_handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
            conn.addHandler(conn_handler)
            conn.propagate = False
    except Exception:
        pass
    _install_crash_logging()
    return logging.getLogger("proxyforce.main")


def _install_crash_logging():
    """Send anything that would otherwise die silently to proxyforce.log.

    The packaged app is windowed — there is no console — so an unhandled
    exception on the main thread or a worker left no trace anywhere, and a
    native fault (Tk, a DLL) left even less. With these, the log's last lines
    say why the process ended instead of just stopping."""
    log = logging.getLogger("proxyforce.crash")

    def on_exception(exc, val, tb):
        if issubclass(exc, (KeyboardInterrupt, SystemExit)):
            return
        log.critical("Unhandled exception — ProxyForce is exiting",
                     exc_info=(exc, val, tb))

    def on_thread_exception(args):
        if issubclass(args.exc_type, SystemExit):
            return
        log.error("Unhandled exception in thread %s",
                  getattr(args.thread, "name", "?"),
                  exc_info=(args.exc_type, args.exc_value, args.exc_traceback))

    sys.excepthook = on_exception
    try:
        import threading
        threading.excepthook = on_thread_exception
    except Exception:
        pass
    # Native crashes (access violation inside Tk or a DLL) bypass Python
    # entirely; faulthandler writes the Python stack of every thread to a file
    # as the process goes down. The handle is kept open for the process's life.
    try:
        import faulthandler
        global _FAULT_LOG
        _FAULT_LOG = open(os.path.join(get_data_dir(), "crash.log"), "a",
                          encoding="utf-8")
        faulthandler.enable(file=_FAULT_LOG, all_threads=True)
    except Exception:
        pass


# ─── Admin / UAC ─────────────────────────────────────────────────────────────

def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(extra_args: list = None):
    """Re-launch the current EXE elevated via the UAC prompt, then exit."""
    args   = sys.argv[1:] + (extra_args or [])
    params = " ".join(f'"{a}"' for a in args)
    ctypes.windll.shell32.ShellExecuteW(
        None, "runas", get_exe_path(), params, None, 1)
    sys.exit(0)


# ─── Single-instance guard ────────────────────────────────────────────────────

def _acquire_single_instance() -> bool:
    """Return True if this is the first instance; False if one is already running."""
    global _SINGLE_INST_MUTEX
    try:
        # The name used to be written with a doubled backslash after "Global",
        # which is not a legal object name: CreateMutexW failed with
        # ERROR_INVALID_NAME (123) on every launch, the check below never saw
        # ERROR_ALREADY_EXISTS, and so this guard never once stopped a second
        # instance (confirmed 2026-12-09). Two elevated copies then fight over
        # the same TUN adapter, ports and system-proxy backup.
        #
        # use_last_error + get_last_error(): ctypes makes Windows calls of its
        # own between ours and a later kernel32.GetLastError(), so that value is
        # not reliably the one CreateMutexW set.
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
        k32.CloseHandle.argtypes = [ctypes.c_void_p]
        ctypes.set_last_error(0)
        m   = k32.CreateMutexW(None, True, _SINGLE_INST_NAME)
        err = ctypes.get_last_error()
        if m and err == 183:    # ERROR_ALREADY_EXISTS
            k32.CloseHandle(m)
            return False
        _SINGLE_INST_MUTEX = m  # keep the handle alive
        return True
    except Exception:
        return True             # assume first instance on any error


# ─── Build-machine smoke test ─────────────────────────────────────────────────

def run_selftest(logger):
    """Verify imports and the bundled sing-box. Exit 0 on pass, non-zero on fail."""
    print(f"ProxyForce v{APP_VERSION} selftest…")
    try:
        from core.singbox_controller import (
            SingBoxController, ProxyConfig, _find_singbox_exe)
        from core.config_store import load_config     # noqa: F401
        import urllib.request                         # noqa: F401
        print("[ok] imports (controller, config_store, urllib.request)")
    except Exception as e:
        print("[FAIL] import error:", e)
        sys.exit(2)

    sb = _find_singbox_exe()
    print("[..] sing-box.exe:", sb)
    if not sb or not os.path.isfile(sb):
        print("[FAIL] bundled sing-box.exe not found")
        sys.exit(3)

    try:
        ver = subprocess.run([sb, "version"], capture_output=True, text=True,
                             creationflags=subprocess.CREATE_NO_WINDOW, timeout=30)
        lines = (ver.stdout or "").splitlines()
        print("[ok] sing-box:", lines[0] if lines else "?")
    except Exception as e:
        print("[FAIL] could not run sing-box:", e)
        sys.exit(3)

    # The blocklist is included deliberately: it exercises the rule-set file
    # behind the `reject` route rule and the NXDOMAIN `predefined` DNS rule, and
    # a schema mistake there would otherwise only surface the first time a
    # user's scanner flagged something — i.e. at the worst possible moment.
    cfg      = ProxyConfig(host="203.0.113.10", port=800, auth_type="basic",
                           username="u", password="p",
                           bypass_list=["10.0.0.0/8", "intranet.local"],
                           rep_blocklist=["evil.example", "phish.example"])
    ctl      = SingBoxController(cfg)
    cfg_path = os.path.join(get_data_dir(), "selftest_config.json")
    os.makedirs(get_data_dir(), exist_ok=True)
    # Its own rule-set file, never the live one: a staged build's selftest runs
    # while the installed copy is still enforcing blocklist.json.
    rs_path  = ctl._write_blocklist_ruleset(
        os.path.join(get_data_dir(), "selftest_blocklist.json"))
    data     = ctl._render_config(12345, ruleset_path=rs_path)
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    chk = subprocess.run([sb, "check", "-c", cfg_path],
                         capture_output=True, text=True,
                         creationflags=subprocess.CREATE_NO_WINDOW, timeout=30)
    msg = (chk.stderr or chk.stdout or "").strip()
    ok  = chk.returncode == 0
    print(f"[{'ok' if ok else 'FAIL'}] sing-box check rc={chk.returncode} "
          f"{msg[:300]}")
    print("SELFTEST RESULT:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 4)


# ─── Data folder ──────────────────────────────────────────────────────────────

def _protect_data_dir(logger):
    """Make %ProgramData%\\ProxyForce writable by administrators only (see
    core/secure_store for why). The updater's own workspace is left out: it has
    stricter permissions of its own."""
    try:
        from core import secure_store, updater
        data_dir = get_data_dir()

        def log(msg, level="info"):
            (logger.warning if level == "warning" else logger.info)(msg)

        secure_store.protect_data_dir(data_dir, log=log,
                                      skip=[updater.update_dir()])
    except Exception:
        logger.exception("Could not lock down the data folder")


# ─── Main ─────────────────────────────────────────────────────────────────────

def main():
    logger = setup_logging()

    # ── Build-machine smoke test (CI / offline build validation) ──
    if "--selftest" in sys.argv:
        run_selftest(logger)
        return

    # ── Update apply-worker (spawned by the elevated GUI from the staged copy).
    # Must run elevated and must BYPASS the single-instance guard (the outgoing
    # instance still holds the mutex until it exits, which this worker waits for).
    if "--apply-update" in sys.argv:
        if not is_admin():
            relaunch_as_admin()
            return
        from core import updater
        logger.info(f"ProxyForce v{APP_VERSION} apply-update worker starting.")
        updater.apply_worker(sys.argv[1:])
        return

    # ── Elevation check first — non-admin launch just relaunches and exits.
    # The single-instance guard runs only in the elevated instance so it
    # doesn't race with the brief non-admin → admin handoff window.
    if not is_admin():
        relaunch_as_admin()
        return  # never reached (sys.exit inside relaunch_as_admin)

    # ── Single-instance guard (elevated instance only) ─────────────
    if not _acquire_single_instance():
        ctypes.windll.user32.MessageBoxW(
            0,
            "ProxyForce is already running.\n\nCheck the system tray icon.",
            "ProxyForce",
            0x40,   # MB_ICONINFORMATION
        )
        sys.exit(0)

    logger.info(f"ProxyForce v{APP_VERSION} starting (portable mode).")

    # ── If this launch is the relaunch after a self-update swap, prove as early as
    # possible that the new build reached here and holds the single-instance mutex.
    # A waiting apply-update worker uses this "started" marker to tell "slow to boot"
    # apart from "dead" and extend its health-check budget accordingly — before the
    # GUI/CustomTkinter construction and icacls-heavy update bookkeeping even begin.
    try:
        from core import updater
        txid = updater.load_state().get("transaction_id")
        if txid:
            updater.mark_update_started(txid)
    except Exception:
        pass

    # ── Lock the data folder down before anything in it is read or acted on.
    # After the "started" marker above (a first-time lock-down walks the folder),
    # before the GUI (which restores settings from files kept there).
    _protect_data_dir(logger)

    # ── Launch GUI (which owns and runs the sing-box engine directly) ──
    from gui.app import main as gui_main
    gui_main(start_minimized="--minimized" in sys.argv)


if __name__ == "__main__":
    main()
