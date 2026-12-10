"""Regression tests for the Windows Spotlight/NCSI startup path."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import ncsi, system_proxy
from core import singbox_controller as controller_mod
from core.singbox_controller import (
    ProxyConfig, SingBoxController, _ncsi_event_reason,
)


class EventReasonTests(unittest.TestCase):
    def test_known_reasons(self):
        for reason in ("ActiveHttpProbeFailedButDnsSucceeded",
                       "SuspectDnsProbeFailed", "ActiveDnsProbeSucceeded"):
            self.assertEqual(_ncsi_event_reason(
                f"Capability: Local ChangeReason: {reason}"), reason)

    def test_missing_reason(self):
        self.assertEqual(_ncsi_event_reason("unrelated event"), "")


class ActiveProbeStartupTests(unittest.TestCase):
    def setUp(self):
        self.cfg = ProxyConfig(host="203.0.113.10", port=800)
        self.c = SingBoxController(self.cfg)
        self.orig_wait = self.c._stop_event.wait
        self.orig_refresh = system_proxy.refresh
        self.orig_diag = self.c._run_diagnostics
        self.orig_settle = controller_mod._NCSI_SETTLE_SECONDS
        self.orig_retry = controller_mod._NCSI_REFRESH_SECONDS
        self.orig_late = controller_mod._NCSI_LATE_POLLS
        controller_mod._NCSI_SETTLE_SECONDS = 0
        controller_mod._NCSI_REFRESH_SECONDS = 0
        controller_mod._NCSI_LATE_POLLS = 0
        self.waits = []
        self.refreshes = []
        self.diags = []
        self.c._stop_event.wait = lambda seconds: self.waits.append(seconds) or False
        system_proxy.refresh = lambda: self.refreshes.append(True)
        self.c._run_diagnostics = lambda: self.diags.append(True)

    def tearDown(self):
        self.c._stop_event.wait = self.orig_wait
        system_proxy.refresh = self.orig_refresh
        self.c._run_diagnostics = self.orig_diag
        controller_mod._NCSI_SETTLE_SECONDS = self.orig_settle
        controller_mod._NCSI_REFRESH_SECONDS = self.orig_retry
        controller_mod._NCSI_LATE_POLLS = self.orig_late

    def test_internet_after_quiet_window_runs_diagnostics_without_refresh(self):
        self.c._proxyforce_connectivity = lambda: "Internet"
        self.c._run_diagnostics_after_ncsi_settle()
        self.assertEqual(self.waits, [0])
        self.assertEqual(self.refreshes, [])
        self.assertEqual(self.diags, [True])

    def test_local_profile_gets_one_refresh_and_second_quiet_window(self):
        self.c._proxyforce_connectivity = lambda: "LocalNetwork"
        self.c._run_diagnostics_after_ncsi_settle()
        self.assertEqual(self.waits, [0, 0])
        self.assertEqual(self.refreshes, [True])
        self.assertEqual(self.diags, [True])

    def test_late_polls_stop_as_soon_as_windows_reports_internet(self):
        # Windows usually gets there ~25 s after the adapter appears — after the
        # two fixed windows. The report must wait for that, but not a moment
        # longer than it takes.
        controller_mod._NCSI_LATE_POLLS = 10
        answers = iter(["LocalNetwork", "LocalNetwork", "LocalNetwork", "Internet"])
        self.c._proxyforce_connectivity = lambda: next(answers)
        self.c._run_diagnostics_after_ncsi_settle()
        self.assertEqual(self.refreshes, [True])
        self.assertEqual(len(self.waits), 2 + 2)   # two windows + two late polls
        self.assertEqual(self.diags, [True])

    def test_late_polls_are_bounded(self):
        controller_mod._NCSI_LATE_POLLS = 3
        self.c._proxyforce_connectivity = lambda: "LocalNetwork"
        self.c._run_diagnostics_after_ncsi_settle()
        self.assertEqual(len(self.waits), 2 + 3)
        self.assertEqual(self.diags, [True])

    def test_stop_during_first_window_skips_everything(self):
        self.c._stop_event.wait = lambda seconds: True
        self.c._run_diagnostics_after_ncsi_settle()
        self.assertEqual(self.refreshes, [])
        self.assertEqual(self.diags, [])

    def test_legacy_config_key_is_ignored(self):
        from core.singbox_controller import make_proxy_config
        cfg = make_proxy_config({"host": "proxy", "port": 8080,
                                 "ncsi_fallback": False})
        self.assertFalse(hasattr(cfg, "ncsi_fallback"))


class LegacyRecoveryTests(unittest.TestCase):
    def test_takeover_path_contains_restore_but_not_suppression(self):
        import inspect
        source = inspect.getsource(SingBoxController._takeover_system_proxy)
        self.assertIn("ncsi.restore()", source)
        self.assertNotIn("suppress_active_probing", source)


class ReadOnlyReadersTests(unittest.TestCase):
    def test_current_state_returns_string(self):
        self.assertIsInstance(ncsi.current_state(), str)

    def test_web_probe_shape(self):
        host, path, content = ncsi.web_probe()
        self.assertTrue(host and "/" not in host)
        self.assertTrue(path.startswith("/") and not path.startswith("//"))
        self.assertTrue(content)

    def test_missing_adapter_reads_as_none_and_empty(self):
        self.assertIsNone(ncsi.interface_level("NoSuchAdapter-ProxyForce-Test"))
        self.assertEqual(ncsi.interface_guid("NoSuchAdapter-ProxyForce-Test"), "")

    def test_level_names(self):
        self.assertTrue(ncsi.is_internet(ncsi.LEVEL_INTERNET))
        self.assertTrue(ncsi.is_internet(ncsi.LEVEL_CONSTRAINED))
        self.assertFalse(ncsi.is_internet(ncsi.LEVEL_LOCAL))
        self.assertFalse(ncsi.is_internet(None))
        self.assertEqual(ncsi.level_name(ncsi.LEVEL_LOCAL), "local only")
        self.assertEqual(ncsi.level_name(None), "unavailable")


class ControllerWiringTests(unittest.TestCase):
    def test_forward_proxy_is_given_the_ncsi_probe(self):
        c = SingBoxController(ProxyConfig(host="127.0.0.1", port=9))
        c._http_proxy_port = 0
        self.assertTrue(c._start_http_proxy())
        try:
            host, path, _content = ncsi.web_probe()
            self.assertIn((host.lower(), path), c._http_proxy._local_answers)
        finally:
            c._stop_http_proxy()

    def test_connectivity_prefers_the_native_reading(self):
        c = SingBoxController(ProxyConfig(host="203.0.113.10", port=800))
        c._ps = lambda *a, **k: self.fail("PowerShell must not be needed")
        orig = ncsi.interface_level
        try:
            ncsi.interface_level = lambda alias: ncsi.LEVEL_INTERNET
            self.assertEqual(c._proxyforce_connectivity(), "Internet")
            ncsi.interface_level = lambda alias: ncsi.LEVEL_LOCAL
            self.assertEqual(c._proxyforce_connectivity(), "LocalNetwork")
        finally:
            ncsi.interface_level = orig

    def test_connectivity_falls_back_to_powershell(self):
        c = SingBoxController(ProxyConfig(host="203.0.113.10", port=800))
        c._ps = lambda *a, **k: "Internet\n"
        orig = ncsi.interface_level
        try:
            ncsi.interface_level = lambda alias: None
            self.assertEqual(c._proxyforce_connectivity(), "Internet")
        finally:
            ncsi.interface_level = orig

    def test_hotspot_options_reach_config_and_guard(self):
        cfg = controller_mod.make_proxy_config({"host": "p", "port": 1})
        self.assertTrue(cfg.hotspot_share)          # on by default
        self.assertFalse(cfg.hotspot_autostart)     # off by default
        c = SingBoxController(cfg)
        c._hotspot = c._make_hotspot_guard()
        c.set_hotspot_options(False, True)
        self.assertFalse(c.config.hotspot_share)
        self.assertTrue(c.config.hotspot_autostart)
        self.assertFalse(c._hotspot.share)


class WatchTests(unittest.TestCase):
    """_watch_ncsi: log every change of Windows' verdict on the adapter, and
    nudge on a schedule while it is below Internet."""

    def setUp(self):
        self.c = SingBoxController(ProxyConfig(host="203.0.113.10", port=800))
        self.logs = []
        self.c._log = lambda m, l="info": self.logs.append((l, m))
        self.nudges = []
        self.c._nudge_ncsi = lambda attempt: self.nudges.append(attempt)
        self.level = ncsi.LEVEL_INTERNET
        self.now = 5000.0
        self._orig = (ncsi.interface_level, controller_mod.time.monotonic,
                      controller_mod.threading.Thread)
        ncsi.interface_level = lambda alias: self.level
        controller_mod.time.monotonic = lambda: self.now

        class _Inline:
            def __init__(s, target=None, args=(), **kw):
                s._t, s._a = target, args

            def start(s):
                s._t(*s._a)
        controller_mod.threading.Thread = _Inline

    def tearDown(self):
        (ncsi.interface_level, controller_mod.time.monotonic,
         controller_mod.threading.Thread) = self._orig

    def _run(self, seconds):
        end = self.now + seconds
        while self.now < end:
            self.c._watch_ncsi()
            self.now += 2

    def test_healthy_adapter_is_silent(self):
        self._run(3600)
        self.assertEqual(self.logs, [])
        self.assertEqual(self.nudges, [])

    def test_stuck_adapter_is_reported_once_and_nudged_on_schedule(self):
        self.level = ncsi.LEVEL_LOCAL
        self._run(59)
        self.assertEqual(len([m for l, m in self.logs if l == "warning"]), 1)
        self.assertEqual(self.nudges, [])          # Windows gets its own ~25 s first
        self._run(120)
        self.assertEqual(self.nudges, [1])
        self._run(1800)
        self.assertEqual(self.nudges[:3], [1, 2, 3])
        self.assertEqual(len([m for l, m in self.logs if l == "warning"]), 1)

    def test_recovery_is_logged_and_stops_the_nudging(self):
        self.level = ncsi.LEVEL_LOCAL
        self._run(200)
        self.level = ncsi.LEVEL_INTERNET
        self._run(60)
        self.assertTrue(any("Internet-connected again" in m for _l, m in self.logs))
        n = len(self.nudges)
        self._run(3600)
        self.assertEqual(len(self.nudges), n)

    def test_a_later_drop_is_reported_as_a_drop(self):
        self._run(60)
        self.level = ncsi.LEVEL_LOCAL
        self._run(60)
        self.assertTrue(any("was Internet a moment ago" in m for _l, m in self.logs))

    def test_unreadable_level_does_nothing(self):
        self.level = None
        self._run(3600)
        self.assertEqual(self.logs, [])
        self.assertEqual(self.nudges, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
