"""
Autostart (Scheduled Task) tests.

Autostart moved from an HKCU\\...\\Run entry to a Scheduled Task so it launches
ALREADY elevated (no UAC prompt) at logon — the fix that lets an unattended box
come up connected. These tests verify save_autostart() builds the right schtasks
command and always clears the legacy Run entry, WITHOUT touching the real Task
Scheduler or registry (subprocess.run + the legacy-cleanup helper are stubbed).

Run:  python tests/test_autostart.py
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import config_store


class SaveAutostartTests(unittest.TestCase):

    def setUp(self):
        # Capture schtasks invocations instead of running them; skip the real
        # registry cleanup (asserted separately via a counter).
        self._orig_run    = config_store.subprocess.run
        self._orig_legacy = config_store._remove_legacy_run_entry
        self._calls   = []
        self._legacy  = []
        config_store.subprocess.run       = lambda *a, **k: self._calls.append((a, k))
        config_store._remove_legacy_run_entry = lambda: self._legacy.append(True)

    def tearDown(self):
        config_store.subprocess.run            = self._orig_run
        config_store._remove_legacy_run_entry  = self._orig_legacy

    def _last_argv(self):
        # subprocess.run(argv_list, ...) — first positional arg is the command
        # list. Enabling first issues a read-only /Query (is there already a
        # task for this exe?), so pick out the register/unregister command.
        return next(c[0][0] for c in self._calls
                    if "/Create" in c[0][0] or "/Delete" in c[0][0])

    def test_enable_creates_elevated_onlogon_task(self):
        exe = r"C:\Tools\ProxyForce\ProxyForce.exe"
        config_store.save_autostart(True, exe)
        argv = self._last_argv()
        self.assertEqual(argv[:5], ["schtasks", "/Create", "/F", "/TN", "ProxyForce"])
        self.assertIn("/SC", argv)
        self.assertIn("ONLOGON", argv)
        self.assertIn("/RL", argv)
        self.assertIn("HIGHEST", argv)
        # The target command quotes the exe path and passes --minimized.
        self.assertIn(f'"{exe}" --minimized', argv)
        # Legacy Run-key entry is always cleared so upgrades don't double-launch.
        self.assertTrue(self._legacy)

    def test_disable_deletes_task(self):
        config_store.save_autostart(False, "irrelevant")
        self.assertEqual(self._last_argv(),
                         ["schtasks", "/Delete", "/F", "/TN", "ProxyForce"])
        self.assertTrue(self._legacy)

    def test_creation_failure_never_raises(self):
        def boom(*a, **k):
            raise OSError("schtasks missing")
        config_store.subprocess.run = boom
        # Must not propagate — Save should never crash on an autostart failure.
        config_store.save_autostart(True, "x")


_TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>true</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>PT72H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author"><Exec><Command>"C:\\pf\\ProxyForce.exe"</Command></Exec></Actions>
</Task>"""


class _Done:
    def __init__(self, returncode=0, stdout=b""):
        self.returncode, self.stdout, self.stderr = returncode, stdout, b""


class AutostartTaskReadOnlyTests(unittest.TestCase):
    """`schtasks /Create` leaves Task Scheduler's defaults in place, and one of
    them is "stop the task if it runs longer than 3 days" — which killed
    ProxyForce, silently, exactly 72 hours after every logon.

    v2.6.0 rewrote the task to remove the limit, and Microsoft Defender
    quarantined the program for it (a process re-registering its own elevated
    logon task is the persistence pattern its behaviour engine looks for). So
    the contract now is: ProxyForce may READ the task, and must never modify
    one that already exists and points at it."""

    def setUp(self):
        self._orig_run = config_store.subprocess.run
        self._orig_legacy = config_store._remove_legacy_run_entry
        config_store._remove_legacy_run_entry = lambda: None
        self._calls = []

    def tearDown(self):
        config_store.subprocess.run = self._orig_run
        config_store._remove_legacy_run_entry = self._orig_legacy

    def _stub(self, xml, query_rc=0, encoding="utf-8"):
        def run(argv, **kw):
            self._calls.append(argv)
            if "/Query" in argv:
                return _Done(query_rc, xml.encode(encoding))
            return _Done(0)
        config_store.subprocess.run = run

    # ── parsing ──
    def test_default_task_is_time_limited(self):
        info = config_store.parse_autostart_task_xml(_TASK_XML)
        self.assertTrue(info["time_limited"])
        self.assertEqual(info["command"], r"C:\pf\ProxyForce.exe")

    def test_missing_limit_means_the_default_which_is_limited(self):
        """Task Scheduler omits an element that is at its default — and the
        default time limit is the three-day kill."""
        bare = _TASK_XML.replace(
            "    <ExecutionTimeLimit>PT72H</ExecutionTimeLimit>\n", "")
        self.assertTrue(config_store.parse_autostart_task_xml(bare)["time_limited"])

    def test_pt0s_is_unlimited(self):
        fixed = _TASK_XML.replace("PT72H", "PT0S")
        self.assertFalse(config_store.parse_autostart_task_xml(fixed)["time_limited"])

    # ── the query ──
    def test_info_reads_the_task(self):
        self._stub(_TASK_XML)
        self.assertEqual(config_store.autostart_task_info(),
                         {"command": r"C:\pf\ProxyForce.exe", "time_limited": True})

    def test_info_understands_utf16_output(self):
        self._stub(_TASK_XML, encoding="utf-16")
        self.assertTrue(config_store.autostart_task_info()["time_limited"])

    def test_info_is_none_without_a_task(self):
        self._stub("ERROR: The system cannot find the file specified.", query_rc=1)
        self.assertIsNone(config_store.autostart_task_info())

    def test_info_never_raises(self):
        def boom(*a, **k):
            raise OSError("schtasks missing")
        config_store.subprocess.run = boom
        self.assertIsNone(config_store.autostart_task_info())

    def test_info_only_ever_queries(self):
        """The whole point: nothing but a read may be issued."""
        self._stub(_TASK_XML)
        config_store.autostart_task_info()
        self.assertEqual(self._calls,
                         [["schtasks", "/Query", "/TN", "ProxyForce", "/XML"]])

    # ── Save ──
    def test_existing_task_for_this_exe_is_left_untouched(self):
        """Re-creating it would reset a limit the user has removed — and is a
        task registration Defender has no reason to see twice."""
        self._stub(_TASK_XML)
        config_store.save_autostart(True, r"c:\PF\ProxyForce.exe")   # same file
        self.assertFalse([c for c in self._calls if "/Create" in c])

    def test_task_for_a_different_exe_is_replaced(self):
        """The folder was moved: the old task launches nothing."""
        self._stub(_TASK_XML)
        config_store.save_autostart(True, r"D:\elsewhere\ProxyForce.exe")
        creates = [c for c in self._calls if "/Create" in c]
        self.assertEqual(len(creates), 1)
        self.assertIn('"D:\\elsewhere\\ProxyForce.exe" --minimized', creates[0])

    def test_no_task_yet_creates_one(self):
        self._stub("", query_rc=1)
        config_store.save_autostart(True, r"C:\pf\ProxyForce.exe")
        self.assertEqual(len([c for c in self._calls if "/Create" in c]), 1)

    def test_nothing_ever_registers_a_task_from_xml(self):
        """The v2.6.0 mechanism, and the thing Defender flagged."""
        for xml, rc in ((_TASK_XML, 0), ("", 1)):
            self._calls.clear()
            self._stub(xml, rc)
            config_store.save_autostart(True, r"D:\x\ProxyForce.exe")
            config_store.autostart_task_info()
            for call in self._calls:
                if "/Create" in call:
                    self.assertNotIn("/XML", call)

    def test_fix_command_removes_the_limit(self):
        self.assertIn("ExecutionTimeLimit = 'PT0S'", config_store.AUTOSTART_FIX_COMMAND)
        self.assertIn("Set-ScheduledTask", config_store.AUTOSTART_FIX_COMMAND)


if __name__ == "__main__":
    unittest.main(verbosity=2)
