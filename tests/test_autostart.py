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
        # list. The register/unregister command is always the FIRST call;
        # enabling follows it with the hardening pass (query, then re-create).
        return self._calls[0][0][0]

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


class HardenAutostartTaskTests(unittest.TestCase):
    """`schtasks /Create` leaves Task Scheduler's defaults in place, and one of
    them is "stop the task if it runs longer than 3 days" — which killed
    ProxyForce, silently, exactly 72 hours after every logon. The task is read
    back and re-registered without that limit (or the on-battery ones)."""

    def setUp(self):
        self._orig_run = config_store.subprocess.run
        self._calls = []
        self._written = []

    def tearDown(self):
        config_store.subprocess.run = self._orig_run

    def _stub(self, xml, query_rc=0, encoding="utf-8"):
        def run(argv, **kw):
            self._calls.append(argv)
            if "/Query" in argv:
                return _Done(query_rc, xml.encode(encoding))
            if "/XML" in argv:
                with open(argv[-1], encoding="utf-16") as f:
                    self._written.append(f.read())
            return _Done(0)
        config_store.subprocess.run = run

    def test_xml_limits_are_lifted(self):
        xml, changed = config_store._harden_task_xml(_TASK_XML)
        self.assertTrue(changed)
        self.assertIn("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", xml)
        self.assertIn("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>", xml)
        self.assertIn("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>", xml)
        # Everything that is not one of those three settings is untouched.
        self.assertIn("<RunLevel>HighestAvailable</RunLevel>", xml)
        self.assertIn("<Priority>7</Priority>", xml)

    def test_missing_setting_is_inserted(self):
        """Task Scheduler omits an element that is at its default — and the
        default time limit is the three-day kill — so absent must not be read
        as "nothing to fix"."""
        bare = _TASK_XML.replace(
            "    <ExecutionTimeLimit>PT72H</ExecutionTimeLimit>\n", "")
        xml, changed = config_store._harden_task_xml(bare)
        self.assertTrue(changed)
        self.assertIn("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>", xml)

    def test_already_hardened_xml_is_left_alone(self):
        xml, _ = config_store._harden_task_xml(_TASK_XML)
        again, changed = config_store._harden_task_xml(xml)
        self.assertFalse(changed)
        self.assertEqual(again, xml)

    def test_task_is_reregistered_from_fixed_xml(self):
        self._stub(_TASK_XML)
        self.assertTrue(config_store.harden_autostart_task())
        self.assertEqual(self._calls[0],
                         ["schtasks", "/Query", "/TN", "ProxyForce", "/XML"])
        self.assertEqual(self._calls[1][:6],
                         ["schtasks", "/Create", "/F", "/TN", "ProxyForce", "/XML"])
        self.assertIn("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>",
                      self._written[0])
        # The temp file does not outlive the call.
        self.assertFalse(os.path.exists(self._calls[1][-1]))

    def test_utf16_query_output_is_understood(self):
        self._stub(_TASK_XML, encoding="utf-16")
        self.assertTrue(config_store.harden_autostart_task())
        self.assertIn("PT0S", self._written[0])

    def test_healthy_task_is_not_rewritten(self):
        xml, _ = config_store._harden_task_xml(_TASK_XML)
        self._stub(xml)
        self.assertFalse(config_store.harden_autostart_task())
        self.assertEqual(len(self._calls), 1)        # the query, and nothing else

    def test_no_task_is_a_quiet_no_op(self):
        self._stub("ERROR: The system cannot find the file specified.", query_rc=1)
        self.assertFalse(config_store.harden_autostart_task())
        self.assertEqual(len(self._calls), 1)

    def test_failure_never_raises(self):
        def boom(*a, **k):
            raise OSError("schtasks missing")
        config_store.subprocess.run = boom
        self.assertFalse(config_store.harden_autostart_task())

    def test_enabling_autostart_hardens_the_new_task(self):
        self._stub(_TASK_XML)
        orig = config_store._remove_legacy_run_entry
        config_store._remove_legacy_run_entry = lambda: None
        try:
            config_store.save_autostart(True, r"C:\pf\ProxyForce.exe")
        finally:
            config_store._remove_legacy_run_entry = orig
        self.assertIn("ONLOGON", self._calls[0])
        self.assertIn("/Query", self._calls[1])
        self.assertIn("/XML", self._calls[2])


if __name__ == "__main__":
    unittest.main(verbosity=2)
