"""core.takeover_state — deciding what "the original" is and what may be put back.

The saved state used to be a bare snapshot written back verbatim on Stop. These
tests pin the four ways that went wrong (see the module docstring) using only
dicts and a temp file: nothing here touches the registry.
"""

import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import takeover_state as ts
from core import system_proxy

OURS = "http://127.0.0.1:18081"
SCOPES = ("user", "machine")


def _applied(no_proxy="localhost"):
    return ts.expected({"HTTP_PROXY": OURS, "NO_PROXY": no_proxy}, SCOPES)


def _live(http=None, no_proxy=None):
    entry = {"HTTP_PROXY": [http, 1] if http else None,
             "NO_PROXY": [no_proxy, 1] if no_proxy else None}
    return {"user": dict(entry), "machine": dict(entry)}


class FileTests(unittest.TestCase):

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self._tmp.name, "state.json")

    def tearDown(self):
        self._tmp.cleanup()

    def test_round_trip(self):
        ts.save(self.path, _live("http://corp:8080"), _applied())
        original, applied = ts.load(self.path)
        self.assertEqual(original, _live("http://corp:8080"))
        self.assertEqual(applied, _applied())
        self.assertFalse(os.path.exists(self.path + ".tmp"))

    def test_nothing_saved(self):
        self.assertEqual(ts.load(self.path), (None, None))

    def test_a_file_from_an_older_version_is_an_original_with_nothing_to_compare(self):
        with open(self.path, "w") as f:
            json.dump(_live("http://corp:8080"), f)
        original, applied = ts.load(self.path)
        self.assertEqual(original, _live("http://corp:8080"))
        self.assertIsNone(applied)

    def test_garbage_is_nothing_saved(self):
        with open(self.path, "w") as f:
            f.write("[1, 2")
        self.assertEqual(ts.load(self.path), (None, None))
        with open(self.path, "w") as f:
            json.dump([1, 2], f)
        self.assertEqual(ts.load(self.path), (None, None))

    def test_a_failed_save_raises_so_the_takeover_does_not_go_ahead(self):
        blocker = os.path.join(self._tmp.name, "afile")
        open(blocker, "w").close()
        with self.assertRaises(OSError):
            ts.save(os.path.join(blocker, "state.json"), {}, None)


class FreshOriginalTests(unittest.TestCase):

    def test_what_was_there_is_the_original(self):
        live = _live("http://corp:8080", "intranet")
        self.assertEqual(ts.fresh_original(live, _applied()), live)

    def test_our_own_leftover_is_never_recorded_as_the_original(self):
        """State lost while our values were still in place: recording them would
        make every later Stop 'restore' a proxy nothing is listening on."""
        original = ts.fresh_original(_live(OURS, "intranet"), _applied())
        self.assertIsNone(original["user"]["HTTP_PROXY"])
        self.assertEqual(original["user"]["NO_PROXY"], ["intranet", 1])

    def test_an_unreadable_hive_is_recorded_as_unknown(self):
        live = _live("http://corp:8080")
        live["machine"] = None
        original = ts.fresh_original(live, _applied())
        self.assertIsNone(original["machine"])
        self.assertEqual(ts.plan_restore(original, _applied(), _live(OURS, "localhost")),
                         {"user": original["user"]})


class AdoptTests(unittest.TestCase):
    """A run was killed; its saved state is still there at the next start."""

    def test_untouched_since_keeps_the_saved_original(self):
        saved = _live("http://corp:8080")
        self.assertEqual(
            ts.adopt(saved, _applied(), _applied(), _live(OURS, "localhost")), saved)

    def test_a_value_changed_by_someone_else_becomes_the_original(self):
        """IT moved the proxy while ProxyForce was not running. The month-old
        snapshot must not be written back over it on the next Stop."""
        saved = _live("http://old-corp:8080")
        now = _live("http://new-corp:3128", "localhost")
        out = ts.adopt(saved, _applied(), _applied(), now)
        self.assertEqual(out["user"]["HTTP_PROXY"], ["http://new-corp:3128", 1])
        self.assertIsNone(out["user"]["NO_PROXY"])          # still ours -> saved value

    def test_a_value_someone_removed_becomes_not_set(self):
        saved = _live("http://corp:8080")
        out = ts.adopt(saved, _applied(), _applied(), _live(None, "localhost"))
        self.assertIsNone(out["machine"]["HTTP_PROXY"])

    def test_a_port_change_between_runs_is_not_someone_else(self):
        old = ts.expected({"HTTP_PROXY": "http://127.0.0.1:50000", "NO_PROXY": "x"}, SCOPES)
        saved = _live("http://corp:8080")
        out = ts.adopt(saved, old, _applied(), _live(OURS, "localhost"))
        self.assertEqual(out, saved)


class PlanRestoreTests(unittest.TestCase):

    def test_everything_still_ours_is_put_back(self):
        saved = _live("http://corp:8080", "intranet")
        plan = ts.plan_restore(saved, _applied(), _live(OURS, "localhost"))
        self.assertEqual(plan, saved)
        self.assertEqual(ts.skipped(saved, plan), [])

    def test_a_value_changed_while_running_is_left_alone(self):
        """Set by the user or an installer during the run: Stop used to delete it
        because the snapshot said it had not existed."""
        saved = _live(None, None)
        now = _live(OURS, "localhost")
        now["user"]["NO_PROXY"] = ["localhost,build.internal", 1]
        plan = ts.plan_restore(saved, _applied(), now)
        self.assertNotIn("NO_PROXY", plan["user"])
        self.assertIn("NO_PROXY", plan["machine"])
        self.assertIn("HTTP_PROXY", plan["user"])
        self.assertEqual(ts.skipped(saved, plan), ["user:NO_PROXY"])

    def test_a_state_from_an_older_version_restores_as_before(self):
        saved = _live("http://corp:8080")
        self.assertEqual(ts.plan_restore(saved, None, _live("anything")), saved)


class SystemProxyDecisionTests(unittest.TestCase):
    """The same decisions for the WinINET/WinHTTP shape. Pure functions only."""

    SERVER = "127.0.0.1:18080"

    def _wininet(self, enable, server, override=None, pac=None):
        return {"ProxyEnable": [enable, 4],
                "ProxyServer": [server, 1] if server else None,
                "ProxyOverride": [override, 1] if override else None,
                "AutoConfigURL": [pac, 1] if pac else None}

    def _blob(self, server):
        return [(b"\x28\x00\x00\x00" + server.encode("ascii")).hex(), 3]

    def _ours(self):
        return {"wininet": self._wininet(1, self.SERVER, "<local>"),
                "winhttp": self._blob(self.SERVER)}

    def test_fresh_original_keeps_a_real_proxy(self):
        live = {"wininet": self._wininet(1, "corp:8080", "<local>"),
                "winhttp": self._blob("corp:8080")}
        self.assertEqual(system_proxy._fresh_original(live, self.SERVER), live)

    def test_fresh_original_refuses_our_own_endpoint(self):
        original = system_proxy._fresh_original(self._ours(), self.SERVER)
        self.assertEqual(original["wininet"]["ProxyEnable"], [0, 4])
        self.assertIsNone(original["wininet"]["ProxyServer"])
        self.assertIsNone(original["winhttp"])

    def test_an_unreadable_part_is_never_written_back(self):
        original = system_proxy._fresh_original({"wininet": None}, self.SERVER)
        self.assertIsNone(original["wininet"])
        self.assertNotIn("winhttp", original)
        plan, _left = system_proxy._plan_restore(original, self._ours(), self._ours())
        self.assertEqual(plan, {})

    def test_restore_puts_back_what_is_still_ours(self):
        saved = {"wininet": self._wininet(1, "corp:8080", "<local>", "http://pac"),
                 "winhttp": self._blob("corp:8080")}
        applied = self._ours()
        plan, left = system_proxy._plan_restore(saved, applied, self._ours())
        self.assertEqual(plan, saved)
        self.assertEqual(left, [])

    def test_restore_leaves_a_proxy_someone_else_set_meanwhile(self):
        """Group Policy re-applied the corporate proxy during the run. The saved
        original must not be written over it — in particular ProxyEnable must not
        be reverted on its own, which would leave the new server switched off."""
        saved = {"wininet": self._wininet(0, None), "winhttp": None}
        now = {"wininet": self._wininet(1, "new-corp:3128", "<local>"),
               "winhttp": self._blob("new-corp:3128")}
        plan, left = system_proxy._plan_restore(saved, self._ours(), now)
        self.assertNotIn("ProxyEnable", plan["wininet"])
        self.assertNotIn("ProxyServer", plan["wininet"])
        self.assertNotIn("winhttp", plan)
        self.assertIn("proxy server", left)
        self.assertIn("WinHTTP proxy", left)

    def test_restore_leaves_a_pac_that_appeared_meanwhile(self):
        saved = {"wininet": self._wininet(0, None), "winhttp": None}
        now = self._ours()
        now["wininet"]["AutoConfigURL"] = ["http://new/proxy.pac", 1]
        plan, left = system_proxy._plan_restore(saved, self._ours(), now)
        self.assertNotIn("AutoConfigURL", plan["wininet"])
        self.assertIn("ProxyServer", plan["wininet"])
        self.assertEqual(left, ["automatic configuration script"])

    def test_adopt_takes_a_proxy_changed_since_the_run_was_killed(self):
        saved = {"wininet": self._wininet(1, "old-corp:8080"),
                 "winhttp": self._blob("old-corp:8080")}
        now = {"wininet": self._wininet(1, "new-corp:3128"),
               "winhttp": self._blob("new-corp:3128")}
        out = system_proxy._adopt(saved, self._ours(), now, self.SERVER)
        self.assertEqual(out["wininet"]["ProxyServer"], ["new-corp:3128", 1])
        self.assertEqual(out["winhttp"], self._blob("new-corp:3128"))

    def test_adopt_keeps_the_saved_original_when_ours_is_still_in_place(self):
        saved = {"wininet": self._wininet(1, "corp:8080"),
                 "winhttp": self._blob("corp:8080")}
        self.assertEqual(
            system_proxy._adopt(saved, self._ours(), self._ours(), self.SERVER), saved)

    def test_adopt_never_takes_our_own_endpoint_as_the_original(self):
        """Someone only switched the proxy off; the server string is still ours."""
        saved = {"wininet": self._wininet(1, "corp:8080"), "winhttp": None}
        now = self._ours()
        now["wininet"]["ProxyEnable"] = [0, 4]
        out = system_proxy._adopt(saved, self._ours(), now, self.SERVER)
        self.assertEqual(out["wininet"]["ProxyEnable"], [0, 4])
        self.assertIsNone(out["wininet"]["ProxyServer"])

    def test_adopt_leaves_an_older_versions_state_alone(self):
        saved = {"wininet": self._wininet(1, "corp:8080"), "winhttp": None}
        now = {"wininet": self._wininet(1, "x:1"), "winhttp": None}
        self.assertEqual(system_proxy._adopt(saved, None, now, self.SERVER), saved)

    def test_a_legacy_empty_wininet_snapshot_is_not_restored_as_proxy_off(self):
        """Older versions recorded an unreadable key as {} and restore then
        switched the proxy off and deleted the real settings."""
        plan, _left = system_proxy._plan_restore({"wininet": {}, "winhttp": None},
                                                 None, self._ours())
        self.assertEqual(plan.get("wininet"), {})


if __name__ == "__main__":
    unittest.main(verbosity=2)
