"""Tests for core.hotspot — routing Mobile Hotspot devices through the tunnel.

Nothing here touches a real hotspot, the registry or PowerShell: the guard takes
its I/O (is a hotspot present? what is its state? rebind it) as injected
functions, so its whole decision logic runs against fakes. That matters beyond
convenience — the development machine has no Wi-Fi adapter plugged in most of
the time, so this logic cannot be exercised there any other way.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import hotspot
from core.hotspot import HotspotGuard, decide

TUN = "3dc49e24-03be-fc3f-65ce-11b8e9199020"
ETH = "990c7290-3402-4b14-bdca-095dff8ed79e"


def _st(state="On", public=(), **kw):
    d = {"ok": True, "has_profile": True, "capability": "Enabled", "state": state,
         "clients": 0, "public": list(public), "tun_guid": TUN, "error": ""}
    d.update(kw)
    return d


class DecideTests(unittest.TestCase):
    def test_first_look_at_running_hotspot_always_rebinds(self):
        # Even when Windows still lists the TUN as the shared connection: the
        # adapter was recreated at engine start, so that record is stale.
        self.assertEqual(decide(_st(public=[TUN]), share=True, fresh=True,
                                autostart=False), "bind")

    def test_running_hotspot_on_the_tun_is_left_alone_later(self):
        self.assertEqual(decide(_st(public=[TUN]), share=True, fresh=False,
                                autostart=False), "ok")

    def test_running_hotspot_on_another_adapter_is_rebound(self):
        self.assertEqual(decide(_st(public=[ETH]), share=True, fresh=False,
                                autostart=False), "bind")

    def test_unknown_public_connection_is_rebound(self):
        self.assertEqual(decide(_st(public=[]), share=True, fresh=False,
                                autostart=False), "bind")

    def test_sharing_disabled_never_touches_a_running_hotspot(self):
        self.assertEqual(decide(_st(public=[ETH]), share=False, fresh=True,
                                autostart=False), "off")

    def test_off_hotspot_is_only_started_with_autostart(self):
        self.assertEqual(decide(_st("Off"), share=True, fresh=True,
                                autostart=False), "off")
        self.assertEqual(decide(_st("Off"), share=True, fresh=True,
                                autostart=True), "bind")

    def test_autostart_respects_a_disabled_capability(self):
        st = _st("Off", capability="DisabledByGroupPolicy")
        self.assertEqual(decide(st, share=True, fresh=True, autostart=True),
                         "unavailable")

    def test_no_wifi_hardware(self):
        st = _st("Unavailable", error="Element not found.")
        self.assertEqual(decide(st, share=True, fresh=True, autostart=True),
                         "unavailable")
        self.assertEqual(decide(st, share=True, fresh=True, autostart=False), "off")

    def test_transition_and_failures_wait(self):
        self.assertEqual(decide(_st("InTransition"), share=True, fresh=True,
                                autostart=True), "wait")
        self.assertEqual(decide({"ok": False, "error": "x"}, share=True,
                                fresh=True, autostart=True), "wait")
        self.assertEqual(decide(_st(has_profile=False), share=True, fresh=True,
                                autostart=True), "wait")


class ScriptTests(unittest.TestCase):
    def test_script_is_one_line_without_double_quotes(self):
        # It is passed inline to `powershell -Command`; a double quote or a
        # newline is exactly what command-line quoting gets wrong.
        for action in ("status", "bind"):
            s = hotspot._build_script(action, TUN)
            self.assertNotIn('"', s)
            self.assertNotIn("\n", s)
            self.assertIn(TUN, s)
            self.assertNotIn("__", s)

    def test_status_script_cannot_start_or_stop_anything(self):
        # The calls exist in the text (one script serves both actions) but are
        # gated on the action literal, which for status is never 'bind'.
        s = hotspot._build_script("status", TUN)
        self.assertIn("'status' -eq 'bind'", s)
        self.assertNotIn("'bind' -eq 'bind'", s)

    def test_guid_is_sanitized(self):
        s = hotspot._build_script("status", "{3DC49E24}'; Remove-Item x; '")
        self.assertNotIn("Remove-Item", s)
        self.assertIn("3dc49e24", s)

    def test_unknown_action_rejected(self):
        with self.assertRaises(ValueError):
            hotspot._build_script("delete", TUN)


class ParseTests(unittest.TestCase):
    def test_parses_marked_json_line(self):
        out = ('noise\nPFJSON:{"ok":true,"state":"On","public":["' + ETH.upper()
               + '"],"has_profile":true}\n')
        d = hotspot._parse(out)
        self.assertTrue(d["ok"])
        self.assertEqual(d["public"], [ETH])

    def test_single_public_guid_as_string(self):
        # ConvertTo-Json collapses a one-element array in some shapes.
        d = hotspot._parse('PFJSON:{"ok":true,"public":"' + TUN + '"}')
        self.assertEqual(d["public"], [TUN])

    def test_garbage_is_a_clean_failure(self):
        for out in ("", "Access is denied.", "PFJSON:{not json"):
            d = hotspot._parse(out)
            self.assertFalse(d["ok"])
            self.assertEqual(d["public"], [])

    def test_missing_adapter_does_not_spawn_anything(self):
        d = hotspot.status("")
        self.assertFalse(d["ok"])
        self.assertIn("not found", d["error"])

    def test_started(self):
        self.assertTrue(hotspot.started({"ok": True, "start": "Success"}))
        self.assertTrue(hotspot.started({"ok": True, "start": "AlreadyOn"}))
        self.assertFalse(hotspot.started({"ok": True,
                                          "start": "NetworkLimitedConnectivity"}))
        self.assertFalse(hotspot.started({"ok": False, "start": "Success"}))


class _World:
    """Fake hotspot + clock for driving a HotspotGuard."""

    def __init__(self, present=True, state="On", public=(), start="Success",
                 ready=True):
        self.now = 1000.0
        self.ready = ready
        self.present = present
        self.state = state
        self.public = list(public)
        self.start = start
        self.status_calls = 0
        self.bind_calls = 0
        self.logs = []
        self.follow_state = False      # sharing address exists only while On

    def guard(self, share=True, autostart=False):
        return HotspotGuard(lambda: TUN, lambda m, l="info": self.logs.append((l, m)),
                            share=share, autostart=autostart,
                            present_fn=lambda: (self.state == "On"
                                                if self.follow_state else self.present),
                            status_fn=self._status, bind_fn=self._bind,
                            ready_fn=lambda: self.ready,
                            clock=lambda: self.now, threaded=False)

    def _status(self, guid):
        self.status_calls += 1
        return _st(self.state, self.public)

    def _bind(self, guid):
        # Like the real thing: a hotspot that is on is stopped first, and if the
        # start then fails it STAYS off.
        self.bind_calls += 1
        stop = "Success" if self.state == "On" else ""
        ok = self.start in ("Success", "AlreadyOn")
        self.state, self.public = ("On", [TUN]) if ok else ("Off", [])
        return {"ok": True, "stop": stop, "start": self.start, "error": ""}

    def run(self, guard, seconds, step=2.0):
        end = self.now + seconds
        while self.now < end:
            guard.tick()
            self.now += step


class GuardTests(unittest.TestCase):
    def test_no_hotspot_costs_nothing(self):
        w = _World(present=False)
        g = w.guard()
        w.run(g, 600)
        self.assertEqual(w.status_calls, 0)
        self.assertEqual(w.bind_calls, 0)

    def test_hotspot_already_on_at_engine_start_is_rebound_once(self):
        w = _World(public=[ETH])
        g = w.guard()
        w.run(g, 600)
        self.assertEqual(w.bind_calls, 1)
        self.assertEqual(g.binds, 1)
        self.assertTrue(any("now sharing ProxyForce" in m for _l, m in w.logs))

    def test_hotspot_turned_on_later_on_the_wrong_adapter(self):
        w = _World(present=False)
        g = w.guard()
        w.run(g, 60)
        w.present, w.state, w.public = True, "On", [ETH]
        w.run(g, 60)
        self.assertEqual(w.bind_calls, 1)

    def test_second_episode_on_the_tun_is_not_restarted(self):
        w = _World(public=[ETH])
        g = w.guard()
        w.run(g, 30)                       # first episode: rebound
        w.present = False
        w.run(g, 200)                      # hotspot off, well past the grace
        w.present, w.state, w.public = True, "On", [TUN]
        w.run(g, 60)                       # Windows picked the TUN itself
        self.assertEqual(w.bind_calls, 1)
        self.assertTrue(any("is sharing ProxyForce" in m for _l, m in w.logs))

    def test_address_blink_during_our_own_rebind_is_not_a_new_episode(self):
        w = _World(public=[])              # Windows records no public adapter
        g = w.guard()
        w.run(g, 10)
        self.assertEqual(w.bind_calls, 1)
        w.present = False                  # the restart takes the address away…
        w.run(g, 20)
        w.present, w.public = True, []     # …and brings it back, still unrecorded
        w.run(g, 300)
        self.assertEqual(w.bind_calls, 1, "a rebind must never trigger another")

    def test_unrecorded_public_rebinds_once_per_real_episode(self):
        w = _World(public=[])
        g = w.guard()
        w.run(g, 30)
        w.present = False
        w.run(g, 200)
        w.present, w.public = True, []
        w.run(g, 60)
        self.assertEqual(w.bind_calls, 2)

    def test_failed_rebind_retries_then_gives_up(self):
        w = _World(public=[ETH], start="NetworkLimitedConnectivity")
        g = w.guard()
        w.run(g, 1200)
        # It keeps trying to bring back the hotspot it took down, and when it
        # finally gives up it says plainly that the hotspot is now off.
        self.assertEqual(w.bind_calls, 1 + len(HotspotGuard.RETRY_DELAYS))
        self.assertEqual(g.binds, 0)
        errors = [m for l, m in w.logs if l == "error"]
        self.assertEqual(len(errors), 1)
        self.assertIn("NetworkLimitedConnectivity", errors[0])
        self.assertIn("OFF", errors[0])

    def test_rebind_succeeds_on_a_later_retry(self):
        w = _World(public=[ETH], start="NetworkLimitedConnectivity")
        g = w.guard()
        w.run(g, 20)
        self.assertEqual(w.state, "Off")   # we stopped it and the start failed
        w.start = "Success"
        w.run(g, 120)
        self.assertEqual(g.binds, 1)
        self.assertEqual(w.state, "On")    # and we owed the user a restart
        self.assertFalse([m for l, m in w.logs if l in ("warning", "error")])

    def test_owed_restart_happens_even_though_the_address_is_gone(self):
        # The realistic shape of the case above: once the hotspot is down its
        # sharing address disappears, which must not make the guard lose
        # interest in the hotspot it took down itself.
        w = _World(public=[ETH], start="NetworkLimitedConnectivity")
        w.follow_state = True
        g = w.guard()
        w.run(g, 20)
        self.assertEqual(w.state, "Off")
        w.start = "Success"
        w.run(g, 120)
        self.assertEqual(w.state, "On")
        self.assertEqual(g.binds, 1)

    def test_running_hotspot_is_not_taken_down_until_the_tun_has_internet(self):
        w = _World(public=[ETH], ready=False)
        g = w.guard()
        w.run(g, 30)
        self.assertEqual(w.bind_calls, 0)
        self.assertEqual(w.state, "On")
        w.ready = True
        w.run(g, 20)
        self.assertEqual(w.bind_calls, 1)

    def test_readiness_wait_is_bounded(self):
        w = _World(public=[ETH], ready=False)
        g = w.guard()
        w.run(g, HotspotGuard.READY_WAIT + 30)
        self.assertEqual(w.bind_calls, 1)

    def test_sharing_off_leaves_hotspot_alone(self):
        w = _World(public=[ETH])
        g = w.guard(share=False)
        w.run(g, 600)
        self.assertEqual(w.status_calls, 0)
        self.assertEqual(w.bind_calls, 0)

    def test_classic_ics_without_hotspot_is_left_alone(self):
        w = _World(present=True, state="Off")
        g = w.guard()
        w.run(g, 1200)
        self.assertEqual(w.bind_calls, 0)
        self.assertLessEqual(w.status_calls, HotspotGuard.MAX_WAITS)

    def test_autostart_turns_the_hotspot_on_once(self):
        w = _World(present=False, state="Off")
        g = w.guard(autostart=True)
        w.run(g, 30)
        self.assertEqual(w.bind_calls, 1)
        w.present = True
        w.run(g, 600)
        self.assertEqual(w.bind_calls, 1)

    def test_autostart_without_wifi_hardware_warns_once(self):
        w = _World(present=False, state="Unavailable")
        g = w.guard(autostart=True)
        w.run(g, 600)
        self.assertEqual(w.bind_calls, 0)
        self.assertEqual(w.status_calls, 1)
        self.assertEqual(len([m for l, m in w.logs if l == "warning"]), 1)

    def test_enabling_sharing_while_running_picks_up_a_live_hotspot(self):
        w = _World(public=[ETH])
        g = w.guard(share=False)
        w.run(g, 60)
        g.set_options(True, False)
        w.run(g, 30)
        self.assertEqual(w.bind_calls, 1)

    def test_status_exception_does_not_escape(self):
        w = _World()
        g = w.guard()
        g._status = lambda guid: (_ for _ in ()).throw(RuntimeError("boom"))
        w.run(g, 30)                       # must not raise
        self.assertTrue(any("boom" in m for _l, m in w.logs))


class DescribeTests(unittest.TestCase):
    def test_describe(self):
        self.assertIn("shared-connection=ProxyForce",
                      hotspot.describe(_st(public=[TUN])))
        self.assertIn("ANOTHER adapter", hotspot.describe(_st(public=[ETH])))
        self.assertIn("none recorded", hotspot.describe(_st(public=[])))
        self.assertIn("unavailable", hotspot.describe({"ok": False, "error": "e"}))


class PresenceTests(unittest.TestCase):
    def test_loopback_is_local_and_testnet_is_not(self):
        self.assertTrue(hotspot.sharing_address_present("127.0.0.1"))
        self.assertFalse(hotspot.sharing_address_present("192.0.2.77"))

    def test_scope_address_is_an_ipv4_literal(self):
        import ipaddress
        ipaddress.IPv4Address(hotspot.scope_address())


if __name__ == "__main__":
    unittest.main(verbosity=2)
