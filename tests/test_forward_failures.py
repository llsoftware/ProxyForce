"""
Failed-connection rollup tests (core/forward_failures).

"Some apps do not get forwarded" used to be answerable only by reading the raw
engine log. These lines are picked out of it and rolled up per destination;
the samples below are real lines from a 2026-11-10 singbox.log.

Run:  python tests/test_forward_failures.py
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import forward_failures as ff

PROXY_503 = ("-0800 2026-11-10 09:51:02 ERROR [4061099648 3.9s] connection: open "
             "connection to event.wps.com:443 using outbound/http[proxy-out]: "
             "unexpected status: 503 Service Unavailable")
LAN_TIMEOUT = ("-0800 2026-11-10 09:44:13 ERROR [2014725350 5.0s] connection: open "
               "connection to 192.168.45.40:7680 using outbound/direct[direct]: "
               "dial tcp 192.168.45.40:7680: i/o timeout")
LOCAL_REFUSED = ("-0800 2026-11-10 09:43:24 ERROR [2014725350 1ms] connection: open "
                 "connection to 127.0.0.1:18081 using outbound/direct[direct]: dial "
                 "tcp 127.0.0.1:18081: connectex: No connection could be made "
                 "because the target machine actively refused it.")
OK_LINE = ("-0800 2026-11-10 09:43:35 INFO [2000781390 0ms] outbound/http[proxy-out]: "
           "outbound connection to cc-api-data.adobe.io:443")


class ParseTests(unittest.TestCase):

    def test_proxy_refusal_is_parsed(self):
        self.assertEqual(ff.parse_failure(PROXY_503),
                         ("event.wps.com", 443, "proxy",
                          "unexpected status: 503 Service Unavailable"))

    def test_direct_failure_is_parsed(self):
        host, port, route, reason = ff.parse_failure(LAN_TIMEOUT)
        self.assertEqual((host, port, route), ("192.168.45.40", 7680, "direct"))
        self.assertIn("i/o timeout", reason)

    def test_successful_connection_is_not_a_failure(self):
        self.assertIsNone(ff.parse_failure(OK_LINE))

    def test_junk_is_not_a_failure(self):
        for line in ("", None, "ERROR something else entirely",
                     "--- launch attempt @ 09:43:22 ---"):
            self.assertIsNone(ff.parse_failure(line))

    def test_ansi_free_and_coloured_lines_both_parse(self):
        coloured = PROXY_503.replace("ERROR", "\x1b[31mERROR\x1b[0m")
        self.assertIsNotNone(ff.parse_failure(coloured))


class ExplainTests(unittest.TestCase):

    def test_proxy_status_names_the_code_and_what_it_means(self):
        text = ff.explain("proxy", "unexpected status: 403 Forbidden")
        self.assertIn("403 Forbidden", text)
        self.assertIn("policy", text)

    def test_auth_failure_points_at_the_setting(self):
        self.assertIn("Authentication",
                      ff.explain("proxy", "unexpected status: 407 Proxy "
                                          "Authentication Required"))

    def test_unknown_status_is_still_reported(self):
        self.assertEqual(ff.explain("proxy", "unexpected status: 418"),
                         "proxy answered 418")

    def test_timeout_says_who_did_not_answer(self):
        self.assertIn("proxy", ff.explain("proxy", "dial tcp 1.2.3.4:800: i/o timeout"))
        self.assertNotIn("proxy", ff.explain("direct", "dial tcp 10.0.0.7:7680: i/o timeout"))

    def test_refused(self):
        self.assertEqual(ff.explain("direct", ff.parse_failure(LOCAL_REFUSED)[3]),
                         "connection refused")

    def test_unrecognised_reason_is_passed_through_shortened(self):
        self.assertEqual(ff.explain("proxy", "x" * 200), "x" * 90)


class LanTests(unittest.TestCase):

    def test_private_and_loopback_literals_are_lan(self):
        for host in ("192.168.45.40", "10.0.0.7", "172.16.3.4", "127.0.0.1",
                     "169.254.1.1"):
            self.assertTrue(ff.is_lan(host), host)

    def test_public_ips_and_names_are_not(self):
        for host in ("8.8.8.8", "event.wps.com", "intranet.local"):
            self.assertFalse(ff.is_lan(host), host)


class FailureLogTests(unittest.TestCase):

    def test_repeats_roll_up_into_one_row(self):
        log = ff.FailureLog()
        for i in range(4):
            log.feed(PROXY_503, now=1000 + i)
        rows = log.items()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].count, 4)
        self.assertEqual(rows[0].dest, "event.wps.com:443")
        self.assertEqual(rows[0].last_seen, 1003)

    def test_non_failures_are_ignored(self):
        log = ff.FailureLog()
        self.assertIsNone(log.feed(OK_LINE))
        self.assertEqual(log.items(include_lan=True), [])

    def test_lan_noise_is_hidden_unless_asked_for(self):
        log = ff.FailureLog()
        log.feed(LAN_TIMEOUT)
        log.feed(PROXY_503)
        self.assertEqual([f.host for f in log.items()], ["event.wps.com"])
        self.assertEqual(len(log.items(include_lan=True)), 2)
        self.assertEqual(log.counts(), (1, 1))

    def test_newest_failure_sorts_first(self):
        log = ff.FailureLog()
        log.feed(PROXY_503, now=10)
        log.feed(PROXY_503.replace("event.wps.com", "later.example"), now=20)
        self.assertEqual([f.host for f in log.items()],
                         ["later.example", "event.wps.com"])

    def test_first_failure_is_logged_and_retries_are_not(self):
        """A client retrying every second must not write a line a second."""
        log = ff.FailureLog()
        self.assertTrue(log.feed(PROXY_503, now=0)[1])
        self.assertFalse(log.feed(PROXY_503, now=1)[1])
        self.assertFalse(log.feed(PROXY_503, now=599)[1])

    def test_a_persisting_failure_is_logged_again_later(self):
        log = ff.FailureLog()
        log.feed(PROXY_503, now=0)
        self.assertTrue(log.feed(PROXY_503, now=601)[1])

    def test_a_changed_cause_is_logged_at_once(self):
        log = ff.FailureLog()
        log.feed(PROXY_503, now=0)
        changed = PROXY_503.replace("503 Service Unavailable", "403 Forbidden")
        self.assertTrue(log.feed(changed, now=1)[1])

    def test_size_is_bounded_by_evicting_the_oldest(self):
        log = ff.FailureLog()
        log.MAX_ENTRIES = 3
        for i in range(5):
            log.feed(PROXY_503.replace("event.wps.com", f"h{i}.example"), now=i)
        self.assertEqual([f.host for f in log.items()],
                         ["h4.example", "h3.example", "h2.example"])

    def test_clear(self):
        log = ff.FailureLog()
        log.feed(PROXY_503)
        log.clear()
        self.assertEqual(log.items(include_lan=True), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
