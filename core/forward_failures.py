"""
Connections that entered ProxyForce and did NOT get through.

The live feed shows every connection as it is opened; what it cannot show is
which of them then failed — the corporate proxy answering 403/503, an upstream
that never replied, a bypassed host that is unreachable directly. Those only
ever appeared as ERROR lines scrolling past in the raw engine log, so "this app
says it has no connection" could not be answered without reading that log by
hand. This module picks those lines out and rolls them up per destination.

Scope, honestly stated: this sees traffic the engine handled and could not
deliver. Traffic that never reaches the engine at all (an app bound to a
specific adapter, raw IPv6) leaves no line here — the tell for that is the
destination being absent from the dashboard feed entirely.

Pure parsing/aggregation, no I/O and no Tk, so it is testable on its own.
"""

import ipaddress
import re
import time

# -0800 2026-11-10 09:43:24 ERROR [2014725350 1ms] connection: open connection
#   to 127.0.0.1:18081 using outbound/direct[direct]: dial tcp ...: connectex: ...
_FAIL_RE = re.compile(
    r"ERROR\b.*?connection: open connection to "
    r"(?P<host>\[[0-9a-fA-F:]+\]|[^\s:]+):(?P<port>\d+) "
    r"using outbound/\w+\[(?P<tag>[^\]]+)\]: (?P<reason>.*)$")

_STATUS_RE = re.compile(r"unexpected status: (\d{3})\s*(.*)")

# What a proxy status means for the person reading it, not for the protocol.
_STATUS_HINT = {
    "403": "the proxy's policy does not allow this destination or port",
    "407": "the proxy wants credentials — check Settings ▸ Authentication",
    "502": "the proxy could not reach the site",
    "503": "the proxy could not reach the site, or is overloaded",
    "504": "the proxy timed out reaching the site",
}


def parse_failure(line: str):
    """(host, port, route, raw_reason) for a failed-connection log line, else
    None. `route` is "proxy" or "direct", as on the dashboard."""
    m = _FAIL_RE.search(line or "")
    if not m:
        return None
    tag = m.group("tag")
    route = "proxy" if tag == "proxy-out" else tag
    return (m.group("host").strip("[]"), int(m.group("port")), route,
            m.group("reason").strip())


def explain(route: str, reason: str) -> str:
    """One short, readable cause for a raw sing-box dial error."""
    low = (reason or "").lower()
    m = _STATUS_RE.search(reason or "")
    if m:
        code, text = m.group(1), m.group(2).strip()
        hint = _STATUS_HINT.get(code)
        head = f"proxy answered {code}" + (f" {text}" if text else "")
        return f"{head} — {hint}" if hint else head
    if "i/o timeout" in low or "timed out" in low or "deadline exceeded" in low:
        return ("no reply (timed out)" if route == "direct"
                else "the proxy did not reply (timed out)")
    if "actively refused" in low or "connection refused" in low:
        return "connection refused"
    if "no such host" in low or "lookup" in low:
        return "name could not be resolved"
    if "forcibly closed" in low or "connection reset" in low or "eof" in low:
        return "connection was cut off"
    if "unreachable" in low:
        return "network unreachable"
    return (reason or "failed")[:90]


def is_lan(host: str) -> bool:
    """True for a private / loopback / link-local IP literal. Failures to these
    are nearly always background peer discovery on the local network (Windows
    Delivery Optimization on :7680 alone produces dozens an hour), so the view
    hides them unless asked."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


class Failure(object):
    __slots__ = ("host", "port", "route", "count", "reason", "first_seen",
                 "last_seen", "lan")

    def __init__(self, host, port, route):
        self.host, self.port, self.route = host, port, route
        self.count = 0
        self.reason = ""
        self.first_seen = self.last_seen = time.time()
        self.lan = is_lan(host)

    @property
    def key(self):
        return f"{self.host}:{self.port}|{self.route}"

    @property
    def dest(self):
        return f"{self.host}:{self.port}"


class FailureLog(object):
    """Per-destination rollup of failed connections, bounded in size."""

    MAX_ENTRIES = 500
    RELOG_AFTER = 600.0     # seconds before the same failure is written again

    def __init__(self):
        self._items = {}        # key -> Failure
        self._logged = {}       # key -> (reason, time last written to the file)

    def feed(self, line: str, now: float = None):
        """Offer one engine-log line. Returns (failure, should_log) when it was
        a failed connection — should_log is True the first time a destination
        fails, when its cause changes, and at most every RELOG_AFTER seconds
        after that, so the app log records the problem without being flooded
        by a client retrying every second — else None."""
        parsed = parse_failure(line)
        if parsed is None:
            return None
        host, port, route, raw = parsed
        now = time.time() if now is None else now
        key = f"{host}:{port}|{route}"
        item = self._items.get(key)
        if item is None:
            if len(self._items) >= self.MAX_ENTRIES:
                oldest = min(self._items.values(), key=lambda f: f.last_seen)
                self._items.pop(oldest.key, None)
                self._logged.pop(oldest.key, None)
            item = self._items[key] = Failure(host, port, route)
            item.first_seen = now
        item.count += 1
        item.last_seen = now
        item.reason = explain(route, raw)
        prev = self._logged.get(key)
        should_log = (prev is None or prev[0] != item.reason
                      or now - prev[1] >= self.RELOG_AFTER)
        if should_log:
            self._logged[key] = (item.reason, now)
        return item, should_log

    def items(self, include_lan: bool = False):
        """Most recent first."""
        rows = [f for f in self._items.values() if include_lan or not f.lan]
        return sorted(rows, key=lambda f: -f.last_seen)

    def counts(self):
        """(destinations shown by default, local-network destinations hidden)."""
        lan = sum(1 for f in self._items.values() if f.lan)
        return len(self._items) - lan, lan

    def clear(self):
        self._items.clear()
        self._logged.clear()
