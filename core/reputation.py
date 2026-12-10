"""
ProxyForce - Site reputation scanning

Watches the hostname of every new connection, checks each one ONCE, and
remembers the answer. A host that comes back clean is recorded as known-good and
never looked up again until its entry expires, so ordinary browsing generates
almost no traffic to the reputation providers after the first few days.

What is scanned
---------------
Every hostname. There are no exemptions: the scanner's own calls to the provider
APIs are hostnames too, and they are handled by the same mechanism as everything
else — a host is marked in-flight BEFORE its lookup is issued, so the connection
that lookup creates is deduplicated rather than queuing another lookup. Once the
verdict lands the provider's own host is cached clean like any other.

Only things that are not hostnames are skipped: raw IPs, loopback, private
ranges, and sing-box's fakeip range (a fakeip address is an internal placeholder,
never a real destination).

...and one thing the user skips: a host listed in cfg["rep_allowlist"]. Providers
get false positives — a household-name domain turns up on a feed for an hour —
and the person at the keyboard is often the one who can tell. Overriding a
verdict therefore does BOTH halves of the job: the host is never blocked, and it
is never looked up again, because clearing a flag only to have the next scan
re-raise it would not be an override at all. The list is the source of truth, so
deleting an entry puts the host straight back under the scanner. Matching is by
suffix, the same reach a block has (see host_matches).

HTTPS is covered. sing-box hijacks DNS to fakeip, so it knows the destination
hostname for every connection including HTTPS, and the Clash API reports it.
What is NOT visible for HTTPS is the URL path, because ProxyForce never
terminates TLS — blocking a flagged host blocks every URL under it, but a
malicious path on an otherwise-reputable host cannot be seen. Plaintext HTTP on
port 80 does pass through core/local_proxy.py, where full URLs are available.

Provider contract
-----------------
A provider returns {host: (status, detail)} or {host: (status, detail, ttl)},
where ttl overrides the default cache lifetime for that verdict. Hosts a
provider says nothing about are omitted from its result — absence is not a clean
verdict, only the absence of a listing.

Threading
---------
observe() is called from SingBoxController's supervisor thread and must be cheap
and never raise: it takes a lock, updates a dict, and returns. All network work
happens on this module's own daemon threads, which report back through the
on_update callback. The GUI callback marshals onto the Tk thread via its queue —
see gui/app.py:_poll_queue.
"""

import ipaddress
import json
import os
import secrets
import threading
import time
from collections import deque

from core.rep_providers import (_GSB_MAX_BATCH, LocalFeedProvider,
                                RateLimited, SafeBrowsingProvider,
                                VirusTotalProvider)

# Verdict states. "unknown" means every configured provider was asked and none
# of them had anything to say, which is different from "not yet checked" (no
# verdict at all).
CLEAN = "clean"
MALICIOUS = "malicious"
UNKNOWN = "unknown"
ERROR = "error"
# Not a provider verdict: the user looked at a flag and overrode it. It lives in
# cfg["rep_allowlist"], never on disk in the verdict cache — the list is the one
# record of the decision, so removing an entry restores scanning immediately
# instead of waiting for a cached override to lapse.
ALLOWED = "allowed"

# Cache lifetimes, in seconds. Module-level so tests can shrink them, matching
# the convention at core/updater.py:_HEALTH_INTERVAL.
_TTL = {
    # Long: the whole point is that a known-good site is never re-scanned. Safe
    # Browsing is cheap enough that this could be shorter, but VirusTotal is not.
    CLEAN: 30 * 86400,
    # Short: sites get cleaned up and delisted, and a stale block is worse than a
    # stale allow because the user notices it as breakage.
    MALICIOUS: 86400,
    UNKNOWN: 3600,
    ERROR: 900,
}

# Fast path: how many hosts to accumulate before flushing to Safe Browsing, and
# how long to wait for stragglers. GSB's hard limit is 500 per request; batching
# smaller keeps a page load's worth of hosts moving quickly.
_BATCH_SIZE = 100
_BATCH_WAIT = 2.0

# Google Safe Browsing's free quota is ~10k requests/day. One request carries a
# whole batch, so a day of browsing costs a few hundred at most — which is why
# this cap is counted rather than enforced: the Scanning tab shows how much of
# the key's budget is actually being spent, and a 429 covers the edge case.
_GSB_DAILY_CAP = 10000

# VirusTotal free tier: 4 requests/minute, 500/day. 15.5s leaves margin against
# the minute window so a burst cannot trip 429.
_VT_MIN_INTERVAL = 15.5
_VT_DAILY_CAP = 500
_VT_BACKOFF = 60.0      # after a 429, before trying again
_VT_IDLE_WAIT = 5.0     # backstop when the backlog is empty; _vt_wake is the
                        # normal path, so this only covers a missed signal

_FEED_CHECK_INTERVAL = 900      # how often to consider refreshing the feeds
# A blocked host stops connecting, so nothing ever asks about it again: these
# are how often the scanner goes back to the hosts it condemned on its own
# initiative, and how long a blocked host may sit on an unfinished second
# opinion before every source is asked afresh.
_RECHECK_INTERVAL = 600
_BLOCK_RECHECK = 6 * 3600
_MAX_SITES = 20000              # bound the in-memory Sites table on long runs
_CACHE_FLUSH_INTERVAL = 30      # coalesce cache writes rather than one per host
_MAX_CACHE_ENTRIES = 50000      # bound the on-disk cache on very long runs

# sing-box hands out addresses from this range as DNS placeholders; they are
# never real destinations. See FAKEIP_V4 in core/singbox_controller.py.
_FAKEIP_V4 = ipaddress.ip_network("198.18.0.0/15")


def _data_dir() -> str:
    base = os.environ.get("ProgramData", r"C:\ProgramData")
    return os.path.join(base, "ProxyForce")


def _rep_dir() -> str:
    return os.path.join(_data_dir(), "reputation")


def _cache_path() -> str:
    return os.path.join(_rep_dir(), "cache.json")


def _quota_path() -> str:
    return os.path.join(_rep_dir(), "quota.json")


# The sources a mark can come from, in tier order (see _scan_batch). Used when
# reading back a cache entry written before the marks existed.
_PROVIDER_NAMES = ("feeds", "safebrowsing", "virustotal")


def _today() -> str:
    """The key the daily API counters are filed under. Local date deliberately:
    the countdown shown beside a quota should line up with the user's own
    midnight, and drift against the provider's own window only ever makes us
    spend less than the budget allows, never more."""
    return time.strftime("%Y-%m-%d")


def _quota_resets_at() -> float:
    """Epoch seconds of the next local midnight, when _today() rolls over."""
    nxt = time.localtime(time.time() + 86400)
    return time.mktime((nxt.tm_year, nxt.tm_mon, nxt.tm_mday, 0, 0, 0, 0, 0, -1))


def normalize_host(host) -> str:
    """Canonical scan key, or "" if this is not a scannable hostname.

    Rejects raw IPs (including the fakeip placeholders, loopback and private
    ranges) because a reputation lookup on them is meaningless, and callers hand
    us whatever sing-box reported — which is an IP whenever no name was sniffed.
    """
    if not host:
        return ""
    host = str(host).strip().lower()
    if not host or " " in host:
        return ""
    # Strip a :port and unwrap a bracketed IPv6 literal. This must happen
    # BEFORE the trailing dot is removed: a rooted FQDN with a port reads
    # "example.com.:443", where the dot is not at the end of the string.
    if host.startswith("["):
        host = host[1:].split("]", 1)[0]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    host = host.rstrip(".")
    if not host:
        return ""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        pass    # not an IP literal, so it is a hostname — the case we want
    else:
        return ""   # loopback, private, fakeip, public: none are scannable
    if "." not in host:
        return ""   # single-label (intranet shortname, "localhost"): not public
    return host


def host_matches(host, entry) -> bool:
    """True when `host` IS `entry` or a subdomain of it.

    Suffix matching, because that is the reach a block has: a flag on
    `evil.example` also blocks `cdn.evil.example` (sing-box `domain_suffix`,
    see SingBoxController._normalized_blocklist). An override that matched
    exactly would therefore clear the flag and leave the user blocked on every
    subdomain of it — the same breakage, one level down.
    """
    host = str(host or "").strip().lower().rstrip(".")
    entry = str(entry or "").strip().lower().rstrip(".")
    if not host or not entry:
        return False
    return host == entry or host.endswith("." + entry)


def normalize_override(entry) -> str:
    """Tidy one rep_allowlist line into a bare lowercase hostname, or "".

    Entries are already normalized where they are written — both the Sites
    context menu and the Settings box run them through
    core.singbox_controller.normalize_bypass_entry, the same parser the engine
    uses to decide what it will refuse to block, so the two can never disagree
    about what an entry means. This is the defensive pass for a config edited by
    hand or carried over from an older build.
    """
    raw = str(entry or "").strip().lower()
    if raw.startswith("*."):
        raw = raw[2:]
    raw = raw.lstrip(".")
    if not raw or "/" in raw:
        return ""
    return normalize_host(raw)


def allowlist_match(host, entries) -> str:
    """The allowlist entry covering `host`, or "".

    Returns the entry rather than a bool because a subdomain needs to be able to
    say WHICH override is keeping it clear — "allowed by you" on a row nobody
    remembers clearing is exactly the kind of unexplained state this feature
    exists to remove.
    """
    host = str(host or "").strip().lower().rstrip(".")
    if not host:
        return ""
    for raw in (entries or []):
        entry = normalize_override(raw)
        if entry and host_matches(host, entry):
            return entry
    return ""


def _is_unscannable_ip(host) -> bool:
    """True for addresses that should not even appear in the Sites list."""
    try:
        ip = ipaddress.ip_address(str(host).strip())
    except ValueError:
        return False
    return (ip.is_loopback or ip.is_private or ip.is_link_local
            or ip.is_multicast or ip.is_unspecified or ip in _FAKEIP_V4)


class Verdict(object):
    """One host's standing answer: the verdict that won, which provider it came
    from, and — in `checks` — what every provider that has looked at the host
    had to say ({provider name: status}).

    The marks ride along with the verdict because they have the same lifetime:
    a host is scanned once and then served from cache for weeks, so "which
    sources have been past here" has to survive the cache round trip too."""

    __slots__ = ("host", "status", "source", "detail", "checked_at",
                 "expires_at", "checks")

    def __init__(self, host, status, source="", detail="", checked_at=None,
                 expires_at=None, checks=None):
        self.host = host
        self.status = status
        self.source = source
        self.detail = detail
        self.checks = dict(checks or {})
        self.checked_at = time.time() if checked_at is None else checked_at
        if expires_at is None:
            expires_at = self.checked_at + _TTL.get(status, _TTL[UNKNOWN])
        self.expires_at = expires_at

    @property
    def expired(self) -> bool:
        return time.time() >= self.expires_at

    def to_dict(self) -> dict:
        return {"status": self.status, "source": self.source,
                "detail": self.detail, "checked_at": self.checked_at,
                "expires_at": self.expires_at, "checks": dict(self.checks)}

    @classmethod
    def from_dict(cls, host, d):
        try:
            source = str(d.get("source") or "")
            raw = d.get("checks")
            checks = ({str(k): str(v) for k, v in raw.items()}
                      if isinstance(raw, dict) else {})
            if not checks and source in _PROVIDER_NAMES:
                # Cached before the per-provider marks existed: the source that
                # won is the one check we can honestly recover for it. A verdict
                # recorded by the scanner itself ("nobody could answer") names
                # no provider, and must not claim one.
                checks = {source: str(d["status"])}
            return cls(host, str(d["status"]), source,
                       str(d.get("detail") or ""), float(d.get("checked_at") or 0),
                       float(d["expires_at"]), checks)
        except Exception:
            return None

    def __repr__(self):
        return f"<Verdict {self.host} {self.status} via {self.source}>"


_MAX_CONN_IDS = 64


class SiteRecord(object):
    """What the Sites view shows for one host. Populated whether or not scanning
    is enabled — the list of sites you connected to is useful on its own."""

    __slots__ = ("host", "conns", "first_seen", "last_seen", "route",
                 "verdict", "pending", "conn_ids")

    def __init__(self, host):
        self.host = host
        self.conns = 0
        self.first_seen = time.time()
        self.last_seen = self.first_seen
        self.route = ""
        self.verdict = None
        self.pending = False
        # Recent connection ids only. One was added per connection and never
        # removed — tens of thousands of strings a day on a machine left running.
        self.conn_ids = deque(maxlen=_MAX_CONN_IDS)

    @property
    def status(self) -> str:
        if self.verdict is not None:
            return self.verdict.status
        return "pending" if self.pending else ""

    @property
    def overridden(self) -> bool:
        """True when the user cleared this host's verdict by hand."""
        return self.status == ALLOWED

    @property
    def checks(self) -> dict:
        """{provider name: status} — which sources have looked at this host.
        Empty until the first verdict lands."""
        return self.verdict.checks if self.verdict is not None else {}


# Provider states, in ascending order of "something is wrong". The Scanning tab
# renders each as a coloured beacon.
P_OFF = "off"           # not configured / switched off — grey
P_IDLE = "idle"         # configured, nothing asked of it yet — blue
P_OK = "ok"             # answering normally — green
P_LIMITED = "limited"   # working but rationed (quota reached, stale feed) — amber
P_ERROR = "error"       # failing — red


class ProviderStatus(object):
    """Live health of one provider, for the Scanning tab."""

    __slots__ = ("name", "label", "role", "state", "detail", "last_ok",
                 "last_error", "calls", "hosts", "extra")

    def __init__(self, name, label, role):
        self.name = name
        self.label = label
        self.role = role
        self.state = P_OFF
        self.detail = ""
        self.last_ok = 0.0
        self.last_error = ""
        self.calls = 0
        self.hosts = 0
        self.extra = {}

    def to_dict(self) -> dict:
        return {"name": self.name, "label": self.label, "role": self.role,
                "state": self.state, "detail": self.detail,
                "last_ok": self.last_ok, "last_error": self.last_error,
                "calls": self.calls, "hosts": self.hosts, "extra": dict(self.extra)}


class ReputationScanner(object):
    """Owns the dedupe set, the verdict cache, the queues and the worker threads.

    `load_cfg` is a callable returning the current config dict, re-read each
    cycle so toggling a setting takes effect without a restart. `on_update` is
    called with a SiteRecord whenever a row changes; it must be cheap and
    thread-safe (the GUI's puts it on a queue)."""

    def __init__(self, load_cfg, on_update=None, on_log=None):
        self._load_cfg = load_cfg
        self._on_update = on_update
        self._on_log = on_log

        self._lock = threading.RLock()
        self._sites = {}            # host -> SiteRecord
        self._cache = {}            # host -> Verdict
        self._inflight = set()      # hosts queued or being looked up
        self._pending = deque()     # fast path: feeds + Safe Browsing
        self._vt_backlog = deque()  # VirusTotal backfill, oldest first
        self._vt_queued = set()     # what is in the backlog (no duplicates)
        self._vt_done = set()       # hosts VirusTotal has already answered on
        # Hosts being asked about AGAIN after a "malicious" verdict lapsed. The
        # answers of this round replace the old marks instead of joining them,
        # so that "every source has looked and none objects" means now.
        self._fresh = set()
        self._feed_errors = {}      # what was last logged, to log changes only

        self._feeds = LocalFeedProvider()
        self._gsb = SafeBrowsingProvider()
        self._vt = VirusTotalProvider()

        self._pstatus = {
            self._feeds.name: ProviderStatus(
                self._feeds.name, "Malware & phishing feeds", "every host"),
            self._gsb.name: ProviderStatus(
                self._gsb.name, "Google Safe Browsing", "every host"),
            self._vt.name: ProviderStatus(
                self._vt.name, "VirusTotal", "backfill, 4/min"),
        }
        self._flagged = deque(maxlen=50)    # recent hits, newest first

        self._quota = {}
        self._quota_dirty = False
        self._cache_dirty = False
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._vt_wake = threading.Event()
        self._threads = []

    # ── lifecycle ────────────────────────────────────────────────────────────
    def start(self):
        if self._threads:
            return
        self._load_cache()
        self._load_quota()
        self._stop.clear()
        for target in (self._fast_loop, self._vt_loop, self._feed_loop):
            t = threading.Thread(target=target, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self):
        self._stop.set()
        self._wake.set()
        self._vt_wake.set()
        for t in self._threads:
            try:
                t.join(timeout=5)
            except Exception:
                pass
        self._threads = []
        self._save_cache(force=True)
        self._save_quota()

    def _log(self, msg, level="info"):
        if self._on_log:
            try:
                self._on_log(msg, level)
            except Exception:
                pass

    def _emit(self, record):
        if self._on_update:
            try:
                self._on_update(record)
            except Exception:
                pass

    # ── the hot path ─────────────────────────────────────────────────────────
    def observe(self, host, port=None, route="", conn_id=None):
        """Record a new connection. Called from the sing-box supervisor thread
        on every new connection, so it does no I/O and never raises."""
        try:
            self._observe(host, port, route, conn_id)
        except Exception:
            pass

    def _observe(self, host, port, route, conn_id):
        raw = str(host or "").strip().lower().rstrip(".")
        if not raw or _is_unscannable_ip(raw):
            return
        key = normalize_host(raw) or raw
        with self._lock:
            record = self._sites.get(key)
            if record is None:
                if len(self._sites) >= _MAX_SITES:
                    self._evict_sites()
                record = SiteRecord(key)
                self._sites[key] = record
            record.conns += 1
            record.last_seen = time.time()
            if route:
                record.route = route
            if conn_id:
                record.conn_ids.append(conn_id)

            queued = self._consider(key, record)
        self._emit(record)
        if queued:
            self._wake.set()

    def _evict_sites(self):
        """Drop the tenth of the Sites table that was seen longest ago. Caller
        holds the lock. Flagged, overridden and in-flight hosts stay: those are
        the rows somebody may still need to act on."""
        spare = [r for r in self._sites.values()
                 if not r.pending and r.host not in self._inflight
                 and r.status not in (MALICIOUS, ALLOWED)]
        spare.sort(key=lambda r: r.last_seen)
        for r in spare[:max(1, _MAX_SITES // 10)]:
            self._sites.pop(r.host, None)

    def _consider(self, key, record) -> bool:
        """Decide whether this host needs a lookup. Caller holds the lock.

        Marking in-flight here — before any request is issued — is what stops the
        scanner from recursing on the provider API hostnames its own lookups
        connect to."""
        cfg = self._cfg()
        if not cfg.get("rep_scan"):
            return False
        if not normalize_host(key):
            return False
        entry = allowlist_match(key, cfg.get("rep_allowlist"))
        if entry:
            # Checked ahead of the cache so an entry added by hand in Settings
            # takes effect on the very next connection, without waiting for a
            # cached verdict to lapse.
            if record.status != ALLOWED:
                self._allow(key, record, entry)
            return False
        if key in self._inflight:
            return False
        cached = self._cache.get(key)
        if cached is not None and not cached.expired:
            # The common case once warmed up: the host is already known-good, so
            # nothing queues and no provider is contacted. This is what "scanned
            # once, then remembered" means in practice.
            if record.verdict is not cached:
                record.verdict = cached
                record.pending = False
            return False
        if cached is not None and cached.status == MALICIOUS:
            self._begin_recheck(key)
        self._inflight.add(key)
        record.pending = True
        self._pending.append(key)
        return True

    def _begin_recheck(self, key):
        """A condemned host is about to be asked about again. Caller holds the
        lock. Every source answers afresh — including VirusTotal, which is
        otherwise asked about a host only once."""
        self._fresh.add(key)
        self._vt_done.discard(key)

    def _requeue_lapsed(self, cfg=None):
        """Go back to the hosts this scanner condemned.

        A verdict is only ever refreshed when its host connects again — and a
        blocked host cannot: DNS answers NXDOMAIN and the route rejects. So a
        block, once made, was permanent: the site was cleaned up, the feed
        dropped it a day later, and it stayed unreachable until somebody found
        the row and cleared it by hand. This asks again, on a timer, about
        every host that is flagged or on the block list and whose verdict has
        run out. Whether the block is then lifted is may_unblock()'s decision."""
        cfg = self._cfg() if cfg is None else cfg
        if not cfg.get("rep_scan"):
            return 0
        blocked = {normalize_override(b) for b in (cfg.get("rep_blocklist") or [])}
        blocked.discard("")
        now = time.time()
        queued = 0
        with self._lock:
            hosts = set(blocked)
            hosts.update(h for h, r in self._sites.items()
                         if r.verdict is not None and r.verdict.status == MALICIOUS)
            for host in sorted(hosts):
                if host in self._inflight or not normalize_host(host):
                    continue
                if allowlist_match(host, cfg.get("rep_allowlist")):
                    continue
                record = self._sites.get(host)
                verdict = self._cache.get(host)
                if verdict is None and record is not None:
                    verdict = record.verdict
                if verdict is not None and not verdict.expired:
                    # Still standing. One exception: a blocked host that the
                    # sources no longer condemn but that could not be released
                    # (a second opinion never arrived) is asked about in full
                    # again, rather than sitting out a 30-day "clean".
                    if not (host in blocked and verdict.status != MALICIOUS
                            and now - verdict.checked_at >= _BLOCK_RECHECK):
                        continue
                if record is None:
                    record = SiteRecord(host)
                    record.first_seen = record.last_seen = 0.0
                    record.route = "blocked"
                    self._sites[host] = record
                self._begin_recheck(host)
                self._inflight.add(host)
                self._pending.append(host)
                queued += 1
        if queued:
            self._wake.set()
        return queued

    def may_unblock(self, host) -> bool:
        """True when a block on `host` no longer has anything behind it: every
        source that is switched on has looked at it in the current round, and
        none of them lists it.

        Deliberately strict. "Could not be reached", "has not answered yet" and
        "nobody could answer" all leave the block where it is — a block is only
        lifted on evidence, never on the absence of it."""
        key = normalize_override(host) or str(host or "").strip().lower()
        cfg = self._cfg()
        with self._lock:
            verdict = self._cache.get(key)
            if verdict is None or verdict.expired:
                return False
            if verdict.status not in (CLEAN, UNKNOWN):
                return False
            if key in self._inflight or key in self._fresh:
                return False
            marks = verdict.checks
            if MALICIOUS in marks.values():
                return False
            asked = 0
            for provider in (self._feeds, self._gsb, self._vt):
                if not provider.available(cfg):
                    continue
                if marks.get(provider.name) not in (CLEAN, UNKNOWN):
                    return False
                asked += 1
            return asked > 0

    def _allow(self, key, record, entry):
        """Put a host into the overridden state and take it out of the queues.
        Caller holds the lock.

        The verdict is kept in the cache (so the dashboard feed can label a live
        connection, and so a host nobody is looking at still skips its lookup)
        but never written to disk — see _save_cache."""
        detail = ("cleared by you" if entry == key
                  else f"cleared by you (override on {entry})")
        verdict = Verdict(key, ALLOWED, "you", detail, expires_at=float("inf"))
        prior = self._cache.get(key)
        if prior is not None and prior.checks:
            # What the providers said is still worth showing: an override is the
            # user disagreeing with a verdict, not a claim nobody ever looked.
            verdict.checks = dict(prior.checks)
        self._cache[key] = verdict
        self._inflight.discard(key)
        if record is not None:
            record.verdict = verdict
            record.pending = False

    def set_override(self, host, allowed=True):
        """Apply or lift a user override, for `host` and everything under it.

        The override itself lives in cfg["rep_allowlist"] and is the caller's to
        persist; this brings the scanner's own state into line with it in one
        step, so the Sites table does not sit on a stale verdict until the host
        is visited again. Lifting one re-queues the host rather than blanking
        it: the user asked for a real answer back."""
        key = normalize_override(host)
        if not key:
            return
        queued = False
        touched = []
        with self._lock:
            targets = {h for h in self._cache if host_matches(h, key)}
            targets |= {h for h in self._sites if host_matches(h, key)}
            targets.add(key)
            for h in sorted(targets):
                record = self._sites.get(h)
                if allowed:
                    self._vt_done.discard(h)
                    self._allow(h, record, key)
                else:
                    cached = self._cache.get(h)
                    if cached is not None and cached.status == ALLOWED:
                        self._cache.pop(h, None)
                    if record is not None:
                        record.verdict = None
                        record.pending = False
                        if self._consider(h, record):
                            queued = True
                if record is not None:
                    touched.append(record)
            self._cache_dirty = True
        for record in touched:
            self._emit(record)
        if queued:
            self._wake.set()

    def note_blocked(self, hosts):
        """Put the hosts the block list already carries into the Sites table.

        A blocked host stops connecting — DNS answers NXDOMAIN and the route
        rejects — so after a restart the one row a user needs in order to clear
        a wrong verdict is the one row that never appears again. Seeding from
        the list itself means every block is right-clickable on the tab where
        overriding lives, not just the ones flagged since the app started.

        last_seen stays 0 ("never"), because it has not been seen: this says
        what is blocked, it does not invent traffic."""
        touched = []
        with self._lock:
            for raw in (hosts or []):
                key = normalize_override(raw)
                if not key or key in self._sites:
                    continue
                record = SiteRecord(key)
                record.first_seen = record.last_seen = 0.0
                record.route = "blocked"
                verdict = self._cache.get(key)
                if verdict is None or verdict.expired:
                    # The verdict that put it on the list has aged out of the
                    # cache; the list itself is what is left of it, and it is
                    # honest about being that rather than naming a source.
                    # Already lapsed, so the next re-check pass asks about
                    # it instead of trusting a verdict nobody can produce.
                    verdict = Verdict(key, MALICIOUS, "block list",
                                      "blocked in an earlier session",
                                      expires_at=time.time())
                record.verdict = verdict
                self._sites[key] = record
                touched.append(record)
        for record in touched:
            self._emit(record)
        return [r.host for r in touched]

    def _cfg(self) -> dict:
        try:
            return self._load_cfg() or {}
        except Exception:
            return {}

    # ── fast path: feeds + Safe Browsing ─────────────────────────────────────
    def _feed_loop(self):
        """Keep the feeds current. On its own thread: a feed that does not
        answer takes a minute to time out, and that minute used to be spent on
        the thread every lookup waits behind."""
        while not self._stop.is_set():
            cfg = self._cfg()
            if cfg.get("rep_scan"):
                try:
                    self._refresh_feeds(cfg)
                except Exception:
                    pass
            self._stop.wait(_FEED_CHECK_INTERVAL)

    def _refresh_feeds(self, cfg):
        count = self._feeds.refresh(cfg)
        if count:
            self._log(f"Reputation feeds loaded: {count:,} known-bad hosts.",
                      "debug")
        errors = getattr(self._feeds, "errors", dict)() or {}
        # Said once per change, not every 15 minutes — but said: a feed that
        # stopped refreshing used to be indistinguishable from one that works.
        for name in sorted(set(errors) | set(self._feed_errors)):
            now_err, was = errors.get(name), self._feed_errors.get(name)
            if now_err and now_err != was:
                self._log(f"Reputation feed '{name}' could not be refreshed: "
                          f"{now_err}", "warning")
            elif was and not now_err:
                self._log(f"Reputation feed '{name}' is refreshing again.", "info")
        self._feed_errors = dict(errors)
        if errors and self._feeds.available(cfg):
            self._mark(self._feeds.name, limited="; ".join(
                f"{n}: {e}" for n, e in sorted(errors.items())))

    def _fast_loop(self):
        last_recheck = time.time() - _RECHECK_INTERVAL + 20
        last_flush = time.time()
        while not self._stop.is_set():
            cfg = self._cfg()
            now = time.time()
            if cfg.get("rep_scan") and now - last_recheck >= _RECHECK_INTERVAL:
                last_recheck = now
                try:
                    self._requeue_lapsed(cfg)
                except Exception:
                    pass

            batch = self._take_batch()
            if batch:
                try:
                    self._scan_batch(batch, cfg)
                except RateLimited:
                    self._requeue(batch)
                    self._stop.wait(_VT_BACKOFF)
                except Exception as e:
                    # Only the hosts still waiting: _scan_batch has already
                    # recorded whatever an earlier tier established, and an
                    # ERROR written over a feed's "malicious" un-flags the host.
                    with self._lock:
                        left = [h for h in batch if h in self._inflight]
                    self._fail_batch(left, str(e))
            else:
                self._wake.wait(_BATCH_WAIT)
                self._wake.clear()

            if time.time() - last_flush >= _CACHE_FLUSH_INTERVAL:
                last_flush = time.time()
                self._save_cache()
                self._save_quota(force=False)

    def _take_batch(self):
        with self._lock:
            batch = []
            while self._pending and len(batch) < _BATCH_SIZE:
                host = self._pending.popleft()
                # An override can lift a host out of _inflight after it was
                # queued. _inflight is the authority, so drop it here rather
                # than spending a provider call on an answer nobody wants.
                if host in self._inflight:
                    batch.append(host)
            return batch

    def _requeue(self, hosts):
        with self._lock:
            for h in reversed(hosts):
                self._pending.appendleft(h)

    def _fail_batch(self, hosts, detail):
        for host in hosts:
            self._record(host, Verdict(host, ERROR, "scanner", detail))

    def _scan_batch(self, batch, cfg):
        remaining = list(batch)
        results = {}        # host -> (status, detail, ttl, source)
        pages = {}          # host -> feed that lists a page on it (see tier 0)
        # host -> {provider: status}: who has actually looked at this host, for
        # the per-source marks in the Sites table. A tier that is switched off,
        # has no key, or failed leaves no mark — which is the useful part.
        checks = {host: {} for host in batch}

        # Tier 0 — local feeds. Free and instant, so it sees every host.
        if self._feeds.available(cfg):
            asked = list(remaining)
            try:
                hits = self._feeds.lookup(remaining, cfg)
                for host, value in hits.items():
                    status, detail, ttl = _unpack(value)
                    results[host] = (status, detail, ttl, self._feeds.name)
                # A feed that lists one PAGE of a host has not said the host is
                # bad — and the host is all that can be blocked. On a site its
                # owner controls that is the same thing; on a service thousands
                # of people publish to, it takes the whole service away over
                # one stranger's link. So it is a question for a second source
                # (which judges the host), and it condemns on its own only when
                # there is no second source to ask.
                lister = getattr(self._feeds, "page_listed", None)
                second = self._gsb.available(cfg) or self._vt.available(cfg)
                for host in (asked if lister else ()):
                    if host in hits:
                        continue
                    feed = lister(host)
                    if not feed:
                        continue
                    if second:
                        pages[host] = feed
                    else:
                        hits[host] = True
                        results[host] = (
                            MALICIOUS, f"a page on this site is listed in {feed}",
                            None, self._feeds.name)
                # Not being listed is not a clean bill of health (the feeds only
                # answer about known-bad hosts) but it is a check that happened,
                # so it earns the mark. The verdict column still says what is
                # actually known about the host.
                for host in asked:
                    checks.setdefault(host, {})[self._feeds.name] = (
                        MALICIOUS if host in hits
                        else UNKNOWN if host in pages else CLEAN)
                self._mark(self._feeds.name, ok=True, hosts=len(remaining),
                           entries=self._feeds.entry_count(),
                           refreshed=self._feeds.last_refresh())
            except Exception as e:
                self._mark(self._feeds.name, error=str(e))
            remaining = [h for h in remaining if h not in results]

        # Tier 1 — Safe Browsing. Batched and effectively unlimited, so it also
        # sees every host the feeds did not already condemn.
        if remaining and self._gsb.available(cfg):
            n_hosts = len(remaining)
            # Charged to the key's daily budget before the call rather than
            # after: Google counts the request whether it answers, errors or
            # 429s, so the counter behind the meter must too.
            requests = max(1, -(-n_hosts // _GSB_MAX_BATCH))
            self._bump_quota("gsb", requests, hosts=n_hosts)
            try:
                hits = self._gsb.lookup(remaining, cfg)
                for host, value in hits.items():
                    status, detail, ttl = _unpack(value)
                    results[host] = (status, detail, ttl, self._gsb.name)
                    checks.setdefault(host, {})[self._gsb.name] = status
                self._mark(self._gsb.name, ok=True, hosts=n_hosts,
                           calls=requests)
            except RateLimited:
                self._mark(self._gsb.name, limited="daily quota exceeded")
                self._commit(results, checks)
                raise
            except Exception as e:
                self._mark(self._gsb.name, error=str(e))
                self._commit(results, checks)
                raise
            remaining = [h for h in remaining if h not in results]

        # Anything nobody could answer: recorded as unknown, retried when the
        # short UNKNOWN ttl lapses.
        for host in remaining:
            results[host] = (UNKNOWN, "no reputation source could answer",
                             None, "scanner")

        # A page listing nobody else backed up: said, but not acted on. Short
        # lived (the UNKNOWN lifetime), so it is asked again within the hour.
        for host, feed in pages.items():
            if results.get(host, (None,))[0] != MALICIOUS:
                results[host] = (
                    UNKNOWN, f"one page on this site is listed in {feed}; "
                             f"the site as a whole is not", None, self._feeds.name)
                with self._lock:
                    prior = self._cache.get(host)
                    said = prior is not None and prior.detail == results[host][1]
                if not said:
                    self._log(f"{host}: {results[host][1]} listed by any other "
                              f"source — not blocked.", "warning")

        vt_on = self._vt.available(cfg)
        for host, (status, detail, ttl, source) in results.items():
            expires = time.time() + ttl if ttl else None
            with self._lock:
                rechecked = host in self._fresh
            self._record(host, Verdict(host, status, source, detail,
                                       expires_at=expires,
                                       checks=checks.get(host)))
            # Tier 2 — queue VirusTotal for a second opinion on anything not
            # already condemned. It cannot keep up with live traffic at 4/min, so
            # it drains in its own time, oldest first. Spending a 500/day budget
            # re-confirming a host the feeds already condemned is waste.
            if status != MALICIOUS and vt_on:
                # Ahead of the queue when something is waiting on the answer:
                # a page listing to confirm, or a block that may be lifted.
                self._queue_vt(host, front=(host in pages or rechecked))

    def _queue_vt(self, host, front=False):
        """Add a host to the VirusTotal backlog, once. It used to be appended on
        every re-scan while VirusTotal was behind, so the backlog grew by a copy
        per hour per host for as long as the daily cap held it up."""
        with self._lock:
            if host in self._vt_done:
                return
            if host in self._vt_queued:
                if front:
                    try:
                        self._vt_backlog.remove(host)
                    except ValueError:
                        pass
                    self._vt_backlog.appendleft(host)
                return
            self._vt_queued.add(host)
            if front:
                self._vt_backlog.appendleft(host)
            else:
                self._vt_backlog.append(host)
        self._vt_wake.set()

    def _commit(self, results, checks):
        """Record what the tiers so far have established, before a later tier's
        failure aborts the batch. Without this a Safe Browsing outage (bad or
        exhausted key, the proxy refusing its host) discarded every detection
        the local feeds had just made in the same batch — the host showed
        "error" or "checking" and was never flagged or blocked."""
        for host, (status, detail, ttl, source) in results.items():
            self._record(host, Verdict(host, status, source, detail,
                                       expires_at=time.time() + ttl if ttl else None,
                                       checks=checks.get(host)))

    # ── backfill: VirusTotal ─────────────────────────────────────────────────
    def _vt_loop(self):
        while not self._stop.is_set():
            cfg = self._cfg()
            if not (cfg.get("rep_scan") and self._vt.available(cfg)):
                self._stop.wait(_VT_IDLE_WAIT)
                continue
            host = self._next_vt_host()
            if host is None:
                # Woken as soon as the fast path queues something, so a new host
                # is picked up immediately rather than after a fixed poll.
                self._vt_wake.wait(_VT_IDLE_WAIT)
                self._vt_wake.clear()
                continue
            if not self._vt_take_quota():
                # Daily cap reached: hold the host and try again after the reset.
                self._mark(self._vt.name,
                           limited=f"daily cap reached ({_VT_DAILY_CAP})")
                with self._lock:
                    self._vt_backlog.appendleft(host)
                    self._vt_queued.add(host)
                self._stop.wait(60)
                continue
            try:
                result = self._vt.lookup_one(host, cfg)
                self._mark(self._vt.name, ok=True, calls=1, hosts=1)
            except RateLimited:
                # Requeue rather than drop: a 429 means "later", not "no".
                self._mark(self._vt.name, limited="rate limited (429), backing off")
                with self._lock:
                    self._vt_backlog.appendleft(host)
                    self._vt_queued.add(host)
                self._stop.wait(_VT_BACKOFF)
                continue
            except Exception as e:
                self._mark(self._vt.name, error=str(e))
                result = None
            with self._lock:
                self._vt_done.add(host)
            if result:
                status, detail, ttl = _unpack(result)
                prior = self._cache.get(host)
                # Only overwrite with something more severe, or when nothing
                # better is known. A VT "clean" must not downgrade a Safe
                # Browsing "malicious".
                if status == MALICIOUS or prior is None or prior.status != MALICIOUS:
                    self._record(host, Verdict(
                        host, status, self._vt.name, detail,
                        expires_at=time.time() + ttl if ttl else None,
                        checks={self._vt.name: status}))
                else:
                    # Its answer did not win, but it did look, and the Sites
                    # table answers "which sources have been past this host".
                    self._note_check(host, self._vt.name, status)
            else:
                self._note_check(host, self._vt.name, ERROR)
            self._stop.wait(_VT_MIN_INTERVAL)

    def _next_vt_host(self):
        with self._lock:
            while self._vt_backlog:
                host = self._vt_backlog.popleft()
                self._vt_queued.discard(host)
                cached = self._cache.get(host)
                if cached is not None and cached.status == ALLOWED:
                    continue    # overridden since it queued; 500/day is scarce
                if host not in self._vt_done:
                    return host
            return None

    def _quota_slot(self, name) -> dict:
        """Today's counter for one API key, rolled over on a date change.
        Caller holds the lock."""
        slot = self._quota.get(name)
        if not isinstance(slot, dict) or slot.get("date") != _today():
            slot = {"date": _today(), "count": 0, "hosts": 0}
            self._quota[name] = slot
        return slot

    def _bump_quota(self, name, calls=1, hosts=0):
        """Count API calls against a daily budget. Nothing is gated here — see
        _vt_take_quota for the one budget that is enforced — so the file write
        waits for the next flush instead of happening per call."""
        with self._lock:
            slot = self._quota_slot(name)
            slot["count"] = int(slot.get("count") or 0) + calls
            slot["hosts"] = int(slot.get("hosts") or 0) + hosts
            self._quota_dirty = True

    def _quota_view(self, name, cap) -> dict:
        """One key's daily budget, in the shape the Scanning tab renders.
        Caller holds the lock."""
        slot = self._quota_slot(name)
        return {"used": int(slot.get("count") or 0),
                "hosts": int(slot.get("hosts") or 0),
                "cap": cap, "resets_at": _quota_resets_at()}

    def _vt_take_quota(self) -> bool:
        """Consume one VirusTotal daily-quota token. Written through
        immediately, unlike the counters above: this budget is a hard cap, and
        restarting the app must not hand out a fresh 500 lookups."""
        with self._lock:
            slot = self._quota_slot("vt")
            if int(slot.get("count") or 0) >= _VT_DAILY_CAP:
                return False
            slot["count"] = int(slot.get("count") or 0) + 1
            slot["hosts"] = int(slot.get("hosts") or 0) + 1
            self._save_quota()
            return True

    # ── verdict bookkeeping ──────────────────────────────────────────────────
    def _note_check(self, host, provider, status):
        """Record that a provider looked at a host without disturbing the
        standing verdict — a second opinion that agrees, or an error, is still
        a source that has been past this host."""
        with self._lock:
            verdict = self._cache.get(host)
            if verdict is None:
                return
            if verdict.checks.get(provider) == status:
                return
            verdict.checks[provider] = status
            self._cache_dirty = True
            record = self._sites.get(host)
        if record is not None:
            self._emit(record)

    def _record(self, host, verdict):
        with self._lock:
            prior = self._cache.get(host)
            if (prior is not None and prior.status == ALLOWED
                    and verdict.status != ALLOWED):
                # Overridden while this lookup was in flight. The override wins:
                # clearing a false positive is worth nothing if the verdict
                # already on its way quietly puts it back.
                self._inflight.discard(host)
                self._fresh.discard(host)
                return
            fresh = host in self._fresh
            self._fresh.discard(host)
            if prior is None and fresh:
                known = self._sites.get(host)
                prior = known.verdict if known is not None else None
            if (fresh and prior is not None and prior.status == MALICIOUS
                    and verdict.status in (ERROR, UNKNOWN)
                    and not verdict.checks):
                # Asked again about a condemned host and nobody could answer
                # (no source left a mark: all failed, or none is switched on).
                # That is not an answer: the verdict stands, and is asked about
                # again shortly.
                prior.expires_at = time.time() + _TTL[ERROR]
                self._inflight.discard(host)
                record = self._sites.get(host)
                if record is not None:
                    record.pending = False
                return
            if prior is not None and prior.checks and not fresh:
                # Keep the marks the earlier tiers earned: this verdict may be
                # VirusTotal's, arriving minutes after the rest. Not on a
                # re-check: there the old marks are exactly what is in question.
                merged = dict(prior.checks)
                merged.update(verdict.checks)
                verdict.checks = merged
            self._cache[host] = verdict
            self._cache_dirty = True
            self._inflight.discard(host)
            record = self._sites.get(host)
            if record is None:
                record = SiteRecord(host)
                self._sites[host] = record
            record.verdict = verdict
            record.pending = False
            newly_bad = (verdict.status == MALICIOUS
                         and (prior is None or prior.status != MALICIOUS))
            if newly_bad:
                self._flagged.appendleft(
                    {"host": host, "source": verdict.source,
                     "detail": verdict.detail, "at": verdict.checked_at})
        if newly_bad:
            self._log(f"⚠ {host} flagged by {verdict.source}: "
                      f"{verdict.detail}", "error")
        self._emit(record)

    def rescan_all(self):
        """Re-queue every known site. Used when scanning is switched on, so the
        hosts seen while it was off get checked rather than sitting blank."""
        with self._lock:
            for host, record in self._sites.items():
                if not normalize_host(host) or host in self._inflight:
                    continue
                cached = self._cache.get(host)
                if cached is not None and not cached.expired:
                    record.verdict = cached
                    continue
                self._inflight.add(host)
                record.pending = True
                self._pending.append(host)
        self._wake.set()

    def _mark(self, name, ok=False, error="", limited="", calls=0, hosts=0,
              **extra):
        """Record one provider interaction for the Scanning tab. Never raises."""
        try:
            with self._lock:
                st = self._pstatus.get(name)
                if st is None:
                    return
                st.calls += calls
                st.hosts += hosts
                if error:
                    st.state = P_ERROR
                    st.last_error = error
                    st.detail = error
                elif limited:
                    st.state = P_LIMITED
                    st.detail = limited
                elif ok:
                    st.state = P_OK
                    st.last_ok = time.time()
                    st.last_error = ""
                    st.detail = ""
                for k, v in extra.items():
                    st.extra[k] = v
        except Exception:
            pass

    def provider_status(self) -> list:
        """Live per-provider health, ordered as traffic flows through them."""
        cfg = self._cfg()
        scanning = bool(cfg.get("rep_scan"))
        now = time.time()
        with self._lock:
            feeds, gsb, vt = (self._pstatus[self._feeds.name],
                              self._pstatus[self._gsb.name],
                              self._pstatus[self._vt.name])

            feeds.extra["entries"] = self._feeds.entry_count()
            feeds.extra["refreshed"] = self._feeds.last_refresh()
            feeds.extra["sources"] = self._feeds.sources()
            feed_errors = getattr(self._feeds, "errors", dict)() or {}
            feeds.extra["errors"] = feed_errors

            # Daily API budgets, for the meters on the Scanning tab. Both
            # are reported whatever the provider's state: what a key has spent
            # today is still worth seeing after scanning is switched off.
            vt_quota = self._quota_view("vt", _VT_DAILY_CAP)
            gsb_quota = self._quota_view("gsb", _GSB_DAILY_CAP)
            used = vt_quota["used"]
            vt.extra["quota"] = vt_quota
            vt.extra["used_today"] = used
            vt.extra["cap"] = _VT_DAILY_CAP
            vt.extra["queued"] = len(self._vt_backlog)
            vt.extra["interval"] = _VT_MIN_INTERVAL
            gsb.extra["quota"] = gsb_quota
            gsb.extra["queued"] = len(self._pending)
            feeds.extra["quota"] = None         # no key, nothing to ration

            out = []
            for provider, st in ((self._feeds, feeds), (self._gsb, gsb),
                                 (self._vt, vt)):
                available = provider.available(cfg)
                if not available and provider is not self._feeds:
                    # No key: report no budget rather than an untouched one,
                    # which the Scanning tab would draw as an empty meter.
                    st.extra["quota"] = None
                if not scanning:
                    st.state = P_OFF
                    st.detail = "scanning is off"
                elif not available:
                    st.state = P_OFF
                    st.detail = ("no API key" if provider is not self._feeds
                                 else "disabled in settings")
                elif st.state in (P_OFF, P_IDLE):
                    st.state = P_IDLE
                    st.detail = "waiting for a new site"
                # A feed that has not refreshed within its TTL is still matching,
                # just against ageing data — worth showing as rationed, not OK.
                if (provider is self._feeds and st.state in (P_OK, P_LIMITED)
                        and (feed_errors or any(
                            stale for _n, _t, stale in self._feeds.sources()))):
                    st.state = P_LIMITED
                    st.detail = ("; ".join(f"{n}: {e}" for n, e
                                           in sorted(feed_errors.items()))
                                 or "feed data is stale")
                if (provider is self._vt and st.state in (P_OK, P_IDLE)
                        and used >= _VT_DAILY_CAP):
                    st.state = P_LIMITED
                    st.detail = f"daily cap reached ({used}/{_VT_DAILY_CAP})"
                # Safe Browsing is not gated on its counter, but a key that has
                # spent its day is about to start answering 429 — say so first.
                if (provider is self._gsb and st.state in (P_OK, P_IDLE)
                        and gsb_quota["used"] >= _GSB_DAILY_CAP):
                    st.state = P_LIMITED
                    st.detail = (f"daily request budget spent "
                                 f"({gsb_quota['used']:,}/{_GSB_DAILY_CAP:,})")
                out.append(st.to_dict())
            return out

    def overall_state(self) -> tuple:
        """(state, headline) for the Scanning tab's hero line."""
        cfg = self._cfg()
        if not cfg.get("rep_scan"):
            return P_OFF, "Scanning is off"
        statuses = self.provider_status()
        live = [s for s in statuses if s["state"] not in (P_OFF,)]
        if not live:
            return P_ERROR, "No reputation source is configured"
        if any(s["state"] == P_ERROR for s in live):
            failing = ", ".join(s["label"] for s in live if s["state"] == P_ERROR)
            return P_ERROR, f"Not reachable: {failing}"
        if any(s["state"] == P_LIMITED for s in live):
            # Say which source and why: "rationed" alone sends people looking
            # for a fault, when it means a daily budget is spent or a feed
            # could not refresh — and every other source is still checking.
            why = "; ".join(f"{s['label']}: {s['detail']}" for s in live
                            if s["state"] == P_LIMITED)
            return P_LIMITED, f"Scanning, on a reduced budget — {why}"
        st = self.stats()
        return P_OK, (f"Scanning · {st['known_good']:,} known good, "
                      f"{st['flagged']:,} flagged")

    def recent_flags(self) -> list:
        with self._lock:
            return list(self._flagged)

    def verdict_for(self, host):
        """The cached verdict for a host, or None if it has not been checked.
        Cheap enough to call once per connection as the live feed renders."""
        key = normalize_host(host) or str(host or "").strip().lower()
        with self._lock:
            verdict = self._cache.get(key)
            if verdict is not None and not verdict.expired:
                return verdict
            if key in self._inflight:
                return None
            return None

    def is_pending(self, host) -> bool:
        key = normalize_host(host) or str(host or "").strip().lower()
        with self._lock:
            return key in self._inflight

    def sites(self):
        with self._lock:
            return list(self._sites.values())

    def stats(self) -> dict:
        with self._lock:
            known_good = sum(1 for v in self._cache.values() if v.status == CLEAN)
            flagged = sum(1 for v in self._cache.values() if v.status == MALICIOUS)
            allowed = sum(1 for v in self._cache.values() if v.status == ALLOWED)
            unknown = sum(1 for v in self._cache.values()
                          if v.status in (UNKNOWN, ERROR))
            unscanned = sum(1 for r in self._sites.values()
                            if r.verdict is None and not r.pending)
            vt_quota = self._quota_view("vt", _VT_DAILY_CAP)
            gsb_quota = self._quota_view("gsb", _GSB_DAILY_CAP)
            used = vt_quota["used"]
            return {"sites": len(self._sites), "known_good": known_good,
                    "flagged": flagged, "allowed": allowed, "unknown": unknown,
                    "unscanned": unscanned, "queued": len(self._pending),
                    "inflight": len(self._inflight),
                    "vt_queued": len(self._vt_backlog), "vt_used_today": used,
                    "vt_cap": _VT_DAILY_CAP,
                    "gsb_used_today": gsb_quota["used"],
                    "gsb_cap": _GSB_DAILY_CAP,
                    "feed_entries": self._feeds.entry_count()}

    def conn_ids_for(self, host):
        with self._lock:
            record = self._sites.get(host)
            return set(record.conn_ids) if record else set()

    # ── persistence ──────────────────────────────────────────────────────────
    def _load_cache(self):
        data = _read_json(_cache_path())
        now = time.time()
        with self._lock:
            for host, d in (data.get("hosts") or {}).items():
                verdict = Verdict.from_dict(host, d)
                if verdict is not None and verdict.expires_at > now:
                    self._cache[host] = verdict

    def _save_cache(self, force=False):
        with self._lock:
            if not (self._cache_dirty or force):
                return
            now = time.time()
            # ALLOWED is deliberately excluded: cfg["rep_allowlist"] is the only
            # record of an override, so deleting an entry there has to be enough
            # to put the host back under the scanner on the next start.
            items = [(h, v) for h, v in self._cache.items()
                     if v.expires_at > now and v.status != ALLOWED]
            if len(items) > _MAX_CACHE_ENTRIES:
                items.sort(key=lambda kv: kv[1].checked_at, reverse=True)
                items = items[:_MAX_CACHE_ENTRIES]
            payload = {"hosts": {h: v.to_dict() for h, v in items}}
            self._cache_dirty = False
            # The same sweep for memory: a lapsed verdict is never served again
            # (the host is looked up afresh), so keeping it only grows the dict.
            # A lapsed "malicious" stays — it is what a re-check starts from.
            for h in [h for h, v in self._cache.items()
                      if v.expires_at <= now and v.status != MALICIOUS]:
                del self._cache[h]
        _write_json(_cache_path(), payload)

    def _load_quota(self):
        self._quota = _read_json(_quota_path()) or {}

    def _save_quota(self, force=True):
        """Persist the daily API counters. force=False is the periodic flush
        that coalesces the Safe Browsing counts, mirroring _save_cache."""
        with self._lock:
            if not (self._quota_dirty or force):
                return
            payload = {k: dict(v) for k, v in self._quota.items()
                       if isinstance(v, dict)}
            self._quota_dirty = False
        _write_json(_quota_path(), payload)


def _unpack(value):
    """Normalise a provider result to (status, detail, ttl_or_None)."""
    if isinstance(value, (tuple, list)):
        if len(value) >= 3:
            return value[0], value[1], value[2]
        if len(value) == 2:
            return value[0], value[1], None
    return UNKNOWN, str(value), None


def _read_json(path) -> dict:
    """Returns {} on any failure, matching core/updater.py:load_state."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _write_json(path, payload):
    """Atomic replace via a randomly-named temp file, the same shape as
    core/updater.py:save_state. Best-effort: a cache we cannot write is a
    performance problem, not a correctness one."""
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.{secrets.token_hex(8)}.tmp"
        try:
            with open(tmp, "x", encoding="utf-8") as f:
                json.dump(payload, f)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            try:
                os.remove(tmp)
            except OSError:
                pass
    except Exception:
        pass
