"""
ProxyForce - Reputation providers

Three interchangeable sources of a verdict for a hostname, ordered by how much
traffic each can realistically cover:

  LocalFeedProvider   free malware/phishing feeds, matched locally against an
                      in-memory set. No key, no quota, instant. Checks EVERY
                      host. Only as fresh as the last feed download.

  SafeBrowsingProvider  Google Safe Browsing v4. Batches up to 500 hosts per
                      request against a ~10k requests/day quota, so it also
                      checks every host and is the primary filter. Needs a free
                      API key.

  VirusTotalProvider  VirusTotal v3 domain reports, 70+ engines aggregated. The
                      free tier is 4 lookups/minute and 500/day, which cannot
                      keep up with live browsing — so it is a BACKFILL tier that
                      works through hosts as quota allows and raises a flag when
                      it disagrees with the tiers above.

Stdlib only (see core/updater.py: "Stdlib only."). requirements.txt has no
`requests`, and the offline build hardcodes its wheel set in
STEP1_DOWNLOAD_WHEELS.bat / STEP2_BUILD_OFFLINE.bat, so a new pip dependency
would have to be added in five places. urllib.request is sufficient.

All outbound calls egress through the CONFIGURED CORPORATE PROXY via _opener(),
the same approach core/updater.py uses: while ProxyForce runs, the system proxy
points at its own loopback listeners and the TUN captures everything, so an
opener that honoured ambient settings would loop back into the tunnel it is
trying to report on.
"""

import json
import os
import time
import threading
import urllib.error
import urllib.parse
import urllib.request

_UA = "ProxyForce-Reputation"

# Tunable at import time so tests can shrink them (the convention used by
# core/updater.py's _HEALTH_INTERVAL / _STARTED_TIMEOUT).
_TIMEOUT = 30           # seconds, every API call
_FEED_TIMEOUT = 60      # seconds, feed downloads are larger

# Google Safe Browsing accepts at most 500 URLs per threatMatches:find request.
_GSB_MAX_BATCH = 500
_GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
_GSB_THREATS = ["MALWARE", "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"]

_VT_ENDPOINT = "https://www.virustotal.com/api/v3/domains/"
# A single fringe engine flagging a host is noise; VirusTotal aggregates 70+ of
# them and the low-quality ones produce steady false positives. Require two.
_VT_MIN_DETECTIONS = 2

# abuse.ch asks callers not to refetch more often than every 5 minutes; these are
# well inside that. OpenPhish's community feed updates roughly twice a day.
_FEED_SOURCES = (
    ("urlhaus", "https://urlhaus.abuse.ch/downloads/hostfile/", 6 * 3600),
    ("openphish", "https://openphish.com/feed.txt", 12 * 3600),
)
# A corrupt or hostile feed should not exhaust memory.
_FEED_MAX_BYTES = 32 * 1024 * 1024
# A feed that cannot be renewed keeps matching against its last copy — for this
# long. Past it the copy is a list of where malware used to be: sites on it have
# long been cleaned up, and blocking them is breakage with no protection in it.
_FEED_MAX_AGE = 14 * 86400
# After a failed download, wait this long before asking the same feed again.
_FEED_RETRY = 3600


def _data_dir() -> str:
    base = os.environ.get("ProgramData", r"C:\ProgramData")
    return os.path.join(base, "ProxyForce")


def _feed_dir() -> str:
    return os.path.join(_data_dir(), "reputation", "feeds")


# ── HTTP via the configured corporate proxy ───────────────────────────────────
def _opener(cfg: dict):
    """A urllib opener that egresses through the configured corporate proxy.

    Copied deliberately from core/updater.py:_opener rather than shared: the two
    have the same shape today but answer to different failure modes, and the
    updater's is load-bearing for self-update."""
    host = (cfg.get("host") or "").strip()
    port = cfg.get("port")
    if not host:
        return urllib.request.build_opener()
    auth = ""
    if cfg.get("auth_type") == "basic" and cfg.get("username"):
        u = urllib.parse.quote(str(cfg.get("username")), safe="")
        p = urllib.parse.quote(str(cfg.get("password") or ""), safe="")
        auth = f"{u}:{p}@"
    proxy = f"http://{auth}{host}:{port}"
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy}))


class RateLimited(Exception):
    """Provider answered 429. The caller must requeue, not drop, the hosts."""


def _api_get(opener, url, headers=None):
    req = urllib.request.Request(
        url, headers=dict({"User-Agent": _UA, "Accept": "application/json"},
                          **(headers or {})))
    with opener.open(req, timeout=_TIMEOUT) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def _api_post(opener, url, payload):
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"User-Agent": _UA, "Content-Type": "application/json"})
    with opener.open(req, timeout=_TIMEOUT) as r:
        return json.loads(r.read().decode("utf-8", errors="replace"))


def _download(opener, url, max_bytes=_FEED_MAX_BYTES) -> str:
    """Fetch a text feed with a hard size cap, mirroring the running-total check
    core/updater.py:download applies to release zips."""
    req = urllib.request.Request(url, headers={"User-Agent": _UA})
    chunks = []
    total = 0
    with opener.open(req, timeout=_FEED_TIMEOUT) as r:
        declared = r.headers.get("Content-Length")
        if declared and int(declared) > max_bytes:
            raise ValueError(f"feed too large: {declared} bytes")
        while True:
            chunk = r.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError("feed exceeded size cap mid-download")
            chunks.append(chunk)
    return b"".join(chunks).decode("utf-8", errors="replace")


# ── Tier 0: local feeds ───────────────────────────────────────────────────────
class LocalFeedProvider:
    """Known-bad hosts from free feeds, matched against an in-memory set.

    Costs one download per feed every few hours and nothing per host, so it runs
    for every hostname regardless of how much traffic there is.

    Each feed's entries are held separately and REPLACED when the feed is
    downloaded again: a host the feed has dropped stops matching. They used to
    be merged into one set that only ever grew until the app was restarted.

    A URL feed lists pages, not sites. An entry that names a site outright
    (`https://evil.example/`) condemns the site; an entry that names one page of
    it (`https://sharing-service.example/p/abc`) is kept apart as a "page
    listing" — see page_listed() and the scanner for what that is worth."""

    name = "feeds"

    def __init__(self):
        self._lock = threading.Lock()
        self._by_source = {}      # source -> (whole-site hosts, page-only hosts)
        self._fetched_at = {}     # source -> epoch seconds of the copy in use
        self._errors = {}         # source -> why its last refresh failed
        self._next_try = {}       # source -> epoch seconds; no retry before it
        self._loaded = False

    def available(self, cfg) -> bool:
        return bool(cfg.get("rep_feeds"))

    def entry_count(self) -> int:
        data = list(self._by_source.values())
        return sum(len(whole) + len(pages) for whole, pages in data)

    def last_refresh(self) -> float:
        """Epoch seconds of the most recent successful feed fetch, or 0."""
        return max(self._fetched_at.values()) if self._fetched_at else 0.0

    def sources(self) -> list:
        """Per-feed detail for the status view: (name, fetched_at, stale)."""
        now = time.time()
        return [(name, self._fetched_at.get(name, 0.0),
                 now - self._fetched_at.get(name, 0.0) > ttl)
                for name, _url, ttl in _FEED_SOURCES]

    def errors(self) -> dict:
        """{feed name: why it could not be refreshed}. Empty when all is well."""
        return dict(self._errors)

    # Feed parsing ------------------------------------------------------------
    @staticmethod
    def _parse_hostfile(text: str) -> set:
        """A hosts-file feed: `127.0.0.1 evil.example`, with # comments."""
        out = set()
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            parts = line.split()
            # Tolerate both "0.0.0.0 host" and a bare host per line.
            host = parts[1] if len(parts) >= 2 else parts[0]
            host = host.strip().lower().rstrip(".")
            if host and host not in ("localhost", "0.0.0.0", "127.0.0.1"):
                out.add(host)
        return out

    @staticmethod
    def _parse_urllist(text: str) -> tuple:
        """A URL-per-line feed → (hosts listed as a whole site, hosts of which
        only particular pages are listed).

        HTTPS paths are never visible to us (see the module docstring in
        core/reputation), so a page cannot be blocked on its own — only the
        whole host can. That is the right call for `https://evil.example/` and
        the wrong one for a single link on a service thousands of people share."""
        whole, pages = set(), set()
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                parts = urllib.parse.urlsplit(line)
                host = parts.hostname
            except Exception:
                continue
            if not host:
                continue
            host = host.lower().rstrip(".")
            if parts.path in ("", "/") and not parts.query:
                whole.add(host)
            else:
                pages.add(host)
        return whole, pages - whole

    def _parse(self, source: str, text: str) -> tuple:
        if source == "urlhaus":
            return self._parse_hostfile(text), set()
        return self._parse_urllist(text)

    # Refresh -----------------------------------------------------------------
    def _cache_path(self, source: str) -> str:
        return os.path.join(_feed_dir(), f"{source}.txt")

    def _load_cached(self):
        """Populate from disk so a restart is instantly useful and an offline
        machine keeps the last good feed — for as long as that copy is still
        worth acting on (_FEED_MAX_AGE)."""
        with self._lock:
            if self._loaded:
                return
            now = time.time()
            for source, _url, _ttl in _FEED_SOURCES:
                path = self._cache_path(source)
                try:
                    fetched = os.path.getmtime(path)
                    if now - fetched > _FEED_MAX_AGE:
                        self._errors[source] = _too_old(fetched)
                        continue
                    with open(path, "r", encoding="utf-8") as f:
                        self._by_source[source] = self._parse(source, f.read())
                    self._fetched_at[source] = fetched
                except Exception:
                    continue
            self._loaded = True

    def refresh(self, cfg, force=False) -> int:
        """Download any feed whose cache is older than its TTL. Returns the
        number of hosts now loaded. Never raises — a feed being unreachable must
        not take the scanner down — but a failure is no longer silent: errors()
        says which feed and why."""
        if not self._loaded:
            self._load_cached()
        if not self.available(cfg):
            return self.entry_count()
        now = time.time()
        opener = None
        for source, url, ttl in _FEED_SOURCES:
            fetched = self._fetched_at.get(source, 0)
            if fetched and now - fetched > _FEED_MAX_AGE:
                # Could not be renewed for so long that what it lists is history,
                # not a threat list. Stop matching against it.
                self._by_source.pop(source, None)
                self._fetched_at.pop(source, None)
                self._errors.setdefault(source, _too_old(fetched))
            if not force:
                if now - fetched < ttl:
                    continue
                if now < self._next_try.get(source, 0):
                    continue        # failed recently; do not hammer it
            try:
                if opener is None:
                    opener = _opener(cfg)
                text = _download(opener, url)
                parsed = self._parse(source, text)
                if not (parsed[0] or parsed[1]):
                    # Far more likely a broken fetch than a genuinely empty
                    # threat list: keep what we had.
                    raise ValueError("the download contained no entries")
                os.makedirs(_feed_dir(), exist_ok=True)
                path = self._cache_path(source)
                tmp = path + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    f.write(text)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, path)
                self._by_source[source] = parsed        # replaces, never merges
                self._fetched_at[source] = now
                self._errors.pop(source, None)
                self._next_try.pop(source, None)
            except Exception as e:
                self._errors[source] = _why(e)
                self._next_try[source] = now + _FEED_RETRY
        return self.entry_count()

    def lookup(self, hosts, cfg) -> dict:
        """Return {host: (status, detail)} for hosts a feed lists as a site.
        Hosts it says nothing about are omitted — absence is not a clean verdict,
        only the absence of a known-bad listing."""
        if not self._loaded:
            self._load_cached()
        out = {}
        for host in hosts:
            hit = self._match(host)
            if hit:
                out[host] = ("malicious", f"listed in {self.name} ({hit})")
        return out

    def page_listed(self, host: str):
        """The feed that lists one or more PAGES on exactly this host (and not
        the host as a whole), or None. Exact host only: a bad page on
        `a.example` says nothing about `b.a.example`."""
        if not self._loaded:
            self._load_cached()
        for source, (whole, pages) in list(self._by_source.items()):
            if host in pages and host not in whole:
                return source
        return None

    def _match(self, host: str):
        """Exact host, then parent domains — a feed listing `evil.example` should
        also catch `cdn.evil.example`."""
        sets = [whole for whole, _pages in list(self._by_source.values())]
        if any(host in s for s in sets):
            return host
        parts = host.split(".")
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if any(parent in s for s in sets):
                return parent
        return None


def _too_old(fetched: float) -> str:
    return ("no fresh copy since " + time.strftime("%d %b %Y", time.localtime(fetched))
            + " — too old to act on, not used")


def _why(e) -> str:
    """One printable line saying why a feed download failed. For an HTTP error
    the first line of the server's answer is included: it is often the whole
    explanation ("exports now need an Auth-Key")."""
    try:
        if isinstance(e, urllib.error.HTTPError):
            said = ""
            try:
                said = e.read(400).decode("utf-8", errors="replace")
            except Exception:
                pass
            said = said.strip().splitlines()[0] if said.strip() else ""
            said = "".join(c for c in said if 32 <= ord(c) < 127)[:160]
            base = f"HTTP {e.code} {e.reason}"
            if said and not said.lower().startswith(("<", "{")):
                # The server's line usually starts with the same status text.
                return said if said.startswith(str(e.code)) else f"{base}: {said}"
            return base
        reason = getattr(e, "reason", None)
        text = str(reason if reason else e) or e.__class__.__name__
        return "".join(c for c in text if 32 <= ord(c) < 127)[:160]
    except Exception:
        return "download failed"


# ── Tier 1: Google Safe Browsing ──────────────────────────────────────────────
class SafeBrowsingProvider:
    """Google Safe Browsing v4 Lookup API.

    One POST carries up to 500 URLs against a ~10k requests/day quota, i.e. some
    millions of host checks a day — effectively unlimited for one machine, so it
    checks every host rather than being rationed."""

    name = "safebrowsing"

    def available(self, cfg) -> bool:
        return bool((cfg.get("rep_gsb_key") or "").strip())

    def lookup(self, hosts, cfg) -> dict:
        key = (cfg.get("rep_gsb_key") or "").strip()
        hosts = list(hosts)
        if not key or not hosts:
            return {}
        out = {}
        opener = _opener(cfg)
        for i in range(0, len(hosts), _GSB_MAX_BATCH):
            batch = hosts[i:i + _GSB_MAX_BATCH]
            out.update(self._lookup_batch(opener, key, batch))
        return out

    def _lookup_batch(self, opener, key, batch) -> dict:
        # Submitting "https://<host>/" makes GSB apply its normal host-suffix
        # expansion, so a listing on the bare domain matches too.
        payload = {
            "client": {"clientId": "proxyforce", "clientVersion": "1"},
            "threatInfo": {
                "threatTypes": _GSB_THREATS,
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": f"https://{h}/"} for h in batch],
            },
        }
        url = f"{_GSB_ENDPOINT}?key={urllib.parse.quote(key, safe='')}"
        try:
            data = _api_post(opener, url, payload)
        except urllib.error.HTTPError as e:
            if e.code == 429:
                raise RateLimited("safe browsing quota exceeded")
            raise
        out = {}
        # An empty object means nothing in the batch is listed. Only matched
        # entries come back, so a clean verdict is inferred from absence.
        for match in (data.get("matches") or []):
            threat = match.get("threat") or {}
            matched = threat.get("url") or ""
            host = urllib.parse.urlsplit(
                matched if "//" in matched else "https://" + matched).hostname
            if not host:
                continue
            host = host.lower().rstrip(".")
            kind = match.get("threatType") or "THREAT"
            ttl = _parse_cache_duration(match.get("cacheDuration"))
            out[host] = ("malicious", kind.replace("_", " ").title(), ttl)
        for host in batch:
            if host not in out:
                out[host] = ("clean", "not listed by Safe Browsing")
        return out


def _parse_cache_duration(value):
    """GSB returns e.g. "300.000s". Returns seconds as a float, or None."""
    if not value:
        return None
    try:
        return float(str(value).rstrip("s"))
    except ValueError:
        return None


# ── Tier 2: VirusTotal ────────────────────────────────────────────────────────
class VirusTotalProvider:
    """VirusTotal v3 domain reports — one host per request.

    The free tier is 4 requests/minute and 500/day, so this cannot be the filter
    that sees every connection. The scanner uses it to backfill, and the pacing
    and daily counter live in core/reputation (they must survive a restart, which
    a provider instance does not)."""

    name = "virustotal"

    def available(self, cfg) -> bool:
        return bool((cfg.get("rep_vt_key") or "").strip())

    def lookup_one(self, host, cfg):
        """Return (status, detail) for one host, or None if VT knows nothing.
        Raises RateLimited on 429 so the caller requeues instead of dropping."""
        key = (cfg.get("rep_vt_key") or "").strip()
        if not key or not host:
            return None
        opener = _opener(cfg)
        url = _VT_ENDPOINT + urllib.parse.quote(host, safe="")
        try:
            data = _api_get(opener, url, headers={"x-apikey": key})
        except urllib.error.HTTPError as e:
            if e.code == 429:
                raise RateLimited("virustotal quota exceeded")
            if e.code == 404:
                return ("unknown", "not in the VirusTotal dataset")
            raise
        stats = (((data.get("data") or {}).get("attributes") or {})
                 .get("last_analysis_stats") or {})
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        total = sum(int(v or 0) for v in stats.values())
        hits = malicious + suspicious
        if hits >= _VT_MIN_DETECTIONS:
            return ("malicious", f"{hits}/{total} engines flagged it")
        if total:
            return ("clean", f"{hits}/{total} engines flagged it")
        return ("unknown", "no VirusTotal analysis available")
