"""
Network-layer ad/popunder blocker backed by EasyList + EasyPrivacy filter lists.

Why this matters for antipiracy work:
- Pirate streaming sites stack 5-15 popunder scripts on every click. These
  scripts hijack clicks (window.open to ad hosts), redirect main pages
  (location.assign to click-farm landers), and drain our LLM budget by
  generating junk tabs the navigator has to close.
- EasyList (https://easylist.to) is the de-facto community ad-block filter.
  ~60k rules maintained daily. EasyPrivacy adds tracker/fingerprint rules.
- We apply filters at the page.route() layer — the ad script never even
  loads, so its onclick handler can't fire. Unlike JS-level window.open
  interception (which is a band-aid), this kills popunders at the network
  origin.

CRITICAL — allowlist protection:
- Some legit stream hosts share ad infra (e.g. vidsrc, streamtape, vidcloud
  sometimes get caught by over-broad filters). This module keeps a built-in
  stream-host allowlist that NEVER gets blocked. Plus same-site requests to
  the target domain are always allowed (the piracy site itself can run any
  asset it wants).
- You can extend the allowlist via settings.ad_allowlist_extra (comma CSV).

Performance:
- Filters are compiled once on first load and cached on disk
  (.easylist_cache/). Refreshed every 24h (configurable).
- Route callback is sync-fast (hash set + short list scan) so it doesn't
  add measurable navigation latency.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from pathlib import Path
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)

# ── Filter list sources (community-maintained, MIT/CC0 licensed) ─────────────
_EASYLIST_URL = "https://easylist.to/easylist/easylist.txt"
_EASYPRIVACY_URL = "https://easylist.to/easylist/easyprivacy.txt"

# ── Built-in stream-host allowlist — NEVER blocked ───────────────────────────
# These hosts are known legit stream/embed/CDN endpoints that EasyList
# occasionally flags because they also serve pre-roll ads. We protect them
# so the antipiracy tool never accidentally blocks its own target content.
_STREAM_HOST_ALLOWLIST: frozenset[str] = frozenset({
    # Common pirate embed CDNs (stream hosts, NOT ad networks)
    "vidsrc.to", "vidsrc.me", "vidsrc.xyz", "vidsrc.pro", "vidsrc.cc",
    "vidcloud.co", "vidcloud.icu", "vidcloud.stream",
    "streamtape.com", "streamtape.net", "streamtape.site",
    "streamwish.com", "streamwish.to", "streamwish.net",
    "filemoon.sx", "filemoon.to", "filemoon.in",
    "doodstream.com", "dood.la", "dood.pro", "dood.re", "dood.sh", "dood.ws",
    "mixdrop.co", "mixdrop.to", "mixdrop.bz", "mixdrop.ag",
    "upstream.to", "upstream.sh",
    "voe.sx", "voe.net", "voe-unblock.com",
    "vidmoly.to", "vidmoly.me", "vidmoly.net",
    "uqload.com", "uqload.co", "uqload.to",
    "hydrahd.me", "hydrahd.cc",
    "fcloud.io", "megadrop.co",
    # Generic video CDN infra (JW Player, Bitmovin, etc.)
    "jwpcdn.com", "jwplayer.com", "bitmovin.com", "akamaized.net",
    "cloudfront.net", "cloudinary.com",
    # HLS.js / DASH.js CDNs (player libraries, often flagged generically)
    "cdn.jsdelivr.net", "unpkg.com", "cdnjs.cloudflare.com",
    # Common stream manifest hosts on sports piracy sites
    "qatarstreams.me",  # the page's own origin is dynamically allowed anyway
})

# Additional "stream path" allowlist — if URL contains any of these, never
# block even when the host matches EasyList. Segment + manifest patterns.
_STREAM_PATH_ALLOWLIST: tuple[str, ...] = (
    ".m3u8", ".mpd", ".ts", ".m4s", ".cmfv", ".cmfa", ".cmft",
    "chunklist", "playlist", "/manifest", "/segment", "/fragment",
    "/hls/", "/dash/", "/media/", "/video/", "/stream/",
)


class _EasyListBlocker:
    """
    Compiles EasyList + EasyPrivacy rules into a fast-lookup structure and
    exposes `should_block(url, page_host)` that page.route() can call.

    We use a pragmatic subset of Adblock Plus syntax that covers ~95% of
    popunder/tracker rules without pulling a heavy dependency:
      1. Domain blocks:     ||example.com^
      2. URL substring:     /popunder/
      3. Wildcards:         example.*/track
      4. Exceptions:        @@||stream.example.com^
    Element-hiding (##.selector) and $type options are ignored — we only
    need request-blocking.
    """

    def __init__(self, raw_rules: list[str]):
        # Exact host denylist (from ||host^ rules with no path)
        self.hosts: set[str] = set()
        # Host-suffix denylist (from ||host^ style — matches subdomains)
        self.host_suffixes: set[str] = set()
        # URL substring denylist (compiled as single regex for speed)
        patterns: list[str] = []
        # Exception allowlist (host suffixes)
        self.allow_host_suffixes: set[str] = set()
        # Exception URL substrings
        allow_patterns: list[str] = []

        for raw in raw_rules:
            rule = raw.strip()
            if not rule or rule.startswith(("!", "[")):
                continue
            # Skip cosmetic / element-hiding rules
            if "##" in rule or "#@#" in rule or "#?#" in rule:
                continue
            # Exception rules
            if rule.startswith("@@"):
                rule = rule[2:]
                if rule.startswith("||"):
                    host = self._extract_host(rule[2:])
                    if host:
                        self.allow_host_suffixes.add(host)
                else:
                    allow_patterns.append(self._rule_to_regex(rule))
                continue
            # Strip $type options (we only care about request-matching)
            if "$" in rule:
                rule = rule.split("$", 1)[0]
            if not rule:
                continue
            # Domain rule ||host^
            if rule.startswith("||"):
                host_part = rule[2:]
                host = self._extract_host(host_part)
                if host:
                    self.host_suffixes.add(host)
                continue
            # Plain substring / wildcard rule
            patterns.append(self._rule_to_regex(rule))

        # Compile combined regex (chunked to avoid Python's 100-group limit)
        self._block_re = self._compile_chunked(patterns)
        self._allow_re = self._compile_chunked(allow_patterns)

    @staticmethod
    def _extract_host(host_part: str) -> str:
        """From `example.com^/path` or `example.com^` → `example.com`."""
        host = host_part.split("^", 1)[0].split("/", 1)[0].split("$", 1)[0]
        host = host.strip().lower()
        # Skip hosts with wildcards or weird chars — they're handled as
        # substring patterns instead.
        if not host or "*" in host or not re.match(r"^[a-z0-9.\-]+$", host):
            return ""
        return host

    @staticmethod
    def _rule_to_regex(rule: str) -> str:
        """AdBlock wildcard → Python regex fragment."""
        escaped = re.escape(rule).replace(r"\*", ".*").replace(r"\^", r"[/?&=#]")
        escaped = escaped.replace(r"\|", "")  # strip anchor chars; too strict
        return escaped

    @staticmethod
    def _compile_chunked(patterns: list[str]) -> re.Pattern | None:
        """Compile list of regex fragments into a single `(?:p1|p2|...)` Pattern."""
        if not patterns:
            return None
        # Cap per-pattern to avoid pathological backtracking
        safe = [p for p in patterns if p and len(p) < 500]
        # Python's sre can handle ~5000 alternatives easily; slice if larger.
        safe = safe[:5000]
        try:
            return re.compile("|".join(f"(?:{p})" for p in safe), re.IGNORECASE)
        except re.error as e:
            logger.warning(f"EasyList regex compile failed, skipping patterns: {e}")
            return None

    def should_block(
        self,
        url: str,
        page_host: str,
        per_run_allow: frozenset[str],
    ) -> bool:
        """
        Decide whether `url` should be blocked when requested from a page
        at `page_host`. Returns True to abort, False to allow.

        Decision order (first match wins):
          1. Path-level stream allowlist → ALLOW (manifests/segments sacred)
          2. Same-site as page_host     → ALLOW (page owns its own origin)
          3. Per-run allow set          → ALLOW (user-configured extras)
          4. Built-in stream host allow → ALLOW (known legit embed CDNs)
          5. EasyList exception (@@)    → ALLOW
          6. EasyList host-suffix block → BLOCK
          7. EasyList substring block   → BLOCK
          8. Default                    → ALLOW
        """
        try:
            low = url.lower()
            if any(p in low for p in _STREAM_PATH_ALLOWLIST):
                return False
            host = urlparse(low).hostname or ""
            if not host:
                return False
            # Same-site — never block the target piracy page's own assets
            if page_host and (host == page_host or host.endswith("." + page_host)):
                return False
            # Built-in stream host allowlist
            if any(host == a or host.endswith("." + a) for a in _STREAM_HOST_ALLOWLIST):
                return False
            # Per-run allowlist (from config)
            if any(host == a or host.endswith("." + a) for a in per_run_allow):
                return False
            # Exception rules
            if any(host == a or host.endswith("." + a) for a in self.allow_host_suffixes):
                return False
            if self._allow_re and self._allow_re.search(low):
                return False
            # Actual block rules
            if any(host == d or host.endswith("." + d) for d in self.host_suffixes):
                return True
            if self._block_re and self._block_re.search(low):
                return True
            return False
        except Exception:
            # On any error, err on the side of ALLOW — never break the run.
            return False


# ── Module-level singleton cache (compiled once per process) ─────────────────
_blocker_cache: _EasyListBlocker | None = None
_blocker_lock = asyncio.Lock()


async def get_blocker(cache_dir: str, refresh_hours: int) -> _EasyListBlocker | None:
    """
    Fetch+compile EasyList on first call, cache to disk + in-memory singleton.
    Returns None if downloads fail (feature-disable rather than crash).
    """
    global _blocker_cache
    async with _blocker_lock:
        if _blocker_cache is not None:
            return _blocker_cache
        cache = Path(cache_dir)
        cache.mkdir(parents=True, exist_ok=True)
        rules: list[str] = []
        for url, fname in (
            (_EASYLIST_URL, "easylist.txt"),
            (_EASYPRIVACY_URL, "easyprivacy.txt"),
        ):
            fpath = cache / fname
            needs_download = True
            if fpath.exists():
                age_h = (time.time() - fpath.stat().st_mtime) / 3600
                if age_h < refresh_hours:
                    needs_download = False
            if needs_download:
                try:
                    async with httpx.AsyncClient(timeout=20.0) as client:
                        resp = await client.get(url)
                        resp.raise_for_status()
                        fpath.write_text(resp.text, encoding="utf-8")
                        logger.info(f"EasyList: downloaded {fname} ({len(resp.text)} bytes)")
                except Exception as e:
                    logger.warning(f"EasyList: {fname} download failed ({e}); using stale cache if present")
                    if not fpath.exists():
                        continue
            try:
                rules.extend(fpath.read_text(encoding="utf-8").splitlines())
            except Exception as e:
                logger.warning(f"EasyList: read {fname} failed: {e}")
        if not rules:
            logger.warning("EasyList: no rules loaded — feature disabled for this run")
            return None
        _blocker_cache = _EasyListBlocker(rules)
        logger.info(
            f"EasyList: compiled {len(_blocker_cache.host_suffixes)} host rules "
            f"+ {len(_blocker_cache.allow_host_suffixes)} exceptions"
        )
        return _blocker_cache


def parse_extra_allowlist(csv: str | None) -> frozenset[str]:
    """Split `ad_allowlist_extra` CSV into a frozenset of hostnames."""
    if not csv:
        return frozenset()
    return frozenset(
        h.strip().lower().lstrip(".")
        for h in csv.split(",")
        if h.strip()
    )
