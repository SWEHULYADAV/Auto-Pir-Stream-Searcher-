"""
Source-code navigator — finds streams by reading raw HTML/JS, not the rendered GUI.

Flow per URL hop:
  1. httpx GET with Playwright session cookies → raw HTML source
  2. Regex scan HTML/JS for stream URLs directly (.m3u8, .mpd, player configs)
     → If found: return immediately, no browser needed
  3. LLM sees only: relevant JS snippets + filtered navigation links (~300 tokens)
     → Actions: stream_found / navigate / use_browser / give_up
  4. If use_browser → caller hands off to dom_code_navigate (Playwright)

Why this beats DOM/GUI navigation:
  - Many piracy sites embed stream URLs in <script> or player init code
  - httpx fetch is instant — no browser render, no ad scripts, no bot triggers
  - LLM reads source code, not painted pixels → finds URLs humans would miss
  - Falls back to full browser only when JS must execute (runtime-built URLs)
"""

import asyncio
import ipaddress
import json
import logging
import re
import socket
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup

logger = logging.getLogger(__name__)

# ── Realistic browser headers for httpx ──────────────────────────────────────
_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate, br",
    "Connection": "keep-alive",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
    "Cache-Control": "max-age=0",
}

def _is_safe_navigate_url(url: str) -> bool:
    """
    SSRF guard — reject LLM-suggested URLs that point at private/loopback/metadata IPs.
    Piracy sites or a compromised LLM response must not redirect the tool to internal services.
    """
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        host = parsed.hostname or ""
        if not host:
            return False
        # Block AWS/GCP/Azure metadata endpoints by hostname
        if host in ("169.254.169.254", "metadata.google.internal", "metadata.azure.com"):
            return False
        try:
            ip = socket.gethostbyname(host)
            addr = ipaddress.ip_address(ip)
            if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
                return False
        except Exception:
            pass  # can't resolve — allow (piracy sites sometimes have flaky DNS)
        return True
    except Exception:
        return False


# ── Stream URL regex patterns ─────────────────────────────────────────────────
# These look for actual stream URLs embedded in HTML/JS source code

_RE_M3U8 = re.compile(
    r'''["'`](https?://[^"'`\s<>{}\[\]]{10,}\.m3u8(?:[^"'`\s<>{}\[\]]*)?)["'`]''',
    re.IGNORECASE,
)
_RE_MPD = re.compile(
    r'''["'`](https?://[^"'`\s<>{}\[\]]{10,}\.mpd(?:[^"'`\s<>{}\[\]]*)?)["'`]''',
    re.IGNORECASE,
)
_RE_HLS_PATH = re.compile(
    r'''["'`](https?://[^"'`\s<>{}\[\]]{10,}/(?:hls|chunklist|playlist|live)/[^"'`\s<>{}\[\]]{5,})["'`]''',
    re.IGNORECASE,
)
_RE_FRAG = re.compile(
    r'''["'`](https?://[^"'`\s<>{}\[\]]{10,}\.(?:m4s|cmfv|cmfa|cmft)(?:[^"'`\s<>{}\[\]]*)?)["'`]''',
    re.IGNORECASE,
)
_RE_WSS = re.compile(
    r'''["'`](wss?://[^"'`\s<>{}\[\]]{10,})["'`]''',
    re.IGNORECASE,
)
_RE_DASH_PATH = re.compile(
    r'''["'`](https?://[^"'`\s<>{}\[\]]{10,}/dash/[^"'`\s<>{}\[\]]{5,})["'`]''',
    re.IGNORECASE,
)
# Named property patterns: file:"...", src:"...", streamUrl:"...", etc.
_RE_NAMED = re.compile(
    r'''(?:file|src|source|url|stream|hls|dash|m3u8|manifest|streamUrl|hlsUrl|videoUrl|playUrl|videoSource|cdnUrl|streamlink)\s*[=:]\s*["'`](https?://[^"'`\s<>]{15,})["'`]''',
    re.IGNORECASE,
)
# Playerjs base64-encoded stream URLs — extremely common on cricket sites
# Pattern: playerjs.file("aHR0cHM6Ly9zdHJlYW0u...") OR Playerjs({file:"base64"})
_RE_PLAYERJS_B64 = re.compile(
    r'''(?:playerjs|Playerjs)\s*[.(]\s*(?:file\s*[:(]\s*)?["'`]([A-Za-z0-9+/=]{30,})["'`]''',
    re.IGNORECASE,
)
# data-file / data-src / data-url HTML attributes (crichd, smartcric pattern)
_RE_DATA_ATTR = re.compile(
    r'''data-(?:file|src|url|stream|video)\s*=\s*["'](https?://[^"']{15,}|[A-Za-z0-9+/=]{30,})["']''',
    re.IGNORECASE,
)
# jwplayer sources array: sources:[{file:"url"}]
_RE_JW_SOURCES = re.compile(
    r'''sources\s*:\s*\[\s*\{[^}]*?file\s*:\s*["'`](https?://[^"'`\s<>]{15,})["'`]''',
    re.IGNORECASE,
)

# Relative stream paths — /hls/..., /live/..., /stream/..., /dash/...
# Captured only when base_url is known so we can make them absolute.
_RE_RELATIVE_STREAM = re.compile(
    r'''["'`]((?:/[^"'`\s<>{}\[\]]{5,})?/(?:hls|live|stream|dash|chunklist|playlist)[^"'`\s<>{}\[\]]{3,}\.(?:m3u8|mpd|m4s|ts)(?:\?[^"'`\s<>{}\[\]]*)?)["'`]''',
    re.IGNORECASE,
)

_ALL_STREAM_RE = [_RE_M3U8, _RE_MPD, _RE_HLS_PATH, _RE_DASH_PATH, _RE_NAMED, _RE_JW_SOURCES, _RE_FRAG, _RE_WSS]

# Things that look like URLs but are not streams
_NOT_STREAM = re.compile(
    r'(cdn\.jsdelivr|cdnjs\.|jquery|bootstrap|font|\.css|\.js\b|\.png|\.jpg|\.gif|\.ico|'
    r'analytics|gtag|facebook|twitter|instagram|recaptcha|captcha|ads\.)',
    re.IGNORECASE,
)

# Player init keywords — scripts containing these are most likely to have stream URLs
_PLAYER_KW = re.compile(
    r'(jwplayer|playerjs|Playerjs|videojs|clappr|plyr|hls\.js|dashjs|MediaPlayer|HlsPlayer|'
    r'\.m3u8|\.mpd|streamUrl|hlsUrl|videoUrl|file\s*:|source\s*:|cdnUrl|'
    r'fetch\s*\(|XMLHttpRequest|\.open\s*\()',
    re.IGNORECASE,
)

# Navigation noise — skip links to these
_NAV_NOISE = re.compile(
    r'\b(login|sign.?up|register|password|forgot|download|casino|bet|apk|'
    r'telegram|instagram|facebook|twitter|youtube|tiktok|whatsapp|'
    r'privacy|terms|cookie|contact|about|faq|sitemap|advertis|sponsor|'
    r'mailto:|javascript:)\b',
    re.IGNORECASE,
)

# Generic media/navigation signals for link filtering (all content types)
_NAV_SIGNALS = frozenset({
    "live", "stream", "watch", "play", "server", "channel", "match",
    "event", "episode", "broadcast", "feed", "video", "media", "hd",
    "link", "source", "mirror", "backup", "embed", "player",
    "league", "cup", "tour", "series", "final", "round", "show", "schedule",
    # Cricket/sports
    "cricket", "t20", "odi", "test", "ipl", "bbl", "psl", "lpl", "icc",
    "innings", "over", "wicket", "batting", "bowling", "score",
    # Movie/TV
    "movie", "film", "season", "trailer", "cinema", "hdrip", "webrip",
    "bluray", "720p", "1080p", "4k", "download", "subtitle", "torrent",
    # Music
    "music", "song", "album", "artist", "audio", "track", "concert",
    # Events
    "conference", "award", "festival", "premiere", "launch",
})

# Known embed/player hosting domains — iframes from these sites contain actual streams
_EMBED_HOSTS = re.compile(
    r'(?:doodstream|dood\.(?:la|re|to|watch|so|pm)|'
    r'streamtape\.(?:com|co|net|to|xyz)|'
    r'filemoon\.(?:sx|to|in)|'
    r'vidmoly\.to|mixdrop\.(?:co|to|ag)|'
    r'upstream\.to|voe\.sx|'
    r'streamwish\.(?:com|to)|wishembed\.pro|'
    r'embedsito\.com|playvid\.cc|'
    r'fembed\.com|femax20\.com|fcdn\.stream|'
    r'supervideo\.tv|waaw\.tv|hqq\.tv|netu\.tv|'
    r'vudeo\.net|evoload\.io|gounlimited\.to|'
    r'mp4upload\.com|sendvid\.com|'
    r'ok\.ru/videoembed|dailymotion\.com/embed)',
    re.IGNORECASE,
)

# iframe src extractor — piracy sites embed streams via iframe to above hosts
_RE_IFRAME_SRC = re.compile(
    r'<iframe[^>]+src\s*=\s*["\']([^"\']+)["\']',
    re.IGNORECASE,
)

# ── LLM prompt for source analysis ───────────────────────────────────────────
_SOURCE_PROMPT = """\
You are analyzing raw HTML/JavaScript source code of a suspected content-hosting or streaming website.
Your goal: determine how the target player or media source loads and find the most relevant media URL.

Target:
- Category: {sport}
- Event: {event}
- Entities / participants: {teams}

Current URL: {url}

JAVASCRIPT PLAYER CODE found on this page:
{js_snippet}

NAVIGATION LINKS found (filtered):
{links}

Based on the source code above, choose ONE action — respond with ONLY one JSON object:

{{"action": "stream_found",  "url": "https://...",  "reason": "found in source at ..."}}
{{"action": "navigate",      "url": "https://...",  "reason": "this URL looks like the target page/player page"}}
{{"action": "use_browser",   "reason": "stream URL is built at runtime by JS, need browser to execute"}}
{{"action": "give_up",       "reason": "no stream-related code or links found"}}

Rules:
- If you see a .m3u8 or .mpd URL directly in the JS → stream_found with that URL
- If you see an API endpoint that likely returns stream info → navigate to it
- If code uses obfuscation / eval / atob / runtime construction → use_browser
- If page has clear navigation links to a relevant target page/player page → navigate
- NEVER return use_browser unless the JS is clearly obfuscated or dynamic\
"""


# ── Obfuscation detector ──────────────────────────────────────────────────────
_RE_EVAL_ATOB = re.compile(r'eval\s*\(\s*(?:atob|unescape)\s*\(', re.IGNORECASE)
_RE_LONG_B64  = re.compile(r'["\'][A-Za-z0-9+/=]{200,}["\']')


def _is_heavily_obfuscated(js: str) -> bool:
    """
    Returns True if the JS snippet is too obfuscated for LLM analysis.
    Criteria:
      - eval(atob(...)) or eval(unescape(...)) pattern — classic packer
      - A single string literal > 200 chars of base64 — bundled obfuscator
      - >60% of non-space chars are hex digits — hex-array obfuscator
    Any one of these is enough to skip the LLM and go straight to browser.
    """
    if not js or js == "(no player JS found)":
        return False
    if _RE_EVAL_ATOB.search(js):
        return True
    if _RE_LONG_B64.search(js):
        return True
    stripped = re.sub(r'\s', '', js)
    # Require >500 stripped chars to avoid false-positives on short minified snippets
    # (e.g. hex colour strings in CSS-in-JS can hit 60% hex on small samples)
    if len(stripped) > 500:
        hex_chars = sum(1 for c in stripped if c in "0123456789abcdefABCDEF")
        if hex_chars / len(stripped) > 0.60:
            return True
    return False


# ── Core functions ────────────────────────────────────────────────────────────

async def get_playwright_cookies(context) -> dict:
    """Extract current cookies from Playwright context for httpx session reuse."""
    try:
        raw = await context.cookies()
        return {c["name"]: c["value"] for c in raw}
    except Exception:
        return {}


async def fetch_source(
    url: str,
    cookies: dict | None = None,
    referer: str | None = None,
    timeout: int = 12,
    proxy: str | None = None,
) -> str | None:
    """
    Fetch raw HTML source via httpx with browser-like headers.
    Uses Playwright session cookies so the site sees a consistent session.
    Proxy is passed through so source scans use the same route as the browser
    (opsec: prevents source-phase IP differing from browser-phase IP).
    Returns HTML string or None on failure.
    """
    from .config import settings as _settings
    effective_proxy = proxy if proxy is not None else _settings.proxy_url
    hdrs = dict(_HEADERS)
    if referer:
        hdrs["Referer"] = referer
    client_kwargs: dict = {
        "headers": hdrs,
        "cookies": cookies or {},
        "follow_redirects": True,
        "timeout": timeout,
    }
    if effective_proxy:
        client_kwargs["proxy"] = effective_proxy
    try:
        async with httpx.AsyncClient(**client_kwargs) as client:
            resp = await client.get(url)
            if resp.status_code < 400:
                return resp.text
            logger.debug(f"[source_nav] fetch {url[:60]} → HTTP {resp.status_code}")
    except Exception as e:
        logger.debug(f"[source_nav] fetch failed {url[:60]}: {e}")
    return None


def extract_streams_from_source(html: str, base_url: str = "") -> list[str]:
    """
    Regex scan raw HTML/JS source for stream URLs.
    Returns deduplicated list of valid stream URLs.
    Handles: direct URLs, relative paths, playerjs base64, data-file attributes, jwplayer sources.
    base_url is used to resolve relative stream paths (e.g. /hls/live.m3u8).
    """
    import base64 as _b64
    found: set[str] = set()
    _base_parsed = urlparse(base_url) if base_url else None

    def _make_absolute(path: str) -> str:
        """Resolve a relative path against base_url."""
        if not _base_parsed:
            return ""
        if path.startswith("//"):
            return f"{_base_parsed.scheme}:{path}"
        if path.startswith("/"):
            return f"{_base_parsed.scheme}://{_base_parsed.netloc}{path}"
        return urljoin(base_url, path)

    def _add_if_stream(url: str) -> None:
        url = url.strip()
        if not url.startswith(("http", "wss://", "ws://")):
            return
        if _NOT_STREAM.search(url):
            return
        low = url.lower()
        if any(s in low for s in (".m3u8", ".mpd", ".m4s", ".cmf", "/hls/", "/dash/", "/live/", "/stream/", "chunklist", "playlist.m3")):
            found.add(url)
        elif url.startswith(("wss://", "ws://")):
            found.add(url)

    # Standard regex patterns
    for pat in _ALL_STREAM_RE:
        for m in pat.finditer(html):
            _add_if_stream(m.group(1))

    # Playerjs base64 decoding — extremely common on cricket sites (crichd, smartcric, touchcric)
    # playerjs.file("aHR0cHM6...") where the string is base64-encoded stream URL
    for m in _RE_PLAYERJS_B64.finditer(html):
        raw = m.group(1)
        # Try it as base64 first; also try it as direct URL
        try:
            # Pad base64 to multiple of 4
            decoded = _b64.b64decode(raw + "==").decode("utf-8", errors="ignore").strip()
            if decoded.startswith(("http://", "https://", "//")):
                if decoded.startswith("//"):
                    decoded = "https:" + decoded
                _add_if_stream(decoded)
        except Exception:
            pass
        # Also try as plain URL in case it's not encoded
        _add_if_stream(raw)

    # data-file / data-src / data-url HTML attributes
    for m in _RE_DATA_ATTR.finditer(html):
        val = m.group(1).strip()
        if val.startswith("http"):
            _add_if_stream(val)
        else:
            # May be base64 encoded
            try:
                decoded = _b64.b64decode(val + "==").decode("utf-8", errors="ignore").strip()
                if decoded.startswith("http"):
                    _add_if_stream(decoded)
            except Exception:
                pass

    # Relative stream paths — only scan when base_url is known so we can resolve them
    if base_url:
        for m in _RE_RELATIVE_STREAM.finditer(html):
            rel = m.group(1).strip()
            if rel:
                abs_url = _make_absolute(rel)
                if abs_url:
                    _add_if_stream(abs_url)

    return list(found)


def extract_embed_iframes(html: str, base_url: str = "") -> list[str]:
    """
    Extract iframe src URLs pointing to known embed/player hosts.
    These iframes load the actual stream player — navigate to them to find the stream.
    """
    found: list[str] = []
    seen: set[str] = set()
    for m in _RE_IFRAME_SRC.finditer(html):
        src = m.group(1).strip()
        if not src or src in seen:
            continue
        seen.add(src)
        if src.startswith("//"):
            src = "https:" + src
        elif src.startswith("/") and base_url:
            parsed = urlparse(base_url)
            src = f"{parsed.scheme}://{parsed.netloc}{src}"
        if src.startswith("http") and _EMBED_HOSTS.search(src):
            found.append(src)
    return found


_EXTERNAL_PLAYER_RE = re.compile(
    r'(player|config|stream|embed|hls|dash|jwplayer|clappr|videojs|plyr)',
    re.IGNORECASE,
)


def extract_player_js(html: str, max_chars: int = 2000) -> tuple[str, list[str]]:
    """
    Extract JS snippets most likely to contain stream/player initialization.
    Returns (inline_js_string, external_script_srcs_to_fetch).
    """
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return "(no player JS found)", []

    snippets: list[str] = []
    external_srcs: list[str] = []

    for script in soup.find_all("script"):
        src = script.get("src", "")
        if src:
            # Collect external scripts that look like player/config files
            if _EXTERNAL_PLAYER_RE.search(src) and not _NOT_STREAM.search(src):
                external_srcs.append(src)
            continue
        text = (script.string or "").strip()
        if not text or len(text) < 30:
            continue
        if not _PLAYER_KW.search(text):
            continue
        lines = []
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if _PLAYER_KW.search(stripped):
                lines.append(stripped[:200])
        if lines:
            snippets.append("\n".join(lines[:25]))

    combined = "\n---\n".join(snippets)
    return combined[:max_chars] if combined else "(no player JS found)", external_srcs


def extract_nav_links(html: str, base_url: str, max_links: int = 30) -> list[dict]:
    """
    Extract navigation-relevant links from HTML source.
    Returns list of {text, url} dicts filtered to sport/stream signals only.
    """
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return []

    for tag in soup(["script", "style", "noscript", "footer", "head"]):
        tag.decompose()

    results: list[dict] = []
    seen: set[str] = set()
    base = urlparse(base_url)

    for el in soup.find_all("a", href=True):
        text = " ".join((el.get_text(separator=" ", strip=True) or "").split())[:80]
        href = (el.get("href") or "").strip()
        if not href or href.startswith("#") or href.startswith("javascript"):
            continue

        # Make absolute
        if href.startswith("//"):
            href = f"{base.scheme}:{href}"
        elif href.startswith("/"):
            href = f"{base.scheme}://{base.netloc}{href}"
        elif not href.startswith("http"):
            href = urljoin(base_url, href)

        low = f"{text} {href}".lower()
        if _NAV_NOISE.search(low):
            continue
        if not any(s in low for s in _NAV_SIGNALS):
            continue

        key = f"{text[:50]}|{href[:80]}"
        if key in seen:
            continue
        seen.add(key)
        results.append({"text": text, "url": href})
        if len(results) >= max_links:
            break

    return results


async def _llm_analyze_source(
    llm,
    url: str,
    js_snippet: str,
    nav_links: list[dict],
    target_info: dict,
) -> dict:
    """Ask LLM to analyze page source and decide next action."""
    links_text = "\n".join(
        f"  {i+1}. [{item['text'][:60]}] → {item['url'][:100]}"
        for i, item in enumerate(nav_links[:20])
    ) or "  (none found)"

    prompt = _SOURCE_PROMPT.format(
        sport=target_info.get("sport", "?"),
        event=target_info.get("event", "?"),
        teams=target_info.get("teams", "?"),
        url=url,
        js_snippet=js_snippet,
        links=links_text,
    )
    try:
        raw = await llm.chat(
            messages=[{"role": "user", "content": prompt}],
            temperature=0.1,
        )
        clean = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw.strip(), flags=re.MULTILINE).strip()
        return json.loads(clean)
    except Exception as e:
        err = str(e).lower()
        if any(k in err for k in ("quota", "resource_exhausted", "429", "limit")):
            return {"action": "use_browser", "reason": f"LLM rate limit: {e}"}
        logger.debug(f"[source_nav] LLM parse error: {e}")
        return {"action": "use_browser", "reason": f"LLM error: {e}"}


async def source_navigate(
    start_url: str,
    target_info: dict,
    llm,
    playwright_context,      # Playwright BrowserContext — for cookie extraction
    case_id: str = "nav",
    max_hops: int = 8,
    progress_cb=None,
) -> dict:
    """
    Navigate to a stream URL using HTML source analysis — no browser rendering.

    Returns:
        {
            "found":        bool,
            "streams":      list[str],   # stream URLs found in source
            "method":       str,         # "source_regex" | "source_llm" | "use_browser"
            "hops":         int,
            "description":  str,
        }
    """
    async def _progress(stage: str, msg: str, level: str = "info", payload: dict | None = None):
        if progress_cb:
            try:
                await progress_cb(stage, msg, level=level, payload=payload or {})
            except Exception:
                pass

    cookies = await get_playwright_cookies(playwright_context)
    current_url = start_url
    visited: set[str] = {start_url}
    hop = 0

    while hop < max_hops:
        hop += 1
        logger.info(f"[{case_id}] source_nav hop {hop}/{max_hops}: {current_url[:80]}")
        await _progress(
            "source_nav",
            f"Source scan hop {hop}/{max_hops}: {current_url[:80]}",
            payload={"hop": hop, "url": current_url},
        )

        # ── Fetch HTML source ─────────────────────────────────────────────
        referer = start_url if hop > 1 else None
        html = await fetch_source(current_url, cookies=cookies, referer=referer)
        if not html:
            logger.warning(f"[{case_id}] source_nav: fetch failed at {current_url[:60]}")
            await _progress("source_nav", f"Fetch failed: {current_url[:60]}", "warn")
            break

        # ── Early exit: SPA / Cloudflare Pages / React app detection ────────
        # These apps render nothing useful in raw HTML — <div id="root"> with no content.
        # Source nav cannot help; go straight to browser.
        is_spa = (
            re.search(r'<div[^>]+id=["\'](?:root|app|__next|__nuxt)["\'][^>]*>\s*</div>', html, re.IGNORECASE)
            or (re.search(r'<div[^>]+id=["\'](?:root|app)["\']', html, re.IGNORECASE)
                and len(re.findall(r'<(?:a|button|li)[^>]*>', html)) < 5)
        )
        if is_spa:
            logger.info(f"[{case_id}] source_nav: SPA detected (React/Next.js/CF Pages) — deferring to browser")
            await _progress("source_nav", "SPA/React app detected — deferring to browser (source phase skipped)", "warn")
            break

        # ── Phase 1: direct regex scan ────────────────────────────────────
        streams = extract_streams_from_source(html, base_url=current_url)
        if streams:
            logger.info(f"[{case_id}] source_nav: found {len(streams)} stream(s) via regex at hop {hop}")
            await _progress(
                "stream_signals",
                f"Stream URL(s) found directly in page source: {streams[0][:80]}",
                "success",
                payload={"streams": streams, "method": "source_regex", "hop": hop},
            )
            return {
                "found": True,
                "streams": streams,
                "method": "source_regex",
                "hops": hop,
                "description": f"Found {len(streams)} stream URL(s) directly in HTML/JS source at hop {hop}",
            }

        # ── Phase 1.5: embed iframe detection ────────────────────────────
        # Movie/TV piracy sites embed streams via iframe to known player hosts
        # (doodstream, streamtape, filemoon, etc.). Navigate into the embed.
        embed_iframes = extract_embed_iframes(html, current_url)
        if embed_iframes:
            embed_url = embed_iframes[0]
            if embed_url not in visited:
                visited.add(embed_url)
                logger.info(f"[{case_id}] source_nav: embed iframe detected → {embed_url[:80]}")
                await _progress(
                    "source_nav",
                    f"Embed player iframe detected ({urlparse(embed_url).netloc}): navigating in",
                    payload={"hop": hop, "embed_url": embed_url},
                )
                current_url = embed_url
                continue

        # ── Phase 2: LLM analyzes JS + links ─────────────────────────────
        if llm is None:
            logger.info(f"[{case_id}] source_nav: no LLM, falling back to browser")
            break

        js_snippet, external_srcs = extract_player_js(html)
        nav_links  = extract_nav_links(html, current_url)

        # ── Fetch external player config JS in parallel ───────────────────
        if external_srcs:
            def _abs(src: str) -> str:
                if src.startswith("//"): return urlparse(current_url).scheme + ":" + src
                if src.startswith("/"): p = urlparse(current_url); return f"{p.scheme}://{p.netloc}{src}"
                if not src.startswith("http"): return urljoin(current_url, src)
                return src
            abs_srcs = [_abs(s) for s in external_srcs[:4]]
            ext_results = await asyncio.gather(
                *[fetch_source(s, cookies=cookies, referer=current_url, timeout=8) for s in abs_srcs],
                return_exceptions=True,
            )
            for ext_src, ext_html in zip(abs_srcs, ext_results):
                if not ext_html or isinstance(ext_html, Exception):
                    continue
                ext_streams = extract_streams_from_source(ext_html, base_url=ext_src)
                if ext_streams:
                    logger.info(f"[{case_id}] source_nav: found {len(ext_streams)} stream(s) in external JS: {ext_src[:60]}")
                    await _progress("stream_signals", f"Stream URL found in external player JS: {ext_streams[0][:80]}", "success",
                                    payload={"streams": ext_streams, "method": "external_js", "src": ext_src})
                    return {"found": True, "streams": ext_streams, "method": "external_js",
                            "hops": hop, "description": f"Found stream URL in external JS: {ext_src[:60]}"}
                ext_snippet, _ = extract_player_js(ext_html, max_chars=800)
                if ext_snippet != "(no player JS found)":
                    js_snippet = (js_snippet + f"\n---[external: {ext_src[-40:]}]---\n" + ext_snippet)[:2800]

        logger.info(
            f"[{case_id}]   js_snippet={len(js_snippet)}chars, links={len(nav_links)}"
        )

        # ── Skip LLM if JS is heavily obfuscated — LLM can't extract from it ─
        # Obfuscated JS (eval/atob, long base64 strings, >60% hex chars) yields
        # no useful output from the LLM; defer directly to browser execution.
        if _is_heavily_obfuscated(js_snippet):
            logger.info(f"[{case_id}] source_nav: heavily obfuscated JS detected — deferring to browser")
            await _progress(
                "source_nav",
                "JS appears heavily obfuscated (eval/atob or base64) — deferring to browser executor",
                "warn",
                payload={"hop": hop, "reason": "obfuscated_js"},
            )
            break

        # Skip LLM when there's nothing meaningful to analyze — LLM returns empty
        # response on <50 chars JS + 0 links, causing a json.loads parse error.
        if len(js_snippet) < 50 and not nav_links:
            logger.info(f"[{case_id}] source_nav: insufficient content ({len(js_snippet)} chars, 0 links) — deferring to browser")
            break

        await _progress(
            "source_nav",
            f"No direct stream found; asking LLM to analyze source ({len(js_snippet)} chars JS, {len(nav_links)} links)",
            payload={"hop": hop, "js_len": len(js_snippet), "links": len(nav_links)},
        )

        action = await _llm_analyze_source(llm, current_url, js_snippet, nav_links, target_info)
        act = action.get("action", "use_browser")
        reason = action.get("reason", "")

        logger.info(f"[{case_id}]   LLM → {act}  {reason[:60]}")

        if act == "stream_found":
            url = (action.get("url") or "").strip()
            if url:
                await _progress("stream_signals", f"LLM identified stream URL in source: {url[:80]}", "success")
                return {
                    "found": True,
                    "streams": [url],
                    "method": "source_llm",
                    "hops": hop,
                    "description": f"LLM found stream URL in page source: {reason}",
                }

        if act == "navigate":
            next_url = (action.get("url") or "").strip()
            if next_url and next_url not in visited and _is_safe_navigate_url(next_url):
                visited.add(next_url)
                current_url = next_url
                await _progress(
                    "source_nav",
                    f"LLM navigating to: {next_url[:80]}",
                    payload={"hop": hop, "next_url": next_url, "reason": reason},
                )
                continue

        # use_browser or give_up or bad response → stop source phase
        if act == "give_up":
            logger.info(f"[{case_id}] source_nav: LLM gave up — {reason}")
            await _progress("source_nav", f"Source analysis gave up: {reason}", "warn")
            return {
                "found": False,
                "streams": [],
                "method": "give_up",
                "hops": hop,
                "description": f"Source analysis exhausted: {reason}",
            }

        # use_browser
        logger.info(f"[{case_id}] source_nav: handing off to browser — {reason}")
        await _progress(
            "source_nav",
            f"Source analysis deferred to browser: {reason}",
            "warn",
            payload={"hop": hop, "reason": reason},
        )
        break

    return {
        "found": False,
        "streams": [],
        "method": "use_browser",
        "hops": hop,
        "description": "Source analysis did not find stream; browser navigation required",
    }
