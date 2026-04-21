"""
Index-based DOM navigator.

Every navigation step:
  1. Dismiss overlays / popups (code)
  2. One JS call: filter relevant elements + assign data-pidx to each in live DOM
  3. LLM sees an indexed list of interactive candidates
  4. Click via data-pidx attribute — avoids fragile text matching
  5. After each landing: mechanically trigger common play/server/watch buttons
  6. Check if target media / stream / player signals were detected → stop
"""

import asyncio
import hashlib
import json
import logging
import random
import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup
import litellm
from playwright.async_api import Page
from .config import settings

logger = logging.getLogger(__name__)


_PLANNER_PROMPT = """\
You are a senior navigation planner for an antipiracy evidence collector.

A junior LLM agent is clicking around a piracy website trying to reach a
specific stream, but it has gotten stuck (the page DOM has not changed, or
the URL keeps regressing to the homepage). Break the deadlock with a short
subgoal plan.

TARGET CONTENT
content_type : {content_type}
sport/cat    : {sport}
event/title  : {event}
teams/ids    : {teams}

CURRENT SITUATION
current_url  : {current_url}
landing_host : {landing_host}
steps_used   : {steps}/{max_steps}
drift_events : {drift_events}
last_actions_tried : {recent_actions}

ARIA SNAPSHOT (interactive handles visible to the agent)
{aria_snapshot}

Return STRICT JSON with this shape, no prose, no markdown:
{{
  "subgoals": [
    "<short imperative, 3-8 words>",
    "<next subgoal>",
    ...
  ],
  "current_focus": "<the subgoal the agent should attack RIGHT NOW>",
  "banned_actions": [
    "<action description to avoid because it caused drift>"
  ],
  "suggested_ref_or_role": "<ref=eN or role:button name=Server 1>",
  "rationale": "<one sentence why this plan breaks the deadlock>"
}}

Rules:
- 2 to 5 subgoals max. Keep them specific to this site and target.
- current_focus must be ONE of the subgoals.
- suggested_ref_or_role must correspond to an element visible in the
  ARIA snapshot. If nothing obvious is present, return "" and rely on
  subgoals alone.
- banned_actions should list specific clicks that were attempted and caused
  drift (e.g. "click 'Ice Hockey' link at top-nav", "reload page").
"""


async def run_planner(
    case_id: str,
    content_type: str,
    sport: str,
    event: str,
    teams: str,
    current_url: str,
    landing_host: str,
    aria_snapshot: str,
    steps: int,
    max_steps: int,
    drift_events: int,
    recent_actions: list[str],
    model: str,
    api_key: str | None,
    base_url: str | None,
) -> dict | None:
    try:
        from .llm_client import _safe_temperature
    except Exception:
        def _safe_temperature(_m: str, t: float) -> float:
            return t

    prompt = _PLANNER_PROMPT.format(
        content_type=content_type or "sports",
        sport=sport or "",
        event=event or "",
        teams=teams or "",
        current_url=current_url or "",
        landing_host=landing_host or "",
        steps=steps,
        max_steps=max_steps,
        drift_events=drift_events,
        recent_actions=", ".join((recent_actions or [])[-5:]) or "(none)",
        aria_snapshot=(aria_snapshot or "")[:5000],
    )

    kwargs: dict = {
        "model": model,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": _safe_temperature(model, 0.1),
    }
    if api_key:
        kwargs["api_key"] = api_key
    if base_url:
        kwargs["base_url"] = base_url

    try:
        resp = await litellm.acompletion(**kwargs)
        raw = (resp.choices[0].message.content or "").strip()
        plan = _extract_json_object(raw)
        if not plan:
            logger.debug(f"[{case_id}] planner: JSON parse failed")
            return None
        plan.setdefault("subgoals", [])
        plan.setdefault("current_focus", "")
        plan.setdefault("banned_actions", [])
        plan.setdefault("suggested_ref_or_role", "")
        plan.setdefault("rationale", "")
        logger.info(
            f"[{case_id}] planner: focus='{plan['current_focus'][:60]}' "
            f"subgoals={len(plan['subgoals'])} "
            f"rationale='{plan['rationale'][:80]}'"
        )
        return plan
    except Exception as e:
        logger.debug(f"[{case_id}] planner call failed: {e}")
        return None


async def _ghost_click(page: Page, element) -> bool:
    """
    Click an element via a smooth bezier-curve mouse path instead of
    Playwright's instant teleport click — bypasses WAF bot-detection
    that fingerprints inhuman click trajectories.

    Returns True on success, False if bounding box unavailable.
    """
    try:
        box = await element.bounding_box()
        if not box:
            await element.click(timeout=4000)
            return True

        tx = box["x"] + box["width"] / 2 + random.uniform(-3, 3)
        ty = box["y"] + box["height"] / 2 + random.uniform(-2, 2)

        # Start from a random point near the edge of the viewport
        vp = page.viewport_size or {"width": 1280, "height": 720}
        sx = random.uniform(vp["width"] * 0.05, vp["width"] * 0.95)
        sy = random.uniform(vp["height"] * 0.05, vp["height"] * 0.95)

        # Cubic bezier control points (randomised for each click)
        cp1x = sx + (tx - sx) * random.uniform(0.2, 0.4) + random.uniform(-60, 60)
        cp1y = sy + (ty - sy) * random.uniform(0.1, 0.3) + random.uniform(-40, 40)
        cp2x = sx + (tx - sx) * random.uniform(0.6, 0.8) + random.uniform(-40, 40)
        cp2y = sy + (ty - sy) * random.uniform(0.7, 0.9) + random.uniform(-30, 30)

        steps = random.randint(18, 28)
        # Perlin-noise jitter seed — sum of 3 octaves, decaying amplitude
        # Simulates the natural micro-tremor of a human hand during mouse travel
        _jitter_state = [random.random() * 100, random.random() * 100]
        def _perlin_jitter(amp: float = 1.8) -> tuple[float, float]:
            _jitter_state[0] += 0.18 + random.uniform(-0.05, 0.05)
            _jitter_state[1] += 0.15 + random.uniform(-0.04, 0.04)
            jx = (random.uniform(-1,1)*0.5 + random.uniform(-1,1)*0.3 + random.uniform(-1,1)*0.2) * amp
            jy = (random.uniform(-1,1)*0.5 + random.uniform(-1,1)*0.3 + random.uniform(-1,1)*0.2) * amp
            return jx, jy

        for i in range(steps + 1):
            t = i / steps
            mt = 1 - t
            x = mt**3*sx + 3*mt**2*t*cp1x + 3*mt*t**2*cp2x + t**3*tx
            y = mt**3*sy + 3*mt**2*t*cp1y + 3*mt*t**2*cp2y + t**3*ty
            jx, jy = _perlin_jitter(amp=1.4 * (1 - t * 0.5))  # jitter fades near target
            await page.mouse.move(x + jx, y + jy)
            # Occasional micro-pause (simulates human attention shift mid-movement)
            delay = random.uniform(0.008, 0.022)
            if random.random() < 0.12:
                delay += random.uniform(0.04, 0.09)
            await asyncio.sleep(delay)

        # Brief hover pause before the actual click (human-like)
        await asyncio.sleep(random.uniform(0.06, 0.18))
        await page.mouse.click(tx, ty)
        return True
    except Exception as e:
        logger.debug(f"ghost_click failed ({e}), falling back to .click()")
        try:
            await element.click(timeout=4000)
            return True
        except Exception:
            return False

# ── Popup / overlay dismissal selectors ──────────────────────────────────────
_DISMISS_SELECTORS = [
    "[id*='close' i]", "[class*='close' i]", "[aria-label*='close' i]",
    "[id*='dismiss' i]", "[class*='dismiss' i]",
    "button[id*='accept' i]", "button[id*='agree' i]",
    "[data-dismiss]", "[data-bs-dismiss]",
    ".modal-close", ".popup-close", ".overlay-close", ".ad-close",
]

# ── Social / Share / OAuth / Login junk hosts (NEVER a real player) ──────────
# Piracy sites spam these via window.open() as share buttons or affiliate popunders.
# URL query string may legitimately contain "live", "stream", "sport" etc. (e.g.
# share text "Watch Live Football and Sports Stream"), so URL-signal detection
# is unreliable — we must check the *host* and reject these regardless.
_SOCIAL_JUNK_HOSTS = frozenset({
    # Social share destinations
    "reddit.com", "www.reddit.com", "old.reddit.com",
    "facebook.com", "www.facebook.com", "m.facebook.com", "l.facebook.com",
    "twitter.com", "x.com", "www.twitter.com",
    "instagram.com", "www.instagram.com",
    "linkedin.com", "www.linkedin.com",
    "pinterest.com", "www.pinterest.com", "in.pinterest.com",
    "tumblr.com", "www.tumblr.com",
    "tiktok.com", "www.tiktok.com",
    "snapchat.com", "www.snapchat.com",
    "telegram.org", "t.me", "telegram.me",
    "whatsapp.com", "api.whatsapp.com", "web.whatsapp.com", "wa.me",
    # Weibo / Chinese social
    "weibo.com", "www.weibo.com", "passport.weibo.com",
    "service.weibo.com", "share.weibo.com", "login.sina.com.cn",
    # VK / OK.ru
    "vk.com", "oauth.vk.com", "m.vk.com", "ok.ru",
    # Google interstitials / OAuth / CAPTCHA
    "accounts.google.com", "www.google.com/sorry",
    # Affiliate / betting popunders
    "stake.ac", "1win.com", "stake.com", "bet365.com",
    # Misc sharer/saver services
    "buffer.com", "mix.com", "getpocket.com", "digg.com",
    "addthis.com", "sharethis.com", "flipboard.com",
})

# Login / OAuth / SSO path indicators — even on unknown hosts these are junk
_AUTH_PATH_PATTERNS = re.compile(
    r"/(sso|oauth|auth|authorize|signin|login|register|signup|"
    r"sorry|captcha|challenge|sharer|share\.php|share_dialog|"
    r"sendto|submit|submission|tweet)(/|\?|$|\.)",
    re.IGNORECASE,
)

# ── Known streaming/embed hosts that ARE valid cross-domain targets ──────────
# Substring match on host — e.g. "vidcloud" catches "vidcloud9.net", "vidcloud.lol", etc.
_KNOWN_STREAM_HOSTS = frozenset({
    "vidcloud", "fcloud", "hydrahd", "megadrop", "vidsrc", "vidcdn",
    "filemoon", "fmoon", "streamtape", "doodstream", "dood.", "dooood",
    "mixdrop", "mxdrop", "fembed", "voe.sx", "embedsb", "streamsb",
    "mp4upload", "upstream.to", "uqload", "vidmoly", "vidoza",
    "streamhg", "goodstream", "streamwish", "streamlare", "hydrax",
    "m3u8", "hls", "dash",
    # Live sports embed aggregators commonly linked from piracy portals
    "sportsurge", "crackstreams", "sportstream", "liveonscore",
    "dlhd", "daddylive", "poscitech",
})


def _host_of(url: str) -> str:
    """Lowercase hostname (no port) or empty string."""
    try:
        h = (urlparse(url).hostname or "").lower()
        return h
    except Exception:
        return ""


def _path_of(url: str) -> str:
    try:
        return (urlparse(url).path or "").lower()
    except Exception:
        return ""


def _registrable(host: str) -> str:
    """
    Return the 'registrable' domain — last two labels.  Not a true PSL lookup
    (no tldextract dependency) but good enough to treat sub.qatarstreams.me
    and www.qatarstreams.me as same-site.
    """
    if not host:
        return ""
    parts = host.rsplit(".", 2)
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def _is_same_site(url: str, base_domain: str) -> bool:
    """True if url's registrable domain == base_domain's registrable domain."""
    a = _registrable(_host_of(url))
    b = _registrable((base_domain or "").lower().lstrip("."))
    return bool(a) and a == b


def _is_social_junk(url: str) -> bool:
    """True if url is on a social/share/oauth/login host."""
    host = _host_of(url)
    if not host:
        return False
    if host in _SOCIAL_JUNK_HOSTS:
        return True
    reg = _registrable(host)
    if reg in _SOCIAL_JUNK_HOSTS:
        return True
    # Path-based check — e.g. google.com/sorry, any /sso, /oauth, /signin, /sharer
    if _AUTH_PATH_PATTERNS.search(_path_of(url)):
        return True
    return False


def _is_known_stream_host(url: str) -> bool:
    host = _host_of(url)
    if not host:
        return False
    return any(s in host for s in _KNOWN_STREAM_HOSTS)

# ── LLM system prompt ─────────────────────────────────────────────────────────
_SYSTEM = """\
You are navigating a suspected content-hosting / streaming website to find a specific target page or target media player.

IMPORTANT: These sites may hide the target under generic labels.
They often use names like: "Live", "Watch", "Player", "Server 2", "Channel 1",
"Match 3", "Source", "Mirror", "HD", "Stream", category names, or generic event listings.
- Sports sites: match listings with team names, "Live", score indicators, server/channel buttons
- Movie/TV sites: title listings, episode grids, season selectors, "Watch Now", quality selectors
- Music sites: artist/album listings, "Play", "Listen", track listings, audio player buttons
- Event sites: show listings, "Live Event", performer names, ticket/stream access buttons

You will receive the current page in TWO forms:

(A) Accessibility snapshot (PREFERRED — this is how modern LLM agents like
    Playwright MCP, Browser-Use, Stagehand perceive pages). Format:
      - banner:
        - heading "Site title" [level=1]
        - link "Home" [ref=e3]: /
      - main:
        - textbox "Search matches" [ref=e12]
        - button "Server 1" [ref=e18]
        - button "Server 2" [ref=e19] [pressed]

    Each interactive element carries a [ref=eNN] handle you can target
    directly, plus its ARIA role (button / link / textbox / checkbox /
    heading / etc.) and accessible name (the visible label).

(B) Indexed DOM list (FALLBACK view — use only when (A) is not available
    or an element has no ref):
      [0] H2       "Live Streams"
      [1] A        "Event Listing 1"  →  https://site.com/item/1
      [2] BUTTON   "Server 1 HD"

Your task: decide the SINGLE best action. Reply with ONLY one JSON object — no markdown:

{"action": "click_ref",    "ref": "e18",                  "reason": "..."}   ← PREFERRED when a ref is visible
{"action": "click_role",   "role": "button", "name": "Server 1", "reason": "..."}  ← second best; resilient across reloads
{"action": "click",        "index": 2,                    "reason": "use only when neither ref nor role/name are available"}
{"action": "navigate",     "href": "https://full-url",    "reason": "use only for URLs not in any list above"}
{"action": "scroll_down",  "reason": "relevant content may be below fold"}
{"action": "go_back",      "reason": "this page has nothing useful, returning to previous page"}
{"action": "search",       "query": "team A vs team B",   "reason": "use when a search bar is visible and query is more specific than any link shown"}
{"action": "player_found", "reason": "video player / stream embed is visible on page"}
{"action": "give_up",      "reason": "this site does not have the match"}

ACTION SELECTION PRIORITY (very important — pick the highest available):
  1. click_ref   → when the target element has a [ref=eNN] in the accessibility snapshot
  2. click_role  → when you can uniquely identify the target by role + visible name
  3. click       → index-based, only as last resort
This ordering gives deterministic, selector-free clicks and eliminates
"element not found" / "no longer attached" errors that plague index-based
clicks on dynamic pages.

Rules:
- CLICK PRIORITY (reconfirm): click_ref > click_role > click. Use index-based
  click ONLY when the target element has no [ref=eNN] in the accessibility
  snapshot AND cannot be uniquely identified by role + accessible name.
- Only use navigate if the target URL is NOT already listed above
- On a listing page: click the element that looks most relevant to the target content
- On a player/media page: click Server / Watch / Play / HD / Channel / Source /
  Link buttons — use click_ref or click_role FIRST ("button" role with the
  visible label). Fall back to index-based click only if ref/role unavailable.
- Generic labels like "Live", "Player", "Watch", "Source", "Mirror", "Channel", "HD", "Stream", "Server 1", "Link 1" are valid signals
- For sports: look for team names, match titles, "Live", "Watch", server/channel/mirror buttons
- For movies/TV: look for title, episode/season, "Watch Now", quality selector, embed host buttons
- For music: look for artist, track/album, "Play", "Listen", audio player buttons
- For events: look for event name, performer, "Stream", "Watch Live", access buttons
- NEVER click: login, signup, download, bet, casino, adult content
- Use go_back when the current page has nothing relevant and you need to try a different path
- Use search ONLY when an obvious search bar / input is visible on the page AND your target
  event has a distinctive name (team names, match title). Give a SHORT query (2-4 keywords
  max, e.g. "Vegas Utah" or "India Australia"). The page layer will auto-detect the input
  and submit for you. A site-search has already been tried once on the landing page, so
  do NOT call search again on the landing page itself.
- Do NOT give_up before trying at least 5 different paths
- If a video player / embed is already visible, use player_found
- When using click_role: ensure the `name` you provide is UNIQUE on the page
  (appears only once in the accessibility snapshot). If there are multiple
  buttons with the same label, use click_ref instead — each ref is unique.

OFF-SITE / UNRELATED DOMAIN POLICY (CRITICAL):
You will be told the TARGET SITE. Many piracy portals spam share-popups,
affiliate popunders, social/OAuth redirects and look-alike domains that
have NOTHING to do with the requested content.

1. NEVER click, navigate to, or recommend these hosts — they are ALWAYS junk:
   * Social / share: reddit.com, facebook.com, twitter.com, x.com,
     instagram.com, tiktok.com, pinterest.com, tumblr.com, linkedin.com,
     snapchat.com, telegram.org, t.me, whatsapp.com, wa.me, weibo.com,
     vk.com, ok.ru, login.sina.com.cn
   * OAuth / login / SSO redirects: accounts.google.com, oauth.*,
     passport.*, sso.*, signin.*, login.*
   * Google interstitials: google.com/sorry, google.com/recaptcha
   * Affiliate / betting popunders: stake.*, 1win.*, bet365.*
   * Share helpers: addthis.com, sharethis.com, buffer.com, flipboard.com,
     getpocket.com, digg.com, mix.com
   * Any link whose visible text is "Share", "Tweet", "Post", "Send via
     WhatsApp", "Share on Reddit", "Follow us on …", "Subscribe on YouTube",
     "Join Telegram", "Join our Channel", app store badges.

2. If the CURRENT PAGE itself is on one of those hosts, the correct
   action is ALWAYS: {"action": "go_back", "reason": "off-site page"}.
   Do NOT try to interact with it — it will never contain the target.

3. If a URL in the list looks structurally like a player/embed but lives
   on an UNKNOWN external domain (not the target site, not a recognised
   streaming/embed host like filemoon/streamtape/vidcloud/vidsrc/mixdrop/
   doodstream/streamwish/m3u8/hls/dash), prefer a SAME-SITE candidate
   first. Only pick the external one if nothing same-site is relevant.

4. Off-site redirects caused by window.open() popups are already auto-closed
   by the browser layer — you do NOT need to do anything special for them.
   Just keep focusing on elements that actually live on the target site.

5. If EVERY element on the page is off-topic (e.g. a gateway page that is
   only social icons + app store badges and nothing sport/stream-related),
   use go_back. If there is no history left, try scroll_down once; if that
   still shows nothing relevant, use give_up with a clear reason.\
"""


# ── BeautifulSoup-based DOM extraction (replaces JS eval) ────────────────────
# Universal signals — sports, movies, TV, music, events
_STREAM_SIGNALS = frozenset({
    # Universal
    "live", "stream", "watch", "play", "server", "channel",
    "event", "episode", "broadcast", "feed", "video", "media", "hd", "sd",
    "link", "source", "mirror", "backup", "embed", "player",
    "show", "live now", "watch now", "schedule", "online",
    # Sports
    "match", "league", "cup", "tour", "series", "final", "semi", "quarter", "round",
    "cricket", "t20", "odi", "test", "ipl", "bbl", "psl", "lpl", "icc",
    "innings", "over", "wicket", "score", "scorecard",
    "football", "soccer", "tennis", "f1", "formula", "hockey", "basketball",
    "hd server", "server hd", "go live", "stream now", "watch live",
    "live cricket", "cricket live", "live stream", "live streaming",
    # Movies / TV shows / web series
    "movie", "film", "cinema", "full movie", "watch movie", "watch film",
    "season", "ep", "episode", "s01", "s02", "e01", "e02",
    "subtitle", "dubbed", "sub", "dub", "hindi", "english",
    "quality", "bluray", "webrip", "hdcam", "dvdrip",
    "release", "latest", "new release", "part 1", "part 2",
    # Music / audio
    "music", "song", "album", "artist", "track", "audio", "listen",
    "concert", "music video", "official video", "lyric",
    # Events / shows / award ceremonies
    "award", "ceremony", "gala", "premiere", "festival",
    "debate", "interview", "documentary", "reality",
    # Common embed player server buttons
    "fast server", "slow server", "doodstream", "streamtape",
    "filemoon", "vidmoly", "mixdrop", "fembed", "mp4upload",
    "openload", "upstream", "voe", "embedsb",
})

# Tags we strip before any processing (never useful for navigation)
_STRIP_TAGS = frozenset({"script", "style", "noscript", "meta", "head",
                          "footer", "nav", "aside", "form", "svg", "img"})

# Noise patterns — skip elements whose text/href matches these
_NOISE_PATTERNS = re.compile(
    r"\b(login|sign.?up|register|password|download|casino|bet|apk|"
    r"telegram|instagram|facebook|twitter|youtube|tiktok|"
    r"privacy|terms|cookie|contact|about|faq|sitemap|advertis|sponsor)\b",
    re.IGNORECASE,
)


def _parse_html_elements(html: str, max_items: int = 60) -> list[dict]:
    """
    Parse rendered HTML with BeautifulSoup, return only navigation-relevant
    elements for the LLM.  Much cleaner than JS DOM evaluation:
      - Runs in Python, no JS eval overhead or timeout risk
      - Filters aggressively — only stream/sport signal elements reach the LLM
      - Reduces LLM input from ~100 noisy items to ~15-25 targeted items
    """
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return []

    for tag in soup(_STRIP_TAGS):
        tag.decompose()

    out: list[dict] = []
    seen: set[str] = set()

    for el in soup.find_all(["a", "button", "h1", "h2", "h3", "h4",
                              "li", "td", "span", "div"]):
        text = " ".join((el.get_text(separator=" ", strip=True) or "").split())[:120]
        if not text or len(text) < 2:
            continue

        href = (el.get("href") or "").strip()
        cls  = " ".join(el.get("class") or [])[:80]
        low  = f"{text} {href} {cls}".lower()

        if _NOISE_PATTERNS.search(low):
            continue

        has_signal   = any(s in low for s in _STREAM_SIGNALS)
        is_heading   = el.name in ("h1", "h2", "h3", "h4")
        is_live_link = el.name == "a" and href and not href.startswith("#") and "live" in low

        if not (has_signal or is_heading or is_live_link):
            continue

        key = f"{text[:70]}|{href[:80]}"
        if key in seen:
            continue
        seen.add(key)

        out.append({"tag": el.name.upper(), "text": text, "href": href, "cls": cls[:50]})
        if len(out) >= max_items:
            break

    return out


# ── JS: extract + index relevant elements in one pass ────────────────────────
# Assigns data-pidx="N" to each element in the live DOM so we can click by
# index rather than by text — avoids all text-matching fragility.
_EXTRACT_AND_INDEX_JS = r"""() => {
    const SIGNALS = ['live','stream','watch','play','server','channel','match',
        'event','episode','broadcast','feed','video','media','hd','sd','link','source',
        'mirror','backup','embed','player','league','cup','tour','series','final',
        'round','show','schedule','movie','anime','sub','dub','1080p','720p','cam',
        'vidcloud','fcloud','hydrahd','megadrop','flix', 'cinema', 'season'];
    const NOISE = /\b(login|sign.?up|register|password|download|casino|bet|apk|telegram|instagram|facebook|twitter|youtube|tiktok|privacy|terms|cookie|contact|about|faq|sitemap|advertis|sponsor)\b/i;
    const SKIP_INSIDE = new Set(['SCRIPT','STYLE','NOSCRIPT','FOOTER','NAV','ASIDE','FORM','SVG']);

    // Clear previous index attributes (including inside shadow roots)
    document.querySelectorAll('[data-pidx]').forEach(e => e.removeAttribute('data-pidx'));

    // Shadow DOM piercing: collect elements from shadow roots too
    function queryAllIncludingShadow(root, sel, results) {
        results = results || [];
        try {
            // Also clear stale indices in THIS root
            root.querySelectorAll('[data-pidx]').forEach(e => e.removeAttribute('data-pidx'));
            
            root.querySelectorAll(sel).forEach(el => results.push(el));
            root.querySelectorAll('*').forEach(el => {
                if (el.shadowRoot) queryAllIncludingShadow(el.shadowRoot, sel, results);
            });
        } catch(e) {}
        return results;
    }

    const out = [];
    let idx = 0;
    const seen = new Set();
    const sel = [
        'a[href]','button','[role="button"]','[onclick]',
        'h1','h2','h3','h4',
        '[class*="match" i]','[class*="live" i]','[class*="stream" i]',
        '[class*="server" i]','[class*="channel" i]','[class*="watch" i]',
        '[class*="play" i]','[class*="player" i]','[class*="video" i]','[class*="media" i]',
        '[aria-label*="play" i]','[aria-label*="server" i]','[aria-label*="stream" i]',
        '[aria-label*="watch" i]','[aria-label*="live" i]',
        '[title*="play" i]','[title*="server" i]','[title*="stream" i]',
        '[data-label]','[data-stream]','[data-server]',
        'li','td',
    ].join(',');

    const allEls = queryAllIncludingShadow(document, sel);
    for (const el of allEls) {
        if (idx >= 60) break;

        // Skip elements nested inside noise containers
        let anc = el.parentElement, skip = false;
        while (anc) {
            if (SKIP_INSIDE.has(anc.tagName)) { skip = true; break; }
            anc = anc.parentElement;
        }
        if (skip) continue;

        // Visibility
        const st = window.getComputedStyle(el);
        if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') continue;
        const rect = el.getBoundingClientRect();
        if (rect.width < 8 || rect.height < 8) continue;

        // Gather all text sources including aria-label, title, data-* for icon-only buttons
        const ariaLabel = (el.getAttribute('aria-label') || '').trim();
        const titleAttr = (el.getAttribute('title') || '').trim();
        const dataLabel = (el.getAttribute('data-label') || el.getAttribute('data-title') ||
                           el.getAttribute('data-text') || el.getAttribute('data-name') || '').trim();
        const rawText   = (el.innerText || el.textContent || '').replace(/\s+/g,' ').trim();
        // Prefer visible text; fall back to aria-label/title for icon-only buttons
        const text = (rawText || ariaLabel || titleAttr || dataLabel).slice(0,120);
        if (!text || text.length < 2) continue;

        // For A tags get absolute href; for others empty string
        const href = el.tagName === 'A' ? (el.href || el.getAttribute('href') || '') : '';
        const cls  = (typeof el.className === 'string' ? el.className : '').slice(0,60);
        const low  = (text + ' ' + ariaLabel + ' ' + titleAttr + ' ' + href + ' ' + cls).toLowerCase();

        if (NOISE.test(low)) continue;

        const hasSignal  = SIGNALS.some(s => low.includes(s));
        const isHeading  = /^H[1-4]$/.test(el.tagName);
        const isLiveLink = el.tagName === 'A' && href && !href.startsWith('#') && low.includes('live');
        if (!hasSignal && !isHeading && !isLiveLink) continue;

        const key = text.slice(0,70) + '|' + href.slice(0,80);
        if (seen.has(key)) continue;
        seen.add(key);

        el.setAttribute('data-pidx', String(idx));
        out.push({ index: idx, tag: el.tagName, text, href, cls: cls.slice(0,50) });
        idx++;
    }
    return out;
}"""

# ── JS: click element by data-pidx index (shadow-root inclusive) ───────────────
_CLICK_BY_INDEX_JS = r"""(pidx) => {
    function findIncludedShadow(root, attr) {
        let el = root.querySelector(`[${attr}]`);
        if (el) return el;
        const all = root.querySelectorAll('*');
        for (let i = 0; i < all.length; i++) {
            if (all[i].shadowRoot) {
                let s = findIncludedShadow(all[i].shadowRoot, attr);
                if (s) return s;
            }
        }
        return null;
    }
    const el = findIncludedShadow(document, 'data-pidx="' + pidx + '"');
    if (!el) return { ok: false, error: 'No element with data-pidx=' + pidx };
    try {
        el.scrollIntoView({ behavior: 'instant', block: 'center' });
        el.click();
        return { ok: true, tag: el.tagName, text: (el.innerText || '').trim().slice(0, 80) };
    } catch(e) {
        return { ok: false, error: String(e) };
    }
}"""


async def dismiss_overlays(page: Page) -> None:
    # 1. Standard locator clicks for known dismiss buttons
    for sel in _DISMISS_SELECTORS:
        try:
            for el in (await page.locator(sel).all())[:2]:
                if await el.is_visible():
                    await el.click(timeout=1500)
                    await asyncio.sleep(0.3)
        except Exception:
            pass
    # 2. Aggressive JS nuke — remove invisible/blocking overlays to bypass anti-adblock
    try:
        await page.evaluate("""() => {
            const width = window.innerWidth;
            const height = window.innerHeight;
            document.querySelectorAll('div, iframe, section').forEach(el => {
                const st = window.getComputedStyle(el);
                const rect = el.getBoundingClientRect();
                
                const isOverlay = st.position === 'fixed' || st.position === 'absolute';
                const isHighZ = parseInt(st.zIndex || '0', 10) > 500;
                const isHuge = rect.width > (width * 0.7) && rect.height > (height * 0.7);
                const isGhost = parseFloat(st.opacity || '1') < 0.2 || st.backgroundColor.includes('rgba(0, 0, 0, 0)') || st.visibility === 'hidden';
                
                // If it's a huge high-z transparent element, it's almost certainly a click-jacker
                if (isHighZ && isHuge && isGhost) {
                    el.remove();
                }
            });
        }""")
    except Exception:
        pass
    # 3. Escape key as final fallback
    try:
        await page.keyboard.press("Escape")
    except Exception:
        pass


def _score_player_candidate(text: str, href: str = "", cls: str = "") -> int:
    low = f"{text} {href} {cls}".lower()
    score = 0
    strong_tokens = (
        "watch live", "watch stream", "watch now", "play live", "live stream",
        "stream here", "stream now", "server 1", "server 2", "channel 1",
        "link 1", "link 2", "player", "source 1", "source 2"
    )
    mid_tokens = (
        "server", "channel", "link", "stream", "watch", "play", "source",
        "embed", "mirror", "backup", "primary", "main"
    )
    quality_tokens = ("hd", "fhd", "full hd", "720p", "1080p", "sd", "uhd")
    lang_tokens = (
        "english", "hindi", "urdu", "arabic", "spanish", "espanol", "deutsch",
        "french", "portuguese", "tamil", "telugu", "bangla"
    )
    country_tokens = (
        "india", "ind", "uk", "usa", "us", "pakistan", "pk", "uae", "global",
        "world", "europe", "asia", "intl", "international"
    )
    bad_tokens = ("login", "signup", "telegram", "download", "casino", "bet", "apk", "ads")
    for token in strong_tokens:
        if token in low:
            score += 12
    for token in mid_tokens:
        if token in low:
            score += 6
    for token in quality_tokens:
        if token in low:
            score += 4
    for token in lang_tokens:
        if token in low:
            score += 4
    for token in country_tokens:
        if token in low:
            score += 3
    if re.search(r"\b(link|server|channel|source)\s*[1-9]\b", low):
        score += 6
    if any(b in low for b in bad_tokens):
        score -= 20
    return score


async def _player_candidate_texts(page: Page) -> list[str]:
    """Extract player/server/watch button texts using BeautifulSoup (no JS eval)."""
    try:
        html = await page.content()
        items = _parse_html_elements(html, max_items=80)
    except Exception:
        items = []
    scored: list[tuple[int, str]] = []
    for item in items:
        text = (item.get("text") or "").strip()
        if not text:
            continue
        score = _score_player_candidate(text, item.get("href", ""), item.get("cls", ""))
        if score > 0:
            scored.append((score, text))
    scored.sort(key=lambda x: x[0], reverse=True)
    ordered: list[str] = []
    seen: set[str] = set()
    for _, text in scored:
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        ordered.append(text)
    return ordered[:16]


async def activate_player(page: Page) -> None:
    """
    Mechanically click all visible server/watch/play/HD buttons to unlock
    lazy-loaded stream players. Called after each navigation.

    Uses a two-pass strategy (ARIA-first, text-based fallback):

    PASS 1 — Role-based (primary): Works for icon-only buttons, custom
    React/Vue widgets, and any element where the visible label is delivered
    via aria-label rather than innerText. This is the pattern used by
    modern streaming sites which ship SPA UI with no static text nodes.

    PASS 2 — Text-based (fallback): Catches plain <a>/<button> tags whose
    accessible name defaults to innerText. Needed for older / simpler
    player pages.
    """
    # ── Pass 1: role + accessible-name (handles icon-only / ARIA-only) ──
    role_name_regex = re.compile(
        r"^\s*(?:server(?:\s*\d+)?|watch(?:\s+(?:live|now))?|play(?:\s+(?:live|now))?|"
        r"live(?:\s+(?:stream|now))?|stream(?:\s*\d+)?|channel(?:\s*\d+)?|"
        r"link(?:\s*\d+)?|source(?:\s*\d+)?|mirror(?:\s*\d+)?|hd|full\s*hd|"
        r"480p|720p|1080p|english|hindi|urdu|arabic|tamil|telugu|india|global|"
        r"embed|backup|alt(?:ernate)?|click\s*(?:here|to\s*watch))\s*$",
        re.IGNORECASE,
    )
    for role in ("button", "link", "tab", "menuitem"):
        try:
            loc = page.get_by_role(role, name=role_name_regex)
            count = await loc.count()
        except Exception:
            continue
        # Cap per-role to avoid clicking 200 items on malicious pages
        for i in range(min(count, 25)):
            try:
                item = loc.nth(i)
                if await item.is_visible(timeout=400):
                    await item.click(timeout=1500, no_wait_after=True)
                    await asyncio.sleep(0.8)
            except Exception:
                continue

    # ── Pass 2: text-based fallback (legacy / simple pages) ──
    trigger_texts = [
        "server 1", "server 2", "server 3", "server 4",
        "server 5", "server 6", "server 7", "server 8",
        "watch live", "watch now", "watch",
        "play", "play now", "play live",
        "hd", "full hd", "720p", "1080p",
        "live", "live stream", "live now",
        "channel 1", "channel 2", "channel 3", "channel 4", "channel 5",
        "link 1", "link 2", "link 3", "link 4", "link 5",
        "stream 1", "stream 2", "stream 3", "stream 4",
        "source 1", "source 2", "source 3",
        "english", "hindi", "urdu", "arabic", "india", "global",
        "click here", "click to watch",
    ]
    dynamic_candidates = await _player_candidate_texts(page)
    ordered_texts = []
    seen_texts: set[str] = set()
    for text in dynamic_candidates + trigger_texts:
        key = text.lower()
        if key in seen_texts:
            continue
        seen_texts.add(key)
        ordered_texts.append(text)

    for text in ordered_texts:
        try:
            loc = page.get_by_text(text, exact=False).first
            if await loc.is_visible(timeout=400):
                await loc.click(timeout=1500, no_wait_after=True)
                await asyncio.sleep(0.8)
        except Exception:
            pass


async def _activate_iframe_context(page: Page) -> int:
    """
    Manual-workflow aligned fallback:
      click large visible iframes to wake the player / selector layer.
    """
    clicks = 0
    try:
        frames = await page.query_selector_all("iframe")
    except Exception:
        return 0
    for fr in frames[:6]:
        try:
            box = await fr.bounding_box()
            if not box or box["width"] < 180 or box["height"] < 100:
                continue
            cx = box["x"] + (box["width"] / 2)
            cy = box["y"] + (box["height"] / 2)
            await page.mouse.move(cx, cy)
            await asyncio.sleep(0.08)
            await page.mouse.click(cx, cy)
            clicks += 1
            await asyncio.sleep(0.9)
        except Exception:
            continue
    return clicks


async def _extract_dom(page: Page) -> list[dict]:
    """
    Extract + index relevant elements via JS in one pass.
    Assigns data-pidx attributes to live DOM nodes for reliable index-based clicking.
    Falls back to BeautifulSoup (no live tags) only if JS evaluation fails.
    """
    try:
        elements = await page.evaluate(_EXTRACT_AND_INDEX_JS)
        return elements or []
    except Exception as e:
        logger.debug(f"JS extract failed ({e}), BeautifulSoup fallback")
        try:
            html = await page.content()
            items = _parse_html_elements(html)
            # Mark fallback items so click handler knows data-pidx not set
            return [{**item, "index": i, "_bs_fallback": True} for i, item in enumerate(items)]
        except Exception:
            return []


# Maximum characters of ARIA snapshot text to send to the LLM. Accessibility
# snapshots can be huge on dashboard-style pages (navigation menus + widget
# trees). We cap to keep prompt tokens bounded — anything important for stream
# navigation (buttons, links, textboxes) is usually in the first ~6k chars.
_ARIA_SNAPSHOT_MAX_CHARS = 6000


# Roles that are ALWAYS interactive — they get [ref=eN] unconditionally.
_INTERACTIVE_ROLES = frozenset({
    "button", "link", "textbox", "searchbox", "combobox", "checkbox",
    "radio", "menuitem", "menuitemcheckbox", "menuitemradio", "tab",
    "option", "switch", "treeitem",
})

# Roles that are SOMETIMES interactive — they get a ref only when strong
# stream/action keywords appear in their accessible name, OR when their
# subtree contains a nested button/link (handled separately during parse).
# This avoids tagging every decorative <li> on a nav/menu as a click target.
_CONDITIONAL_INTERACTIVE_ROLES = frozenset({"listitem", "row", "cell"})

# Keywords that, when present in a conditional role's name, make it
# interactive. Tuned for the piracy-stream / player use case.
_CONDITIONAL_NAME_RE = re.compile(
    r"\b(server|play|watch|stream|link|mirror|channel|live|hd|"
    r"480p|720p|1080p|english|hindi|arabic|urdu|tamil|telugu|"
    r"embed|iframe|source|backup|alt(?:ernate)?|language)\b",
    re.IGNORECASE,
)

# Keywords that make a snapshot line HIGH PRIORITY — when the snapshot is
# too long to fit in the token budget, lines matching this regex are kept
# over generic navigation / footer / boilerplate.
_HIGH_RELEVANCE_RE = re.compile(
    r"\b(server|stream|play|watch|live|hd|player|embed|source|mirror|"
    r"channel|link|iframe|480p|720p|1080p|quality|english|hindi|arabic|"
    r"urdu|tamil|telugu|search|match|vs\s+|vs\.|episode|season|watch[-\s]?"
    r"now|full[-\s]?match|main|content|result)\b",
    re.IGNORECASE,
)

# Regex to parse a single ARIA snapshot line. Examples that must match:
#   - button "Server 1"
#   -   link "Hockey":
#   - textbox "Search" [ref=e5]
#   - link /^Team A vs Team B/:        (regex-named element)
_ARIA_LINE_RE = re.compile(
    r"""^(?P<indent>\s*)- \s*
        (?P<role>[a-z]+)
        (?:\s+"(?P<qname>[^"]*)")?            # quoted name
        (?:\s+/(?P<rname>[^/]+)/)?            # regex-style name
        (?P<attrs>(?:\s+\[[^\]]+\])*)         # [ref=e5] [pressed] [level=1]
        \s*:?\s*$
    """,
    re.VERBOSE | re.IGNORECASE,
)


async def _extract_iframe_snapshots(page: Page) -> list[str]:
    """
    Collect ARIA snapshots from visible iframes so the LLM can see player
    overlays, "Click to Play" buttons, quality selectors inside embeds.

    Returns a list of formatted snapshot blocks (one per iframe), each
    prefixed with `[iframe: src] (view-only — cannot click refs here)`
    so the LLM knows these are informational.

    Kept lean — max 3 iframes, 1500 chars each — to avoid token blowup.
    Cross-origin iframe ARIA is blocked by browsers, and that's fine —
    we just skip those frames silently.
    """
    blocks: list[str] = []
    try:
        frames = page.frames
    except Exception:
        return blocks
    seen_srcs: set[str] = set()
    for frame in frames:
        if len(blocks) >= 3:
            break
        try:
            if frame == page.main_frame:
                continue
            src = (frame.url or "").strip()
            # Skip empty / about:blank / already-seen frames
            if not src or src in ("about:blank", "about:newtab") or src in seen_srcs:
                continue
            seen_srcs.add(src)
            # Skip very short pages (likely ad / tracker iframes, not players)
            try:
                sub = await frame.locator("body").aria_snapshot(timeout=1500)
            except Exception:
                continue
            if not sub or len(sub) < 20:
                continue
            short_src = src if len(src) < 90 else src[:87] + "…"
            body = sub if len(sub) < 1500 else sub[:1500] + "\n  … (iframe truncated)"
            blocks.append(
                f"[iframe: {short_src}] (view-only — LLM cannot click refs inside)\n{body}"
            )
        except Exception:
            continue
    return blocks


async def _extract_aria_snapshot(page: Page) -> tuple[str, dict[str, dict]]:
    """
    Playwright-native ARIA accessibility snapshot, post-processed for LLM use.

    Returns a tuple: (annotated_text, ref_map) where:
      - annotated_text is the snapshot string with synthetic `[ref=eN]`
        tokens injected after every interactive element. This is what the
        LLM sees.
      - ref_map maps each `eN` → `{"role": "...", "name": "...", "line": n}`
        so we can later resolve a ref back to a Playwright locator via
        page.get_by_role(role, name=name).

    Plain Playwright's raw aria_snapshot() output looks like:
        - button "Hello"
        - link "Home":
          - /url: /
    We annotate it into:
        - button "Hello" [ref=e1]
        - link "Home" [ref=e2]:
          - /url: /
    giving the LLM deterministic click handles — the same UX as
    Playwright MCP / browser-use, without needing the MCP server.

    Returns ("", {}) on failure.
    """
    try:
        raw = await page.locator("body").aria_snapshot(timeout=4000)
    except Exception as e:
        logger.debug(f"aria_snapshot failed: {e}")
        return "", {}
    if not raw:
        return "", {}

    # Collect visible iframe snapshots and append to the main one so the
    # LLM is AWARE of in-frame controls (player overlays, "Click to play"
    # buttons, quality selectors inside embed players). We only surface
    # them in the text — refs still point at main-frame elements because
    # cross-frame clicking needs a frame_locator context which the LLM's
    # click_ref/click_role handlers don't route. But visibility alone
    # helps the LLM avoid "I don't see the player" false negatives.
    try:
        iframe_blocks = await _extract_iframe_snapshots(page)
        if iframe_blocks:
            raw = raw.rstrip() + "\n\n" + "\n\n".join(iframe_blocks)
    except Exception as e:
        logger.debug(f"iframe snapshot collection failed: {e}")

    ref_map: dict[str, dict] = {}
    out_lines: list[str] = []
    ref_counter = 0

    for lineno, line in enumerate(raw.splitlines(), start=1):
        ls = line.lstrip()
        # Drop pure wrappers that only add noise
        if ls in ("- generic", "- generic:"):
            continue
        m = _ARIA_LINE_RE.match(line)
        if not m:
            out_lines.append(line)
            continue
        role = (m.group("role") or "").lower()
        name = m.group("qname") or m.group("rname") or ""
        attrs = m.group("attrs") or ""

        # Decide if this role deserves a clickable ref
        is_interactive = False
        if name.strip():
            if role in _INTERACTIVE_ROLES:
                is_interactive = True
            elif role in _CONDITIONAL_INTERACTIVE_ROLES:
                # Only tag listitem/row/cell when its accessible name carries
                # a strong stream/action keyword. Prevents fake refs on
                # every decorative <li> in site navigation/footers.
                if _CONDITIONAL_NAME_RE.search(name):
                    is_interactive = True

        if is_interactive:
            ref_counter += 1
            rid = f"e{ref_counter}"
            ref_map[rid] = {"role": role, "name": name.strip(), "line": lineno}
            if attrs:
                new_line = line.replace(attrs, f" [ref={rid}]{attrs}", 1)
            else:
                if line.rstrip().endswith(":"):
                    new_line = line.rstrip()[:-1].rstrip() + f" [ref={rid}]:"
                else:
                    new_line = line.rstrip() + f" [ref={rid}]"
            out_lines.append(new_line)
        else:
            out_lines.append(line)

    annotated = "\n".join(out_lines)

    # Token-budget guard — when snapshot overflows, keep EVERY interactive
    # line (has [ref=eN]) plus the first N non-interactive context lines,
    # and prioritise lines whose text matches stream-relevant keywords.
    # This protects controls on long pages (nav-heavy dashboards, huge
    # menus) from being silently cut off mid-prompt.
    if len(annotated) > _ARIA_SNAPSHOT_MAX_CHARS:
        annotated = _relevance_filter_snapshot(out_lines, _ARIA_SNAPSHOT_MAX_CHARS)

    return annotated, ref_map


def _relevance_filter_snapshot(lines: list[str], max_chars: int) -> str:
    """
    Compact an ARIA snapshot to fit the LLM token budget without losing
    clickable targets.

    Strategy (in priority order):
      1. Lines carrying [ref=eN] (interactive elements we tagged).
      2. Lines matching _HIGH_RELEVANCE_RE (server / player / watch / HD …).
      3. First few lines as context header.
      4. Everything else is dropped (with an ellipsis marker).

    This keeps all clickable refs reachable even on menu-heavy dashboards
    where the raw snapshot is 20-50k chars.
    """
    if not lines:
        return ""
    total_chars = sum(len(line) + 1 for line in lines)
    if total_chars <= max_chars:
        return "\n".join(lines)

    keep = [False] * len(lines)
    # Pass 1 — keep everything interactive + header context
    for i, line in enumerate(lines):
        if "[ref=e" in line:
            keep[i] = True
        elif i < 15:
            keep[i] = True
    # Pass 2 — add high-relevance lines if budget allows
    running = sum(len(lines[i]) + 1 for i in range(len(lines)) if keep[i])
    for i, line in enumerate(lines):
        if keep[i]:
            continue
        if _HIGH_RELEVANCE_RE.search(line):
            size = len(line) + 1
            if running + size > max_chars:
                break
            keep[i] = True
            running += size

    # Stitch result with ellipsis markers where we dropped blocks
    out: list[str] = []
    prev_dropped = False
    for i, line in enumerate(lines):
        if keep[i]:
            if prev_dropped:
                out.append("  … (irrelevant section skipped)")
                prev_dropped = False
            out.append(line)
        else:
            prev_dropped = True
    if prev_dropped:
        out.append("  … (tail skipped)")

    result = "\n".join(out)
    # Final hard guard — if even relevance-filtered snapshot is too big
    # (some pages have thousands of buttons), truncate.
    if len(result) > max_chars:
        result = result[:max_chars] + "\n  … (snapshot hard-truncated)"
    return result


async def _safe_get_href(locator) -> str | None:
    """
    Extract the `href` attribute of a link locator without raising.
    Returns absolute URL or None if the element is not a link / has no href.
    Used for the post-click "hijack fallback": many piracy sites attach an
    `onclick` handler that triggers a popunder AND swallows the normal
    navigation. Extracting href first lets us fall back to `page.goto(href)`
    which bypasses the popunder hijack entirely.
    """
    try:
        href = await locator.get_attribute("href", timeout=500)
        if not href or href.startswith(("javascript:", "#", "mailto:", "tel:")):
            return None
        return href
    except Exception:
        return None


async def _click_by_ref(page: Page, ref_id: str,
                         ref_map: dict[str, dict],
                         timeout_ms: int = 4000) -> tuple[bool, str, str | None]:
    """
    Click an element identified by its synthetic ARIA ref (e.g. 'e18').
    Resolves the ref back to a Playwright `get_by_role(role, name=...)`
    locator using the ref_map built by `_extract_aria_snapshot()`.

    Refs ARE disambiguated at snapshot build time — each ref maps to a
    unique (role, name) pair in document order — so if multiple matches
    exist at click time we use `nth_match` from the ref_map to pick
    the correct one (best-effort; for refs this is usually safe).

    Returns (success, note, href_if_link). The third value lets the caller
    fall back to `page.goto(href)` when a popunder hijack swallows the click.
    """
    if not ref_id or not ref_map:
        return False, "no ref or ref_map", None
    info = ref_map.get(ref_id)
    if not info:
        return False, f"ref {ref_id!r} not in current snapshot", None
    role = info.get("role", "")
    name = info.get("name", "")
    if not role or not name:
        return False, f"ref {ref_id} has no role/name", None
    siblings = [k for k, v in ref_map.items()
                if v.get("role") == role and v.get("name") == name]
    nth = siblings.index(ref_id) if ref_id in siblings else 0
    try:
        loc = page.get_by_role(role, name=name)
        try:
            count = await loc.count()
        except Exception:
            count = -1
        if count == 0:
            return False, f"ref {ref_id}: no live element matches {role}/{name!r}", None
        target = loc.nth(nth) if count > 1 else loc.first
        # Snapshot href BEFORE click — popunder hijack may detach the element
        href = await _safe_get_href(target) if role in ("link", "menuitem") else None
        await target.scroll_into_view_if_needed(timeout=timeout_ms)
        await target.click(timeout=timeout_ms)
        return True, "ok", href
    except Exception as e:
        logger.debug(f"aria-ref click failed for {ref_id}: {e}")
        return False, f"click error: {e}", None


async def _click_by_role_name(page: Page, role: str, name: str,
                               exact: bool = False,
                               timeout_ms: int = 4000) -> tuple[bool, str, str | None]:
    """
    Role + accessible-name based click — the most resilient Playwright
    pattern for AI agents. E.g. click button "Server 1", click link "Hockey".

    Returns (success, note, href_if_link). On multiple matches we DO NOT
    click (.first would click the wrong element — think "Play" button
    appearing on every carousel card). The caller must either:
      - Try click_ref (each ref is globally unique)
      - Provide a more distinctive name
      - Use exact=True to tighten the match
    """
    if not role or not name:
        return False, "missing role or name", None
    try:
        loc = page.get_by_role(role, name=name, exact=exact)
        try:
            match_count = await loc.count()
        except Exception:
            match_count = -1
        if match_count == 0:
            return False, f"no element matches role={role} name={name!r}", None
        if match_count > 1:
            return False, (
                f"{match_count} elements match role={role} name={name!r} — "
                "ambiguous; use click_ref or a more specific name"
            ), None
        href = await _safe_get_href(loc.first) if role in ("link", "menuitem") else None
        await loc.first.scroll_into_view_if_needed(timeout=timeout_ms)
        await loc.first.click(timeout=timeout_ms)
        return True, "ok", href
    except Exception as e:
        logger.debug(f"role={role} name={name!r} click failed: {e}")
        return False, f"click error: {e}", None


async def _detect_countdown_wait(page: Page) -> int:
    """
    Detect visible countdown/wait banners like:
    - "this banner will hide in 28 seconds"
    - "please wait 15 seconds"
    Returns detected seconds (capped) or 0.
    """
    try:
        text = await page.evaluate("""() => (document.body?.innerText || '').slice(0, 6000)""")
    except Exception:
        return 0
    patterns = [
        r"hide\s+in\s+(\d{1,3})\s*seconds?",
        r"wait\s+(\d{1,3})\s*seconds?",
        r"remaining\s*[:\-]?\s*(\d{1,3})\s*seconds?",
        r"ad\s+(?:ends|closes?)\s+in\s+(\d{1,3})\s*seconds?",
        r"skip\s+in\s+(\d{1,3})\s*seconds?",
    ]
    low = (text or "").lower()
    vals: list[int] = []
    for pat in patterns:
        vals.extend(int(m) for m in re.findall(pat, low))
    if not vals:
        return 0
    secs = min(max(vals), settings.navigator_countdown_wait_cap)
    return secs


def _fingerprint_dom(dom: list[dict]) -> str:
    """Stable-ish DOM fingerprint for stuck detection."""
    compact = [
        f"{(item.get('tag') or '')}:{(item.get('text') or '')[:60]}|{(item.get('href') or '')[:80]}"
        for item in dom[:40]
    ]
    raw = "\n".join(compact)
    return hashlib.sha1(raw.encode("utf-8", errors="ignore")).hexdigest()[:12]


def _page_diff_summary(prev_url: str, prev_fp: str, prev_dom: list[dict], curr_url: str, curr_fp: str, curr_dom: list[dict]) -> str:
    if not prev_dom:
        return "No previous page context."
    if prev_url != curr_url:
        return f"URL changed from {prev_url[:60]} to {curr_url[:60]}."
    if prev_fp == curr_fp:
        return "Same URL and nearly identical DOM fingerprint as previous step."
    prev_keys = {(d.get("text", "")[:40], d.get("href", "")[:80]) for d in prev_dom[:40]}
    curr_keys = {(d.get("text", "")[:40], d.get("href", "")[:80]) for d in curr_dom[:40]}
    added = list(curr_keys - prev_keys)[:3]
    removed = list(prev_keys - curr_keys)[:3]
    parts = ["Same URL but DOM changed."]
    if added:
        parts.append("New elements: " + "; ".join((a[0] or a[1])[:40] for a in added))
    if removed:
        parts.append("Gone elements: " + "; ".join((r[0] or r[1])[:40] for r in removed))
    return " ".join(parts)


def _action_key(action: dict) -> str:
    act = action.get("action", "")
    # For index-based click, key on the index value so repeated clicks on same index are caught
    target = str(action.get("index", "")) or action.get("href") or action.get("reason") or ""
    return f"{act}|{str(target).strip().lower()[:140]}"


# ── Site-search helpers ──────────────────────────────────────────────────────

# Strong selectors for a site's own search input — used on landing & mid-nav.
# Order matters: most specific first.
_SEARCH_INPUT_SELECTORS = (
    "input[type='search']",
    "input[name*='search' i]",
    "input[id*='search' i]",
    "input[placeholder*='search' i]",
    "input[aria-label*='search' i]",
    "input[name*='query' i]",
    "input[id*='query' i]",
    "input[placeholder*='find' i]",
    "input[placeholder*='match' i]",
    "input[placeholder*='team' i]",
    "input[class*='search' i]",
    # Generic text inputs inside a form containing the word "search"
    "form[action*='search' i] input[type='text']",
    "form[class*='search' i] input[type='text']",
    "form[id*='search' i] input[type='text']",
)


def _build_search_query(target_info: dict) -> str:
    """
    Build a short, site-search-friendly query from target_info.

    Priority:
      1. Teams → "Team A vs Team B" (most specific for sports listings)
      2. Event name → "India vs Australia 2nd ODI"
      3. Sport + event tokens → fallback
    We strip out junk separators and repeated words, cap at 6 words — long
    queries fail on most basic search backends (exact-match semantics).
    """
    def _clean(s: str) -> str:
        if not s:
            return ""
        # Replace common separators with space, keep only alnum + space
        s = re.sub(r"[\-_/|+,;:]+", " ", s)
        s = re.sub(r"[^A-Za-z0-9\s]", " ", s)
        s = re.sub(r"\s+", " ", s).strip()
        return s

    teams = _clean(target_info.get("teams", ""))
    event = _clean(target_info.get("event", ""))
    sport = _clean(target_info.get("sport", ""))

    # Prefer teams — drop duplicate "vs" or team-name echoes
    candidates = []
    if teams:
        # "vegas-golden-knights-vs utah-mammoth" → "vegas golden knights vs utah mammoth"
        candidates.append(teams)
    if event and event.lower() not in (teams.lower() if teams else ""):
        candidates.append(event)
    if not candidates and sport:
        candidates.append(sport)

    if not candidates:
        return ""

    query = candidates[0]
    words = query.split()
    # De-dup while preserving order
    seen = set()
    uniq = []
    for w in words:
        wl = w.lower()
        if wl in seen or len(w) < 2:
            continue
        seen.add(wl)
        uniq.append(w)
    # Cap at 6 words — longer queries tank search precision on most sites
    return " ".join(uniq[:6])


async def _try_site_search(page: Page, target_info: dict, case_id: str,
                            _progress_fn) -> tuple[bool, str]:
    """
    If a search input is visible on the current page, fill it with the
    event/teams query and submit. Returns (performed, note).

    Strategy:
      - Find first visible, editable search input via a ranked selector list.
      - Type the query (humanized per-char delay so the site's debounced
        autocomplete doesn't reject us).
      - Submit via Enter key → triggers native form or JS handler.
      - Wait for a URL change or new results to render.
    """
    query = _build_search_query(target_info)
    if not query:
        return False, "no query tokens in target_info"

    input_handle = None
    matched_sel = None

    # PASS 1 — ARIA role-based lookup (most resilient, follows browser-use /
    # Playwright MCP best practice). WAI-ARIA role "searchbox" is the canonical
    # role for site search; many sites use role="textbox" with a search label.
    _role_attempts = [
        ("searchbox", None),                # native <input type=search> or role=searchbox
        ("textbox",   re.compile(r"(search|find|match|team|event|query)", re.I)),
        ("combobox",  re.compile(r"(search|find|match)", re.I)),
    ]
    for role, name_re in _role_attempts:
        try:
            if name_re is not None:
                loc = page.get_by_role(role, name=name_re).first
            else:
                loc = page.get_by_role(role).first
            if await loc.is_visible(timeout=1000) and await loc.is_editable(timeout=1000):
                input_handle = await loc.element_handle(timeout=1000)
                matched_sel = f"role={role}" + (f", name=/search/i" if name_re else "")
                break
        except Exception:
            continue

    # PASS 2 — CSS selector fallback (previous behaviour, kept for backwards
    # compat with sites whose search input has no proper ARIA role/name).
    if not input_handle:
        for sel in _SEARCH_INPUT_SELECTORS:
            try:
                locs = await page.query_selector_all(sel)
            except Exception:
                continue
            for h in locs:
                try:
                    visible = await h.is_visible()
                    enabled = await h.is_editable()
                    if visible and enabled:
                        input_handle = h
                        matched_sel = sel
                        break
                except Exception:
                    continue
            if input_handle:
                break

    if not input_handle:
        return False, "no visible search input on page"

    try:
        pre_url = page.url
        # Scroll input into view and focus
        try:
            await input_handle.scroll_into_view_if_needed(timeout=2000)
        except Exception:
            pass
        try:
            await input_handle.click(timeout=2000)
        except Exception:
            pass
        # Clear any pre-fill
        try:
            await input_handle.fill("")
        except Exception:
            pass
        # Type with human-like per-char delay (30-90ms)
        await input_handle.type(query, delay=55)
        await asyncio.sleep(0.4)
        logger.info(f"[{case_id}]   site-search: typed '{query}' into {matched_sel}")
        await _progress_fn(
            "navigation",
            f"Typed '{query}' into site search bar",
            payload={"action": "site_search", "query": query, "selector": matched_sel},
        )
        # Submit — prefer Enter key (triggers native form & JS listeners)
        try:
            await input_handle.press("Enter")
        except Exception:
            # Fallback: look for a submit button near it
            try:
                form = await input_handle.evaluate_handle("el => el.closest('form')")
                if form:
                    await page.evaluate("f => f.submit && f.submit()", form)
            except Exception:
                pass

        # Wait for either a URL change, a navigation, or new content to render
        try:
            await page.wait_for_load_state("domcontentloaded", timeout=8000)
        except Exception:
            pass
        await asyncio.sleep(1.2)  # let JS-based result render finish

        post_url = page.url
        if post_url != pre_url:
            note = f"search '{query}' took us to {post_url[:80]}"
        else:
            note = f"search '{query}' submitted (SPA — URL unchanged, results rendered in-place)"
        logger.info(f"[{case_id}]   {note}")
        await _progress_fn(
            "navigation",
            note,
            "success",
            payload={"action": "site_search_result", "query": query,
                     "url_changed": post_url != pre_url, "post_url": post_url},
        )
        return True, note
    except Exception as e:
        logger.debug(f"[{case_id}]   site-search failed: {e}")
        return False, f"search failed: {e}"


def _score_candidate(item: dict, target_info: dict, base_domain: str) -> int:
    text = (item.get("text") or "").lower()
    href = (item.get("href") or "").lower()
    tag = (item.get("tag") or "").lower()
    score = 0
    base_tokens = {"live", "stream", "watch", "play", "server", "channel", "sports", "hd"}
    sport_tokens = set(re.findall(r"[a-z0-9]{3,}", (target_info.get("sport", "") or "").lower()))
    event_tokens = set(re.findall(r"[a-z0-9]{3,}", (target_info.get("event", "") or "").lower()))
    signal_tokens = tuple(base_tokens | sport_tokens | event_tokens)
    for token in signal_tokens:
        if token in text:
            score += 5
        if token in href:
            score += 4
    for token in re.findall(r"[a-z0-9]{2,}", (target_info.get("teams", "") + " " + target_info.get("event", "")).lower()):
        if token in {"vs", "v", "gt", "kkr", "mi", "csk", "rcb", "srh", "dc", "pbks", "rr", "lsg"}:
            # short team tokens are noisy; still give some weight
            if token in text:
                score += 2
            if token in href:
                score += 1
        else:
            if token in text:
                score += 6
            if token in href:
                score += 4
    for token in target_info.get("keywords", []) or []:
        low = (token or "").lower().strip()
        if not low or len(low) < 3:
            continue
        if low in text:
            score += 4
        if low in href:
            score += 3
    if href and base_domain in urlparse(href).netloc:
        score += 3
    if tag == "a":
        score += 1
    # Cricket-specific URL path patterns (crichd, smartcric, crictime, etc.)
    if href and any(p in href for p in (
        "/live-cricket", "/cricket-live", "/watch-cricket", "/cricket/",
        "/live-stream", "/watch-live", "/live-now", "/streaming/",
        "/live-score", "/scorecard",
    )):
        score += 5
    bad = ("login", "signup", "register", "telegram", "casino", "bet", "download", "apk")
    if any(b in text or b in href for b in bad):
        score -= 20
    # Penalize obvious non-target sports so we avoid bouncing across irrelevant
    # category hubs (e.g. target=snooker but link is basketball/baseball/NBA).
    target_ctx = f"{(target_info.get('sport') or '').lower()} {(target_info.get('event') or '').lower()} {(target_info.get('teams') or '').lower()}"
    target_is_snooker = any(k in target_ctx for k in ("snooker", "billiards", "pool", "cue", "world championship"))
    target_is_cricket = any(k in target_ctx for k in ("cricket", "ipl", "odi", "t20", "test match"))
    target_is_football = any(k in target_ctx for k in ("football", "soccer", "uefa", "fifa", "premier league"))
    target_is_basketball = any(k in target_ctx for k in ("basketball", "nba", "euroleague"))
    target_is_baseball = any(k in target_ctx for k in ("baseball", "mlb"))
    candidate_ctx = f"{text} {href}"
    if target_is_snooker and any(k in candidate_ctx for k in ("basketball", "nba", "baseball", "mlb", "football", "soccer", "nfl", "hockey", "nhl")):
        score -= 18
    if target_is_cricket and any(k in candidate_ctx for k in ("basketball", "nba", "baseball", "mlb", "snooker", "hockey", "nhl", "f1")):
        score -= 14
    if target_is_football and any(k in candidate_ctx for k in ("basketball", "nba", "baseball", "mlb", "snooker", "cricket", "ipl")):
        score -= 14
    if target_is_basketball and any(k in candidate_ctx for k in ("snooker", "billiards", "cricket", "ipl", "baseball", "mlb")):
        score -= 14
    if target_is_baseball and any(k in candidate_ctx for k in ("snooker", "billiards", "cricket", "ipl", "basketball", "nba")):
        score -= 14
    return score


def _best_unseen_candidate(dom: list[dict], visited: set[str], target_info: dict, base_domain: str) -> dict | None:
    ranked: list[tuple[int, dict]] = []
    for item in dom:
        href = (item.get("href") or "").strip()
        text = (item.get("text") or "").strip()
        if not href and not text:
            continue
        if href and href in visited:
            continue
        score = _score_candidate(item, target_info, base_domain)
        if score > 0:
            ranked.append((score, item))
    ranked.sort(key=lambda x: x[0], reverse=True)
    return ranked[0][1] if ranked else None


# ── Deterministic decision thresholds ────────────────────────────────────────
# If the top candidate's score is >= CLEAR_WIN_SCORE and at least
# CLEAR_WIN_MARGIN points above the 2nd candidate → skip LLM, click directly.
# Otherwise → LLM tie-breaker.
_CLEAR_WIN_SCORE  = 10   # minimum score to trust without LLM
_CLEAR_WIN_MARGIN = 6    # gap between 1st and 2nd to count as "clear winner"

# Always-click player activation texts — never need LLM for these
_INSTANT_CLICK_RE = re.compile(
    r"^(server\s*[1-9]|channel\s*[1-9]|link\s*[1-9]|source\s*[1-9]|"
    r"stream\s*[1-9]|video\s*[1-9]|player\s*[1-9]|mirror\s*[1-9]|"
    r"watch\s*(live|now|stream|video|media|cricket)?|"
    r"play\s*(live|now|stream)?|"
    r"hd\s*(stream|player|server)?|server\s*hd|hd\s*server|"
    r"full\s*hd|720p|1080p|480p|"
    r"live\s*cricket|cricket\s*live|live\s*stream(ing)?|stream\s*now|go\s*live|"
    r"click\s*(here|to\s*watch)|watch\s*now|stream\s*here)$",
    re.IGNORECASE,
)


def _deterministic_action(
    dom: list[dict],
    visited: set[str],
    action_attempts: dict[str, int],
    target_info: dict,
    base_domain: str,
) -> dict | None:
    """
    Try to pick the next action without LLM.
    Returns a click/navigate action dict, or None if ambiguous → needs LLM.

    Strategy:
      1. Instant-click: player/server/watch buttons that are unambiguously safe
      2. Clear-winner: scored candidates where top score >> second score
      3. None → caller will invoke LLM as tie-breaker
    """
    scored: list[tuple[int, dict]] = []
    for item in dom:
        href  = (item.get("href") or "").strip()
        text  = (item.get("text") or "").strip()
        index = item.get("index")
        if index is None:
            continue
        if href and href in visited:
            continue
        act_key = f"click|{index}"
        if action_attempts.get(act_key, 0) >= 2:
            continue   # already tried this index twice

        # Stage 1: instant-click player buttons (no score needed)
        if _INSTANT_CLICK_RE.match(text):
            return {"action": "click", "index": index,
                    "reason": f"deterministic: instant-click player button '{text[:40]}'"}

        score = _score_candidate(item, target_info, base_domain)
        if score > 0:
            scored.append((score, item))

    if not scored:
        return None

    scored.sort(key=lambda x: x[0], reverse=True)
    top_score, top_item = scored[0]
    second_score = scored[1][0] if len(scored) > 1 else 0

    # Stage 2: clear winner
    if top_score >= _CLEAR_WIN_SCORE and (top_score - second_score) >= _CLEAR_WIN_MARGIN:
        idx = top_item.get("index")
        txt = (top_item.get("text") or "")[:50]
        return {"action": "click", "index": idx,
                "reason": f"deterministic: clear winner score={top_score} gap={top_score-second_score} '{txt}'"}

    return None   # ambiguous → LLM needed


def _format_dom_for_llm(dom: list[dict]) -> str:
    """Format indexed element list as compact readable text for the LLM."""
    lines = []
    for item in dom:
        idx  = item.get("index", "?")
        tag  = (item.get("tag") or "?").upper()[:8]
        text = (item.get("text") or "").strip()[:80]
        href = (item.get("href") or "").strip()[:100]
        if href:
            lines.append(f"[{idx}] {tag:<8} \"{text}\"  →  {href}")
        else:
            lines.append(f"[{idx}] {tag:<8} \"{text}\"")
    return "\n".join(lines)


async def _llm_step(
    llm,
    page:        Page,
    dom:         list[dict],
    target_info: dict,
    history:     list[dict],
    step:        int,
    max_steps:   int,
    last_result: str = "",
    page_feedback: str = "",
    rejected_summary: str = "",
    retry_summary: str = "",
    visited: set[str] | None = None,
    same_fingerprint_count: int = 0,
    aria_snapshot: str = "",
    plan_focus: str = "",
    plan_banned: list[str] | None = None,
    plan_suggested: str = "",
) -> dict | None:
    """Format indexed DOM as text, call LLM, return action dict or None."""
    dom_text = _format_dom_for_llm(dom) or "(no relevant elements found on page)"

    feedback  = f"\nPrevious action result: {last_result}" if last_result else ""
    page_diff = f"\nPage change: {page_feedback}" if page_feedback else ""
    rejected  = f"\nRejected so far: {rejected_summary}" if rejected_summary else ""
    retries   = f"\nRepeat attempts: {retry_summary}" if retry_summary else ""

    # Show LLM the URLs it must NOT revisit — prevents A→B→A loops
    visited_recent = list(visited)[-8:] if visited else []
    visited_note   = f"\nAlready visited (DO NOT revisit): {visited_recent}" if visited_recent else ""

    # Explicit loop-warning: inject into last assistant message in history so the
    # LLM sees it as feedback on its own previous response (stronger than user-msg only)
    loop_warn = ""
    if same_fingerprint_count >= 2:
        loop_warn = (
            "\n\n⚠ CRITICAL: You are in a navigation loop — the page DOM has NOT changed "
            "after your last action. You MUST try a completely different approach:\n"
            "  1) Use go_back to return to the previous page, OR\n"
            "  2) Navigate to a completely different section/URL path, OR\n"
            "  3) Scroll down to find hidden content.\n"
            "Do NOT repeat the same click action."
        )
        # Inject into the last assistant turn so it reads as self-correction context
        for i in range(len(history) - 1, -1, -1):
            if history[i].get("role") == "assistant":
                if "⚠ CRITICAL" not in history[i]["content"]:
                    history[i] = {**history[i], "content": history[i]["content"] + loop_warn}
                break

    # Content-type-specific focus hint — tells the LLM what the *expected*
    # player/listing structure looks like for THIS case so it doesn't
    # default to sports heuristics when we're chasing a movie or album.
    _CT_HINTS = {
        "sports":  ("SPORTS / LIVE MATCH",
                    "Look for: match listings with team names, score tickers, "
                    "'Live'/'Watch' buttons, server/channel/mirror selectors "
                    "(Server 1, Server 2, HD, SD), language flags. Typical "
                    "target path: landing → sport category → match → server."),
        "movie":   ("MOVIE",
                    "Look for: movie title, year, poster grid, quality selector "
                    "(480p/720p/1080p/CAM), embed host buttons (Filemoon, "
                    "StreamTape, DoodStream, MixDrop, Upstream), 'Watch Now'. "
                    "Ignore TV episode grids and sport tickers."),
        "tv_show": ("TV SHOW / SERIES",
                    "Look for: show name, season (S01/S02…), episode grid "
                    "(E01, E02…), quality selector, embed hosts. Episode "
                    "picker is the most reliable anchor. Ignore standalone "
                    "movie pages."),
        "music":   ("MUSIC / AUDIO",
                    "Look for: artist name, album/track title, 'Play'/'Listen' "
                    "buttons, concert/live session title, audio player UI. "
                    "Ignore sport and movie categories."),
        "event":   ("LIVE EVENT / AWARD / CEREMONY / SHOW",
                    "Look for: event name, performer/host, date/time, 'Go Live', "
                    "'Watch Live', 'Stream Now', ticket-style access buttons. "
                    "This is a one-off live broadcast, not a recurring match."),
        "other":   ("GENERIC MEDIA",
                    "Look for any player/embed/stream element. Prefer titles "
                    "that directly mention the target keywords."),
    }
    ct_key = (target_info.get("content_type") or "sports").lower()
    ct_label, ct_hint = _CT_HINTS.get(ct_key, _CT_HINTS["other"])

    # Accessibility snapshot block (Playwright-native). Gives the LLM
    # semantic element roles + ARIA states + [ref=eNN] handles for
    # deterministic clicking. Index-based DOM list is still included as a
    # secondary/backup view. If both are present, the LLM should prefer
    # ref-based clicks (most accurate).
    aria_block = ""
    if aria_snapshot:
        aria_block = (
            "Accessibility snapshot (PREFERRED — semantic roles + [ref=eNN] handles):\n"
            "```\n"
            f"{aria_snapshot}\n"
            "```\n\n"
        )

    # Planner-validator hint — only present after drift triggered a plan.
    # When present, it becomes the HIGHEST-priority directive in the prompt
    # because it was produced by a senior model after observing drift.
    plan_block = ""
    if plan_focus:
        banned_line = ""
        if plan_banned:
            bans = [b for b in plan_banned if isinstance(b, str) and b.strip()]
            if bans:
                banned_line = "\nDO NOT repeat these drifting actions: " + "; ".join(bans[:5])
        suggested_line = f"\nPlanner suggested handle: {plan_suggested}" if plan_suggested else ""
        plan_block = (
            "\n=== ACTIVE PLAN (highest priority — follow this subgoal now) ===\n"
            f"Current focus: {plan_focus}"
            f"{suggested_line}"
            f"{banned_line}\n"
            "=== END PLAN ===\n\n"
        )

    user_msg = (
        f"Step {step}/{max_steps} | URL: {page.url}"
        f"{feedback}{page_diff}{rejected}{retries}{visited_note}{loop_warn}\n"
        f"CONTENT TYPE FOR THIS CASE: {ct_label}\n"
        f"Focus hint: {ct_hint}\n\n"
        f"{plan_block}"
        f"Target: {target_info.get('sport','?')} — "
        f"{target_info.get('event','?')} — {target_info.get('teams','?')}\n\n"
        f"{aria_block}"
        f"Indexed DOM (fallback view — use when a ref is unavailable):\n{dom_text}\n\n"
        f"Choose the single best action. Prefer click_ref (from accessibility "
        f"snapshot) or click_role (role + accessible name) over index-based click:"
    )

    messages = (
        [{"role": "system", "content": _SYSTEM}]
        + history[-10:]
        + [{"role": "user", "content": user_msg}]
    )

    raw = ""
    try:
        raw = await llm.complete(messages=messages, image_path=None)
        action = _extract_json_object(raw)
        if action is None:
            logger.warning(f"LLM returned non-JSON output | raw={raw[:200]}")
            return None
        history.append({"role": "user",      "content": user_msg})
        history.append({"role": "assistant", "content": raw})
        return action
    except Exception as e:
        err = str(e)
        err_low = err.lower()
        api_issue = (
            any(k in err_low for k in ("quota exceeded", "resource_exhausted", "limit: 0", "429", "rate limit")) or
            any(k in err_low for k in ("503", "unavailable", "high demand", "service unavailable")) or
            any(k in err_low for k in ("timeout", "timed out", "deadline exceeded")) or
            any(k in err_low for k in ("unauthorized", "forbidden", "401", "403", "invalid api key", "authentication")) or
            any(k in err_low for k in ("connection", "network", "transport"))
        )
        if api_issue:
            logger.warning(f"LLM API issue in navigation: {err[:200]}")
            return {"action": "fallback", "reason": f"API issue: {err[:120]}"}
        logger.warning(f"LLM step error: {e} | raw={raw[:200]}")
        return None


def _extract_json_object(raw: str) -> dict | None:
    """
    Extract a JSON object from LLM output, tolerating:
      - ```json … ``` code fences (Gemini, GPT-4 default)
      - ``` … ``` plain fences
      - Prose before / after the JSON ("Here is my decision: {...}. Hope this helps.")
      - Mixed prose + embedded JSON (Claude's "Let me think about this: {...}")
      - Trailing commentary

    Returns parsed dict on success, None on failure. Never raises.
    """
    if not raw:
        return None
    txt = raw.strip()

    # Fast path — strip triple-backtick fences and parse directly
    fenced = re.sub(r"^```(?:json)?\s*|\s*```$", "", txt, flags=re.MULTILINE).strip()
    try:
        obj = json.loads(fenced)
        if isinstance(obj, dict):
            return obj
    except Exception:
        pass

    # Second path — find the first balanced {...} block anywhere in the text.
    # This handles prose-wrapped outputs like:
    #   "Looking at the page, I'll click. {\"action\": \"click_ref\", ...}"
    # Naive regex {.*?} fails on nested braces (every LLM response uses nested
    # objects for payloads). So we do a character-by-character brace walker.
    start_idx = fenced.find("{")
    while start_idx != -1:
        depth = 0
        in_str = False
        escape = False
        for i in range(start_idx, len(fenced)):
            ch = fenced[i]
            if escape:
                escape = False
                continue
            if ch == "\\":
                escape = True
                continue
            if ch == '"':
                in_str = not in_str
                continue
            if in_str:
                continue
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    # Found a balanced block — try parsing it
                    candidate = fenced[start_idx:i + 1]
                    try:
                        obj = json.loads(candidate)
                        if isinstance(obj, dict) and obj.get("action"):
                            return obj
                    except Exception:
                        pass
                    break
        # Try next { in case the first one was inside a string literal
        start_idx = fenced.find("{", start_idx + 1)

    return None


async def dom_code_navigate(
    page:            Page,
    target_info:     dict,
    stream_check_fn,             # () -> bool — True when streams detected
    case_id:         str  = "nav",
    max_steps:       int  = 20,
    llm=None,
    browser_context=None,        # Playwright BrowserContext for new-tab handling
    progress_cb=None,
    stream_count_fn=None,        # () -> int — current count of detected streams
) -> dict:
    """
    Text-LLM driven DOM navigation.
    LLM receives page DOM as text (no screenshot) and decides what to click.
    Returns {"found": bool, "steps": list, "description": str, "backend": str}.
    """
    steps:   list[dict] = []
    history: list[dict] = []
    visited: set[str]   = {page.url}
    base_domain = urlparse(page.url).netloc

    if llm is None:
        logger.warning(f"[{case_id}] dom_navigate: no LLM configured — skipping navigation")
        return {"found": False, "steps": [], "description": "No LLM configured", "backend": "none", "final_page": page}

    ctx = browser_context or (page.context if hasattr(page, "context") else None)

    async def _progress(stage: str, message: str, level: str = "info", payload: dict | None = None):
        if progress_cb:
            try:
                await progress_cb(stage, message, level=level, payload=payload or {})
            except Exception:
                pass

    async def _wait_for_countdown_if_present(step: int, current_url: str) -> bool:
        wait_secs = await _detect_countdown_wait(page)
        if wait_secs <= 0:
            return False
        await _progress(
            "countdown",
            f"Countdown/banner detected on page; waiting {wait_secs}s for player to unlock",
            "warn",
            payload={"step": step, "url": current_url, "wait_seconds": wait_secs},
        )
        logger.info(f"[{case_id}]   countdown detected → waiting {wait_secs}s")
        await asyncio.sleep(wait_secs)
        await dismiss_overlays(page)
        await activate_player(page)
        await asyncio.sleep(2)
        if stream_check_fn():
            await _progress("stream_signals", "Stream signals found after countdown wait", "success")
        return True

    def _is_ad_url(url: str) -> bool:
        """True if the URL is clearly an ad/tracker/junk page."""
        if not url or url in ("about:blank", "about:newtab"):
            return True
        if url.startswith(("data:", "javascript:")):
            return True
        low = url.lower()
        _AD_DOMAINS = (
            "doubleclick", "googlesyndication", "adservice", "adnxs",
            "taboola", "outbrain", "popads", "popcash", "popunder",
            "exoclick", "trafficjunky", "juicyads", "adsterra",
            "propellerads", "hilltopads", "mgid", "revcontent",
            "zedo", "bidvertiser", "clicksor", "adbull", "adcash",
            "ero-advertising", "plugrush", "trafficfactory",
        )
        return any(d in low for d in _AD_DOMAINS)

    # Tokens that indicate a path leads to a real player / embed / live stream.
    # NOTE: we match only on the URL *path*, never on query string — share
    # popups like  api.whatsapp.com/send/?text=Watch+Live+Stream+Football
    # contain every stream token in their query and would otherwise pass.
    _PLAYER_PATH_TOKENS = (
        "/player", "/stream", "/watch", "/live", "/embed",
        "/match", "/event", "/play", "/video", "/channel",
        ".m3u8", ".mpd", ".ts", ".m4s",
    )

    def _is_player_url(url: str) -> bool:
        """True if the URL *path* (not query) looks like a stream player page."""
        if not url:
            return False
        path = _path_of(url)
        return any(tok in path for tok in _PLAYER_PATH_TOKENS)

    async def _check_new_tabs() -> None:
        """
        After any click: scan ALL open tabs, close ads/social junk, and switch
        to the best player candidate ON THE SAME SITE or a known streaming host.

        Domain policy (strict, in order):
          1. Ad / tracker domain                 → close
          2. Social / share / OAuth / login host → close (never a real player)
          3. Cloudflare / bot challenge page     → close
          4. Same-site AND has media/player-path → candidate (highest priority)
          5. Known streaming host (filemoon etc) → candidate (medium priority)
          6. Unknown external host               → close (cannot be target)

        Among candidates: prefer ones with an actual <video>/iframe element,
        and prefer same-site over known-stream-host.
        """
        nonlocal page
        if ctx is None:
            return
        try:
            # Brief wait so burst-popups have time to open
            await asyncio.sleep(0.8)
            all_pages = ctx.pages
            if len(all_pages) <= 1:
                return

            original_page = page
            new_pages = [p for p in all_pages if p is not original_page]
            if not new_pages:
                return

            logger.info(f"[{case_id}]   {len(new_pages)} new tab(s) detected — evaluating")

            # Categorised buckets
            same_site_media:    list[tuple[str, object]] = []   # priority 1
            same_site_path:     list[tuple[str, object]] = []   # priority 2
            known_stream_media: list[tuple[str, object]] = []   # priority 3
            known_stream_path:  list[tuple[str, object]] = []   # priority 4
            junk_pages:         list[tuple[str, object]] = []   # to close

            for np in new_pages:
                try:
                    await np.wait_for_load_state("domcontentloaded", timeout=5000)
                except Exception:
                    pass
                url = np.url or ""

                # Rule 1: ad / tracker
                if _is_ad_url(url):
                    junk_pages.append((url, np))
                    continue

                # Rule 2: social / share / OAuth / login / sharer.php
                if _is_social_junk(url):
                    logger.info(f"[{case_id}]   social/share junk tab — closing: {_host_of(url)}{_path_of(url)[:40]}")
                    junk_pages.append((url, np))
                    continue

                # Rule 3: bot-challenge page
                page_text = ""
                try:
                    page_text = await np.evaluate(
                        "() => (document.body?.innerText || '').slice(0, 600)"
                    )
                except Exception:
                    pass
                _CHALLENGE_SIGNALS = (
                    "just a moment", "checking your browser", "enable javascript",
                    "ddos protection", "ray id", "attention required",
                    "verify you are human", "please wait", "cloudflare",
                    "one more step", "security check",
                )
                if any(s in page_text.lower() for s in _CHALLENGE_SIGNALS):
                    logger.info(f"[{case_id}]   challenge page in new tab — closing: {url[:60]}")
                    junk_pages.append((url, np))
                    continue

                # DOM check: does this tab have a video element or stream iframe?
                has_media = False
                try:
                    has_media = await np.evaluate(
                        "() => document.querySelectorAll('video, iframe[src*=\"player\"], iframe[src*=\"stream\"], iframe[src*=\"embed\"], iframe[src*=\"live\"], iframe[src*=\".m3u8\"], iframe[src*=\"m3u8\"]').length > 0"
                    )
                except Exception:
                    pass

                player_path = _is_player_url(url)
                same_site   = _is_same_site(url, base_domain)
                stream_host = _is_known_stream_host(url)
                relevance_score = _score_candidate(
                    {"text": (page_text or "")[:220], "href": url, "tag": "a"},
                    target_info,
                    base_domain,
                )

                # Rule 4-5: same-site preferred
                if same_site:
                    if has_media:
                        same_site_media.append((url, np))
                        logger.info(f"[{case_id}]   same-site MEDIA tab: {url[:70]}")
                    elif player_path:
                        same_site_path.append((url, np))
                        logger.info(f"[{case_id}]   same-site player-path tab: {url[:70]}")
                    else:
                        # Same-site but generic page: keep only if minimally relevant
                        # to target context; otherwise close to prevent endless
                        # off-topic hops (basketball/baseball/etc. for snooker runs).
                        if relevance_score >= 10:
                            same_site_path.append((url, np))
                            logger.info(
                                f"[{case_id}]   same-site generic tab (kept, relevance={relevance_score}): {url[:70]}"
                            )
                        else:
                            logger.info(
                                f"[{case_id}]   same-site generic tab — closing (low relevance={relevance_score}): {_host_of(url)}{_path_of(url)[:40]}"
                            )
                            junk_pages.append((url, np))

                # Rule 6: known external streaming host
                elif stream_host:
                    if has_media:
                        known_stream_media.append((url, np))
                        logger.info(f"[{case_id}]   known stream-host MEDIA tab: {url[:70]}")
                    elif player_path or relevance_score >= 10:
                        known_stream_path.append((url, np))
                        logger.info(
                            f"[{case_id}]   known stream-host tab (relevance={relevance_score}): {url[:70]}"
                        )
                    else:
                        logger.info(
                            f"[{case_id}]   known stream-host tab — closing (low relevance={relevance_score}): {_host_of(url)}{_path_of(url)[:40]}"
                        )
                        junk_pages.append((url, np))

                # Rule 7: unknown external — close
                else:
                    logger.info(f"[{case_id}]   unknown external tab — closing: {_host_of(url)}{_path_of(url)[:40]}")
                    junk_pages.append((url, np))

            # Close all junk pages first
            for _, ap in junk_pages:
                try:
                    await ap.close()
                except Exception:
                    pass
            if junk_pages:
                logger.info(f"[{case_id}]   closed {len(junk_pages)} junk/social/external tab(s)")

            # Pick the best candidate in priority order. Within a bucket, take
            # the MOST RECENTLY opened tab (piracy sites typically open the
            # real player last after affiliate/ad popups).
            ordered = (same_site_media + same_site_path +
                       known_stream_media + known_stream_path)
            if not ordered:
                return

            best_url, best_page = ordered[-1]
            # Close the other candidates to keep the browser context clean
            for other_url, other_page in ordered[:-1]:
                try:
                    await other_page.close()
                except Exception:
                    pass

            logger.info(f"[{case_id}]   switching to player tab: {best_url[:70]}")
            page = best_page
            visited.add(best_url)
            await _progress(
                "navigation",
                f"Switched to player tab: {best_url[:80]}",
                payload={"new_tab_url": best_url},
            )

        except Exception as e:
            logger.debug(f"[{case_id}]   _check_new_tabs error: {e}")

    # ── Warm-up ───────────────────────────────────────────────────────────────
    await dismiss_overlays(page)
    await asyncio.sleep(2)
    await activate_player(page)
    await asyncio.sleep(2)
    await _wait_for_countdown_if_present(0, page.url)
    if stream_check_fn():
        await _progress("navigation", "Stream signal found on landing page", "success")
        return {"found": True, "steps": steps, "description": "Stream on landing page", "backend": "dom_llm", "final_page": page}

    # ── Site search shortcut ──────────────────────────────────────────────────
    # Many piracy portals (qatarstreams, vipbox, sportsurge, crackstreams, etc.)
    # expose an on-site search that indexes every event/match in their database.
    # If we have a meaningful query and a search input is visible on landing,
    # submit the query first — this usually lands us one click away from the
    # target player, saving 3-6 LLM navigation steps.
    search_attempted = False
    try:
        performed, search_note = await _try_site_search(page, target_info, case_id, _progress)
        search_attempted = True
        if performed:
            await dismiss_overlays(page)
            await asyncio.sleep(2)
            await activate_player(page)
            await asyncio.sleep(1)
            if stream_check_fn():
                await _progress("navigation", "Stream signal found after site search", "success")
                steps.append({
                    "step": 0,
                    "action": "site_search",
                    "query": _build_search_query(target_info),
                    "url": page.url,
                    "description": f"Used on-site search bar: {search_note}",
                })
                return {"found": True, "steps": steps,
                        "description": f"Stream found after site search: {search_note}",
                        "backend": "dom_llm", "final_page": page}
            # Record the search as step 0 so it shows in the nav log
            steps.append({
                "step": 0,
                "action": "site_search",
                "query": _build_search_query(target_info),
                "url": page.url,
                "description": f"Used on-site search bar: {search_note}",
            })
    except Exception as _se:
        logger.debug(f"[{case_id}] site-search warm-up error: {_se}")

    # ── State tracking ────────────────────────────────────────────────────────
    last_result       = ""      # feedback string passed back to LLM each step
    last_url          = page.url
    same_url_count    = 0       # how many consecutive steps we stayed on same URL
    same_fingerprint_count = 0  # identical URL + identical DOM
    player_found_same = 0       # how many player_found calls on same URL without streams
    nav_stack:list[str] = []    # backtrack stack — push on forward nav, pop on go_back
    prev_dom: list[dict] = []
    prev_fp = ""
    rejected_notes: list[str] = []
    action_attempts: dict[str, int] = {}
    fallback_mode_active = False # Triggered if LLM quota limits
    # Planner-validator state: triggers only on navigation drift, not every step
    drift_events: int = 0
    active_plan: dict | None = None
    plan_applied_step: int = -999   # step at which current plan was produced
    recent_action_labels: list[str] = []  # ring-buffer of last few action keys

    # ── Main loop ─────────────────────────────────────────────────────────────
    for step in range(1, max_steps + 1):
        if fallback_mode_active:
            await asyncio.sleep(0.5)
        current_url = page.url

        # ── Off-site guardrail ────────────────────────────────────────────────
        # If we somehow landed on a social/share/OAuth/login host, or on a
        # completely unknown external domain, DO NOT consult the LLM (wastes
        # quota + misleads it with off-topic DOM). Auto-go-back to the last
        # known good URL on our target site.
        is_offsite_junk = (
            _is_social_junk(current_url)
            or (not _is_same_site(current_url, base_domain)
                and not _is_known_stream_host(current_url)
                and current_url not in ("about:blank", "about:newtab"))
        )
        if is_offsite_junk:
            logger.info(f"[{case_id}]   off-site junk detected ({_host_of(current_url)}) → auto go_back")
            await _progress(
                "navigation",
                f"Off-site page ({_host_of(current_url)}) — bouncing back to target site",
                "warn",
                payload={"step": step, "action": "offsite_bounce", "host": _host_of(current_url)},
            )
            rejected_notes.append(f"off-site {_host_of(current_url)} rejected")
            # Blacklist the last click that caused this detour
            if history:
                for h in reversed(history):
                    if h.get("role") == "assistant":
                        try:
                            last_act = json.loads(re.sub(r"^```(?:json)?\s*|\s*```$", "", h["content"].strip(), flags=re.MULTILINE).strip())
                            action_attempts[_action_key(last_act)] = 3
                        except Exception:
                            pass
                        break
            try:
                if nav_stack:
                    prev = nav_stack.pop()
                    await page.goto(prev, wait_until="domcontentloaded", timeout=12_000)
                else:
                    # No history — go straight back to the starting base domain
                    await page.goto(f"https://{base_domain}/", wait_until="domcontentloaded", timeout=12_000)
                await asyncio.sleep(2)
                same_url_count = 0
                same_fingerprint_count = 0
                last_url = page.url
                last_result = f"Bounced from off-site host to {page.url[:60]}. Pick a different link this time."
                prev_dom, prev_fp = [], ""
                continue
            except Exception as e:
                logger.debug(f"[{case_id}]   off-site bounce failed: {e} — proceeding normally")

        current_dom = await _extract_dom(page)
        current_fp = _fingerprint_dom(current_dom)
        # Pull the ARIA accessibility snapshot in parallel — it's the primary
        # semantic view we send to the LLM (roles, states, ref handles). Never
        # blocks even if it fails — dom list fallback is always present.
        current_aria, current_ref_map = await _extract_aria_snapshot(page)
        mode_str = "[FB]" if fallback_mode_active else ""
        logger.info(f"[{case_id}] dom_nav{mode_str} {step}/{max_steps} @ {current_url[:80]}")
        await _progress(
            "navigation",
            f"Reading DOM on step {step}/{max_steps}: {current_url[:80]}",
            payload={"step": step, "url": current_url},
        )
        waited_for_countdown = await _wait_for_countdown_if_present(step, current_url)
        if waited_for_countdown and stream_check_fn():
            steps.append({
                "step": step,
                "action": "countdown_wait",
                "url": current_url,
                "reason": "Detected wait/banner countdown and paused until player area could unlock.",
                "description": "Waited for on-page countdown banner before re-checking stream signals.",
            })
            return {"found": True, "steps": steps, "description": "Stream found after countdown wait", "backend": "dom_llm", "final_page": page}

        # Track stuck state
        if current_url == last_url:
            same_url_count += 1
        else:
            same_url_count    = 0
            same_fingerprint_count = 0
            player_found_same = 0
            last_url = current_url
        if current_url == last_url and current_fp == prev_fp:
            same_fingerprint_count += 1
        else:
            same_fingerprint_count = 0

        page_feedback = _page_diff_summary(last_url, prev_fp, prev_dom, current_url, current_fp, current_dom)

        # ── Drift detection (planner-validator trigger) ────────────────────────
        # A "drift event" is: same DOM as last step, or URL regressed to a
        # previously-visited page, or the last action hit the action_attempts
        # blacklist (3+ retries of the same click). When drift_events crosses
        # planner_trigger_drift_count, we invoke a dedicated planner LLM call
        # to produce a subgoal plan + ban the drift-inducing action.
        _this_step_drift = False
        if same_fingerprint_count >= 1:
            _this_step_drift = True
        elif current_url in visited and step > 3:
            # URL regression (e.g. popunder hijacked back to homepage)
            _this_step_drift = True
        if _this_step_drift:
            drift_events += 1
        else:
            # Don't reset drift_events on first good step — gradual decay instead
            if drift_events > 0 and same_fingerprint_count == 0:
                drift_events = max(0, drift_events - 1)

        # ── Planner activation (light-touch, only on real drift) ──────────────
        try:
            from .config import settings as _ps
            _planner_on = bool(getattr(_ps, "planner_validator_enabled", False))
            _planner_trigger = int(getattr(_ps, "planner_trigger_drift_count", 2))
        except Exception:
            _planner_on = False
            _planner_trigger = 2
        if (
            _planner_on
            and drift_events >= _planner_trigger
            and (step - plan_applied_step) >= 2  # don't re-plan every step
            and not stream_check_fn()
        ):
            try:
                from .config import settings as _ps2
                _plan_model = (
                    getattr(_ps2, "planner_llm_model", None)
                    or (llm.model if hasattr(llm, "model") else None)
                    or _ps2.nav_llm_model
                    or _ps2.llm_model
                )
                _plan_key = _ps2.nav_llm_api_key or _ps2.llm_api_key
                _plan_base = _ps2.nav_llm_base_url or _ps2.llm_base_url
                plan = await run_planner(
                    case_id=case_id,
                    content_type=target_info.get("content_type", "sports"),
                    sport=target_info.get("sport", ""),
                    event=target_info.get("event", ""),
                    teams=target_info.get("teams", ""),
                    current_url=current_url,
                    landing_host=base_domain,
                    aria_snapshot=current_aria or "",
                    steps=step,
                    max_steps=max_steps,
                    drift_events=drift_events,
                    recent_actions=recent_action_labels,
                    model=_plan_model,
                    api_key=_plan_key,
                    base_url=_plan_base,
                )
                if plan:
                    active_plan = plan
                    plan_applied_step = step
                    # Absorb banned_actions into action_attempts so the main
                    # LLM can't pick them again
                    for bad in plan.get("banned_actions", []) or []:
                        if isinstance(bad, str) and bad.strip():
                            action_attempts[f"banned::{bad.strip().lower()}"] = 3
                    # Record plan into nav steps for the evidence report
                    steps.append({
                        "step": step,
                        "action": "planner",
                        "url": current_url,
                        "focus": plan.get("current_focus", ""),
                        "subgoals": plan.get("subgoals", []),
                        "banned_actions": plan.get("banned_actions", []),
                        "rationale": plan.get("rationale", ""),
                        "description": f"Planner refreshed goal: {plan.get('current_focus','')[:80]}",
                    })
                    await _progress(
                        "navigation",
                        f"Planner activated: {plan.get('current_focus','')[:70]}",
                        "info",
                        payload={
                            "step": step,
                            "action": "planner",
                            "focus": plan.get("current_focus", ""),
                            "subgoals": plan.get("subgoals", []),
                        },
                    )
                    # Reset drift_events after planning so we give the new
                    # plan a fair chance before re-triggering.
                    drift_events = 0
            except Exception as _pe:
                logger.debug(f"[{case_id}] planner invocation failed: {_pe}")

        # ── Extreme stuck: same DOM 5+ steps → fresh-session recovery ──────────
        # Piracy sites sometimes trap the navigator with JS debugger; loops or
        # invisible overlays that keep the DOM frozen. Recovery: reload the page
        # with a new hardware fingerprint (STEALTH_JS re-injected) and blacklist
        # every action that was attempted in this session.
        if same_fingerprint_count >= 5:
            logger.warning(f"[{case_id}]   DOM frozen 5 steps → Dead-End Recovery: reloading with fresh stealth")
            await _progress(
                "navigation",
                "Dead-End Recovery: DOM frozen — reloading page with fresh fingerprint to break JS trap",
                "warn",
                payload={"step": step, "action": "dead_end_recovery"},
            )
            try:
                from .browser_collector import STEALTH_JS as _stealth
                await page.reload(wait_until="domcontentloaded", timeout=20_000)
                await asyncio.sleep(2)
                try:
                    await page.evaluate(_stealth)
                except Exception:
                    pass
                # Blacklist every exhausted action so we don't repeat dead clicks
                for k in list(action_attempts.keys()):
                    action_attempts[k] = 3
                same_fingerprint_count = 0
                same_url_count = 0
                await dismiss_overlays(page)
                await activate_player(page)
                await asyncio.sleep(2)
                if stream_check_fn():
                    await _progress("stream_signals", "Stream found after Dead-End Recovery reload", "success")
                    steps.append({"step": step, "action": "dead_end_recovery", "url": page.url,
                                  "reason": "DOM was frozen; reload with new fingerprint unblocked the player."})
                    return {"found": True, "steps": steps,
                            "description": "Stream found after dead-end recovery", "backend": "dom_llm", "final_page": page}
                last_result = "Dead-End Recovery reload done. DOM unfrozen — pick the best available link."
            except Exception as _re:
                last_result = f"Dead-End Recovery reload failed: {_re}"
            prev_dom, prev_fp = current_dom, current_fp
            continue

        # Stuck on same DOM → try best unseen candidate before backtracking
        if same_fingerprint_count >= 2:
            candidate = _best_unseen_candidate(current_dom, visited, target_info, base_domain)
            if candidate:
                href = (candidate.get("href") or "").strip()
                text = (candidate.get("text") or "").strip()
                score = _score_candidate(candidate, target_info, base_domain)
                logger.info(f"[{case_id}]   same DOM fingerprint → forced explore: {text[:50] or href[:60]} score={score}")
                await _progress(
                    "navigation",
                    f"Dead-page detected; auto-exploring stronger candidate: {text[:50] or href[:60]}",
                    "warn",
                    payload={"step": step, "action": "forced_explore", "candidate": text or href},
                )
                try:
                    if href:
                        nav_stack.append(page.url)
                        visited.add(href)
                        await page.goto(href, wait_until="domcontentloaded", timeout=15_000)
                        await asyncio.sleep(2)
                        await _check_new_tabs()
                        await asyncio.sleep(1)
                        await dismiss_overlays(page)
                        await activate_player(page)
                        steps.append({
                            "step": step,
                            "action": "forced_explore",
                            "url": page.url,
                            "reason": f"Same DOM fingerprint repeated; auto-explored best unseen candidate '{text[:50] or href[:60]}' (score={score})",
                            "description": "Rejected current page as dead/stagnant and explored a stronger candidate.",
                        })
                        if stream_check_fn():
                            await _progress("stream_signals", "Stream signals found after forced exploration", "success")
                            return {"found": True, "steps": steps,
                                    "description": f"Stream after forced explore → {href}", "backend": "dom_llm", "final_page": page}
                        last_result = f"Forced exploration moved to {page.url[:60]} but no stream yet."
                        prev_dom, prev_fp = current_dom, current_fp
                        continue
                except Exception as e:
                    rejected_notes.append(f"Auto-explore candidate failed: {text[:40] or href[:50]} ({e})")

        # Stuck for 3 steps → auto go_back if previous page exists
        if same_url_count == 3 and nav_stack:
            prev = nav_stack[-1]
            logger.info(f"[{case_id}]   stuck 3 steps → auto go_back to {prev[:60]}")
            await _progress("navigation", f"Backtracking from dead page to {prev[:60]}", "warn", payload={"step": step, "action": "auto_go_back"})
            try:
                nav_stack.pop()
                await page.goto(prev, wait_until="domcontentloaded", timeout=12_000)
                await asyncio.sleep(2)
                steps.append({
                    "step": step,
                    "action": "auto_go_back",
                    "url": prev,
                    "reason": "Same page repeated with no useful change.",
                    "description": f"Auto-backtracked because page looked dead/stagnant after repeated attempts.",
                    "rejected_page": current_url[:120],
                })
                same_url_count = 0
                same_fingerprint_count = 0
                last_url = page.url
                last_result = f"Auto-backtracked to {prev[:60]} — previous page had dead end. Try a different link."
            except Exception as e:
                last_result = f"go_back failed: {e}"
            continue
        # Stuck for 3 steps with no history → try scroll
        elif same_url_count == 4:
            try:
                await page.evaluate("window.scrollTo(0, 0)")
                await asyncio.sleep(0.5)
            except Exception:
                pass
            last_result = "STUCK: 4 steps on same page, no previous page to go back to. Try a completely different link or section."
        # Stuck for 7 steps → abort
        elif same_url_count >= 7:
            logger.warning(f"[{case_id}]   stuck 7 steps, aborting navigation")
            break

        # ── Deterministic decision first — LLM only for ambiguous cases ─────
        det_action = _deterministic_action(
            current_dom, visited, action_attempts, target_info, base_domain
        )
        if fallback_mode_active:
            if det_action:
                action = det_action
                det_reason = det_action.get("reason", "")
                await _progress("navigation", f"Fallback Autonomous pick: {det_reason[:80]}", payload={"step": step, "action": det_action["action"]})
            else:
                # Completely blind in fallback and no clear winner -> force explore most unvisited
                candidate = _best_unseen_candidate(current_dom, visited, target_info, base_domain)
                if candidate:
                    action = {"action": "click", "index": candidate.get("index"), "reason": "fallback forced scan"}
                else:
                    action = {"action": "go_back", "reason": "fallback dead end"}
        elif det_action:
            action = det_action
            det_reason = det_action.get("reason", "")
            logger.info(f"[{case_id}]   deterministic → {det_action['action']} [{det_action.get('index','')}]  {det_reason[:60]}")
            await _progress(
                "navigation",
                f"Deterministic pick: {det_reason[:80]}",
                payload={"step": step, "action": det_action["action"],
                         "index": det_action.get("index"), "source": "deterministic"},
            )
        else:
            # Ambiguous — ask LLM as tie-breaker
            action = await _llm_step(
                llm, page, current_dom, target_info, history,
                step, max_steps, last_result,
                page_feedback=page_feedback,
                rejected_summary=" | ".join(rejected_notes[-4:]),
                retry_summary=" | ".join(f"{k} x{v}" for k, v in list(action_attempts.items())[-4:]),
                visited=visited,
                same_fingerprint_count=same_fingerprint_count,
                aria_snapshot=current_aria,
                plan_focus=(active_plan or {}).get("current_focus", ""),
                plan_banned=(active_plan or {}).get("banned_actions", []),
                plan_suggested=(active_plan or {}).get("suggested_ref_or_role", ""),
            )
            if action is None:
                last_result = "LLM returned no valid action"
                prev_dom, prev_fp = current_dom, current_fp
                continue
            logger.info(f"[{case_id}]   LLM (tie-break) → {action.get('action')}  [{action.get('index','')}]")
            await _progress(
                "navigation",
                f"LLM tie-breaker: {action.get('action')} [{action.get('index','')}]",
                payload={"step": step, "action": action.get("action"),
                         "index": action.get("index"), "source": "llm"},
            )

        last_result = ""  # reset after decision

        act    = action.get("action", "")
        reason = action.get("reason", "")
        detail = action.get("index", action.get("href", reason))
        act_key = _action_key(action)
        action_attempts[act_key] = action_attempts.get(act_key, 0) + 1
        # Keep a short ring-buffer of recent actions for the planner
        recent_action_labels.append(act_key)
        if len(recent_action_labels) > 8:
            recent_action_labels.pop(0)

        if act == "fallback":
            fallback_mode_active = True
            logger.warning(f"[{case_id}] LLM API issue, switching to Autonomous Fallback mode.")
            await _progress(
                "navigation",
                f"⚠ LLM API issue in navigation ({reason or 'provider error'}). Switching to autonomous fallback mode.",
                "warn",
                payload={
                    "decision_required": True,
                    "prompt_id": f"navigation-rate-limit-{case_id}",
                    "options": [
                        {"id": "continue_fallback", "label": "Continue autonomous fallback", "style": "primary"},
                        {"id": "stop_run", "label": "Stop this run", "style": "danger"},
                    ],
                    "default_choice": "continue_fallback",
                    "timeout_seconds": 25,
                },
            )
            continue

        if action_attempts[act_key] >= 3:
            last_result = (
                f"Rejected repeated action '{act_key[:80]}' because it was already attempted "
                f"{action_attempts[act_key]} times without producing a stream."
            )
            rejected_notes.append(last_result)
            await _progress("navigation", last_result, "warn", payload={"step": step, "action": act})
            prev_dom, prev_fp = current_dom, current_fp
            continue

        # ── player_found ──────────────────────────────────────────────────────
        if act == "player_found":
            await activate_player(page)
            iframe_clicks = await _activate_iframe_context(page)
            if iframe_clicks:
                await _progress(
                    "navigation",
                    f"Iframe-first activation triggered on {iframe_clicks} visible iframe(s)",
                    "info",
                    payload={"step": step, "action": "iframe_activate", "count": iframe_clicks},
                )
            await asyncio.sleep(3)
            if stream_check_fn():
                await _progress("stream_signals", "Stream signals found after player activation", "success")
                steps.append({
                    "step": step,
                    "action": "player_found",
                    "url": current_url,
                    "reason": reason or "LLM identified likely player/embed on page.",
                    "description": "Accepted page as likely player because video/embed cues were present, iframe/player activation was attempted, and stream was subsequently captured.",
                })
                return {"found": True, "steps": steps,
                        "description": f"Player found: {reason}", "backend": "dom_llm", "final_page": page}
            player_found_same += 1
            if player_found_same >= 2:
                last_result = (
                    "player_found was called but NO stream URL was captured yet. "
                    "The visible video may be an ad or unrelated media block, NOT the target content. "
                    "You MUST navigate to a different page or selector iframe — look for a more relevant listing, player, media section, or server/video selector."
                )
            else:
                last_result = "player_found called but no stream URL captured yet. Try activating server/watch buttons or a different visible iframe/selector."
            rejected_notes.append(f"Rejected page '{current_url[:70]}' as false player/ad container.")
            await _progress("navigation", f"Rejected page as false player/ad container: {current_url[:70]}", "warn", payload={"step": step, "action": "reject"})
            prev_dom, prev_fp = current_dom, current_fp
            continue

        # ── give_up ───────────────────────────────────────────────────────────
        if act == "give_up":
            logger.info(f"[{case_id}]   LLM gave up: {reason}")
            steps.append({
                "step": step,
                "action": "give_up",
                "reason": reason,
                "description": "LLM exhausted useful paths and judged the remaining page options unhelpful.",
            })
            break

        # ── go_back ───────────────────────────────────────────────────────────
        if act == "go_back":
            if nav_stack:
                prev = nav_stack.pop()
                logger.info(f"[{case_id}]   go_back → {prev[:70]}")
                try:
                    await page.goto(prev, wait_until="domcontentloaded", timeout=12_000)
                    await asyncio.sleep(2)
                    steps.append({
                        "step": step,
                        "action": "go_back",
                        "url": prev,
                        "reason": reason or "Current page looked irrelevant or dead.",
                        "description": f"Went back because current page was rejected as unhelpful for the target match.",
                        "rejected_page": current_url[:120],
                    })
                    same_url_count = 0
                    same_fingerprint_count = 0
                    last_url = page.url
                    last_result = f"Went back to {prev[:60]}. Try a different link from here."
                except Exception as e:
                    last_result = f"go_back failed ({e}). Try a different action."
                    await _progress("navigation", last_result, "warn", payload={"step": step, "action": "go_back"})
            else:
                last_result = "go_back requested but no previous page in history. Try a different action."
                logger.info(f"[{case_id}]   go_back but stack empty")
                await _progress("navigation", last_result, "warn", payload={"step": step, "action": "go_back"})
            prev_dom, prev_fp = current_dom, current_fp
            continue

        # ── search (site search bar) ──────────────────────────────────────────
        if act == "search":
            raw_query = (action.get("query") or "").strip()
            # Fall back to auto-built query if LLM didn't provide one
            query_to_use = raw_query or _build_search_query(target_info)
            if not query_to_use:
                last_result = "search requested but no query available (target info empty). Try click/navigate instead."
                prev_dom, prev_fp = current_dom, current_fp
                continue
            # Temporarily override target_info query hint
            merged = dict(target_info)
            if raw_query:
                merged["teams"] = raw_query  # bias _build_search_query toward LLM's phrase
            pre_url = page.url
            performed, note = await _try_site_search(page, merged, case_id, _progress)
            if not performed:
                last_result = f"search FAILED: {note}. Use click/navigate instead."
                rejected_notes.append(f"search '{query_to_use}' failed: {note}")
                prev_dom, prev_fp = current_dom, current_fp
                continue

            await dismiss_overlays(page)
            await asyncio.sleep(2)
            if pre_url != page.url:
                nav_stack.append(pre_url)
                visited.add(page.url)
            steps.append({
                "step":     step,
                "action":   "search",
                "query":    query_to_use,
                "url":      page.url,
                "from_url": pre_url[:120],
                "reason":   reason or f"Searched for '{query_to_use}' on site search bar.",
                "description": f"Site search: {note}",
            })
            last_result = (
                f"Search '{query_to_use}' completed. Page may now show results — pick the "
                "most relevant match link from the DOM."
            )
            same_url_count = 0
            same_fingerprint_count = 0
            last_url = page.url
            prev_dom, prev_fp = current_dom, current_fp
            continue

        # ── scroll_down ───────────────────────────────────────────────────────
        if act == "scroll_down":
            try:
                await page.evaluate("window.scrollBy(0, 800)")
                await asyncio.sleep(1)
                steps.append({
                    "step": step,
                    "action": "scroll_down",
                    "reason": reason or "Relevant content may be below the fold.",
                    "description": "Scrolled because current visible DOM did not expose enough useful candidates.",
                })
                last_result = "Scrolled down. Now pick the most relevant element visible."
                await _progress("navigation", "Scrolled down to reveal more content", payload={"step": step, "action": "scroll_down"})
            except Exception as e:
                last_result = f"Scroll failed: {e}"
                await _progress("navigation", last_result, "warn", payload={"step": step, "action": "scroll_down"})
            prev_dom, prev_fp = current_dom, current_fp
            continue

        # ── click_ref (ARIA accessibility-snapshot ref — most precise) ────────
        # ── click_role (role + accessible name — most resilient) ──────────────
        # Both of these are preferred over index-based clicks. They use
        # Playwright's built-in selectors (aria-ref=, get_by_role) which are
        # the same primitives used by Playwright MCP + Stagehand + browser-use.
        if act in ("click_ref", "click_role"):
            pre_url = page.url
            clicked = False
            label = ""
            clicked_href: str | None = None  # populated if click target is a link

            if act == "click_ref":
                raw_ref = str(action.get("ref") or "").strip()
                ref_id = raw_ref if raw_ref.startswith("e") else (f"e{raw_ref}" if raw_ref else "")
                info = current_ref_map.get(ref_id) if ref_id else None
                if info:
                    label = f"{info['role']} \"{info['name'][:60]}\""
                else:
                    label = f"ref={ref_id or '?'}"
                await _progress(
                    "navigation",
                    f"Clicking by ref: {ref_id} ({label})",
                    payload={"step": step, "action": "click_ref", "ref": ref_id, "label": label},
                )
                clicked, click_note, clicked_href = await _click_by_ref(page, ref_id, current_ref_map)
                if not clicked:
                    last_result = (
                        f"click_ref FAILED for ref={ref_id!r}: {click_note}. "
                        "Try click_role with a more specific name, or fall back to "
                        "index-based click using the indexed DOM fallback view."
                    )
                    rejected_notes.append(f"click_ref {ref_id} failed: {click_note[:60]}")
                    prev_dom, prev_fp = current_dom, current_fp
                    continue
            else:  # click_role
                role = (action.get("role") or "").strip().lower()
                name = (action.get("name") or "").strip()
                exact = bool(action.get("exact", False))
                if not role or not name:
                    last_result = "click_role needs both 'role' and 'name'. Try another action."
                    prev_dom, prev_fp = current_dom, current_fp
                    continue
                label = f"{role}:{name[:60]}"
                await _progress(
                    "navigation",
                    f"Clicking by role/name: {role} \"{name[:60]}\"",
                    payload={"step": step, "action": "click_role", "role": role, "name": name[:120]},
                )
                clicked, click_note, clicked_href = await _click_by_role_name(page, role, name, exact=exact)
                if not clicked:
                    last_result = (
                        f"click_role FAILED for role={role} name={name[:40]!r}: "
                        f"{click_note}. Use click_ref (ref is globally unique) "
                        "or provide an exact+distinctive name."
                    )
                    rejected_notes.append(f"click_role {role}/{name[:30]}: {click_note[:40]}")
                    prev_dom, prev_fp = current_dom, current_fp
                    continue

            # ── Shared post-click flow (same as index-based click) ────────────
            nav_stack.append(pre_url)
            await asyncio.sleep(2)
            await _check_new_tabs()
            await asyncio.sleep(2)

            # ── Popunder-hijack fallback (CRITICAL for piracy sites) ──────────
            # Many piracy/aggregator sites attach an onclick handler to links:
            #   <a href="/real/target" onclick="window.open(pop); ...">
            # The popunder fires AND the main page navigation is swallowed —
            # often the main page is even hijacked back to "/" to make the user
            # re-click. If after closing popunders we see one of:
            #   - URL unchanged (click was swallowed entirely)
            #   - URL regressed to a shorter path (hijack to landing)
            # AND we captured the href before clicking, navigate directly via
            # page.goto(href) which bypasses onclick handlers entirely.
            def _looks_like_hijack(pre: str, post: str) -> bool:
                if pre == post:
                    return True  # click was no-op
                try:
                    pre_p = urlparse(pre)
                    post_p = urlparse(post)
                    if pre_p.netloc != post_p.netloc:
                        return False  # cross-domain, not hijack
                    # Regression to landing or ancestor path (e.g. /schedule/x → /)
                    pre_segs = [s for s in pre_p.path.split("/") if s]
                    post_segs = [s for s in post_p.path.split("/") if s]
                    if not post_segs and pre_segs:
                        return True  # hijacked to root
                    return False
                except Exception:
                    return False

            if clicked and clicked_href and _looks_like_hijack(pre_url, page.url):
                try:
                    # Resolve relative hrefs against current origin
                    from urllib.parse import urljoin
                    abs_href = urljoin(pre_url, clicked_href)
                    # Only same-origin gotos are safe (avoid ad hosts)
                    if urlparse(abs_href).netloc == urlparse(pre_url).netloc:
                        logger.info(
                            f"[{case_id}]   click hijacked (url {pre_url[-40:]} → "
                            f"{page.url[-40:]}); goto href fallback: {abs_href[-60:]}"
                        )
                        await _progress(
                            "navigation",
                            f"Click hijacked — navigating via href fallback: {abs_href[-60:]}",
                            level="warn",
                            payload={"href": abs_href, "pre_url": pre_url, "post_url": page.url},
                        )
                        await page.goto(abs_href, wait_until="domcontentloaded", timeout=20000)
                        await asyncio.sleep(1.5)
                        await _check_new_tabs()
                except Exception as _hijack_e:
                    logger.debug(f"[{case_id}] href hijack-fallback failed: {_hijack_e}")
            steps.append({
                "step":     step,
                "action":   act,
                "label":    label,
                "url":      page.url,
                "from_url": pre_url[:120],
                "reason":   reason or f"{act} → {label}",
            })
            if page.url in visited and page.url != pre_url:
                action_attempts[act_key] = 3
                last_result = (
                    f"{act} landed on already-visited {page.url[:60]}; "
                    "marking exhausted, try different target."
                )
                rejected_notes.append(last_result)
                prev_dom, prev_fp = current_dom, current_fp
                continue
            visited.add(page.url)
            await dismiss_overlays(page)
            await activate_player(page)
            await asyncio.sleep(2)
            if stream_check_fn():
                await _progress("stream_signals",
                                f"Stream found after {act} → {label}", "success")
                return {
                    "found": True, "steps": steps,
                    "description": f"Stream captured after {act}: {label}",
                    "backend": "dom_llm", "final_page": page,
                }
            await _wait_for_countdown_if_present(step, page.url)
            if stream_check_fn():
                return {
                    "found": True, "steps": steps,
                    "description": f"Stream after {act}+countdown: {label}",
                    "backend": "dom_llm", "final_page": page,
                }
            last_result = f"{act} → {label}: no stream yet, continue navigating."
            prev_dom, prev_fp = current_dom, current_fp
            continue

        # ── click (index-based — page-agent style) ────────────────────────────
        if act == "click":
            index = action.get("index")
            if index is None:
                last_result = "click action missing 'index' field. Use {\"action\":\"click\",\"index\":N}."
                continue
            index = int(index)

            # Get element text from current DOM for logging / fallback
            el_info = next((e for e in current_dom if e.get("index") == index), None)
            el_text = (el_info.get("text") or "") if el_info else ""
            el_href = (el_info.get("href") or "") if el_info else ""
            pre_url = page.url

            await _progress(
                "navigation",
                f"Clicking element [{index}]: \"{el_text[:60]}\"",
                payload={"step": step, "action": "click", "index": index, "text": el_text[:120]},
            )

            clicked = False
            try:
                # Primary: data-pidx attribute click (JS — exact, no text matching)
                is_bs_fallback = el_info.get("_bs_fallback", False) if el_info else True
                if not is_bs_fallback:
                    res = await page.evaluate(_CLICK_BY_INDEX_JS, index)
                    if res.get("ok"):
                        clicked = True
                    else:
                        logger.debug(f"[{case_id}]   JS click failed: {res.get('error')} — trying Playwright fallback")

                # Fallback: Playwright text match + ghost cursor click
                if not clicked and el_text:
                    nav_stack.append(pre_url)
                    loc = page.get_by_text(el_text, exact=False).first
                    if await loc.is_visible(timeout=2000):
                        clicked = await _ghost_click(page, loc)
                    else:
                        last_result = f"click FAILED: element [{index}] \"{el_text[:40]}\" not found/visible. Try a different index."
                        logger.warning(f"[{case_id}]   click fallback not visible: {el_text[:40]}")
                        rejected_notes.append(f"click [{index}] '{el_text[:40]}' not visible")
                        prev_dom, prev_fp = current_dom, current_fp
                        continue

                if not clicked:
                    last_result = f"click FAILED: element [{index}] could not be located. Try a different index."
                    prev_dom, prev_fp = current_dom, current_fp
                    continue

                nav_stack.append(pre_url)
                await asyncio.sleep(2)
                await _check_new_tabs()
                await asyncio.sleep(2)
                steps.append({
                    "step":     step,
                    "action":   "click",
                    "index":    index,
                    "text":     el_text[:60],
                    "href":     el_href[:120],
                    "url":      page.url,
                    "from_url": pre_url[:120],
                    "reason":   reason or f"Clicked [{index}] as best route to target stream.",
                })
                # If this click just brought us back to a URL we've already visited
                # (A→B→A loop), mark the click as exhausted so it won't repeat.
                if page.url in visited and page.url != pre_url:
                    action_attempts[act_key] = 3
                    last_result = (
                        f"click [{index}] landed on already-visited page {page.url[:60]}; "
                        "marking exhausted, trying next candidate."
                    )
                    rejected_notes.append(last_result)
                    logger.debug(f"[{case_id}]   click [{index}] loop-back detected → exhausted")
                    prev_dom, prev_fp = current_dom, current_fp
                    continue
                visited.add(page.url)
                await dismiss_overlays(page)
                await activate_player(page)
                await asyncio.sleep(2)
                if stream_check_fn():
                    await _progress("stream_signals", f"Stream found after clicking [{index}] \"{el_text[:40]}\"", "success")

                    # ── Sweep remaining player-link buttons from listing page ──────
                    # Piracy sites have Link 1, Link 2, Link 3, Link 4 — each is a
                    # different CDN. Click them all so every stream URL is captured.
                    # Context-level network listener grabs requests from all tabs.
                    # After each click: HTTP-verify the stream is actually live before
                    # marking it as evidence (avoids dead/404 CDN links).
                    if ctx is not None and pre_url != page.url:
                        remaining_links = [
                            item for item in current_dom
                            if item.get("index") != index
                            and _INSTANT_CLICK_RE.match((item.get("text") or "").strip())
                            and action_attempts.get(f"click|{item.get('index')}", 0) == 0
                        ]
                        if remaining_links:
                            listing_pages = [
                                p for p in ctx.pages
                                if p is not page and p.url.split("?")[0] == pre_url.split("?")[0]
                            ]
                            if listing_pages:
                                listing_page = listing_pages[0]
                                _count_fn = stream_count_fn or (lambda: 0)
                                logger.info(f"[{case_id}]   sweeping {len(remaining_links)} remaining link(s) for more stream URLs")
                                await _progress(
                                    "stream_signals",
                                    f"Sweeping {len(remaining_links)} more link(s) for additional CDN stream URLs",
                                    payload={"count": len(remaining_links)},
                                )
                                for rem in remaining_links[:5]:
                                    rem_idx  = rem.get("index")
                                    rem_text = (rem.get("text") or "")[:40]
                                    pre_count = _count_fn()
                                    try:
                                        await _progress(
                                            "stream_signals",
                                            f"Sweeping alternate option [{rem_idx}] \"{rem_text}\"",
                                            payload={"index": rem_idx, "text": rem_text},
                                        )
                                        res = await listing_page.evaluate(_CLICK_BY_INDEX_JS, rem_idx)
                                        if not res.get("ok"):
                                            continue
                                        await asyncio.sleep(1)
                                        try:
                                            wait_secs = await _detect_countdown_wait(listing_page)
                                        except Exception:
                                            wait_secs = 0
                                        poll_seconds = max(12, min(35, wait_secs + 5 if wait_secs else 20))
                                        # Poll until stream shows up or countdown/player delay expires
                                        for tick in range(poll_seconds):
                                            await asyncio.sleep(1)
                                            try:
                                                await _check_new_tabs()
                                            except Exception:
                                                pass
                                            if _count_fn() > pre_count:
                                                logger.info(f"[{case_id}]   [{rem_idx}] '{rem_text}' → stream detected after {tick+1}s")
                                                break
                                        else:
                                            logger.info(f"[{case_id}]   [{rem_idx}] '{rem_text}' → no stream in {poll_seconds}s (dead/slow link)")
                                    except Exception as se:
                                        logger.debug(f"[{case_id}]   sweep [{rem_idx}] failed: {se}")

                    return {"found": True, "steps": steps,
                            "description": f"Stream after click [{index}] '{el_text}'", "backend": "dom_llm", "final_page": page}
                if page.url != pre_url:
                    last_result = f"Navigated to {page.url[:60]} — no stream yet, keep exploring."
                else:
                    last_result = f"Clicked [{index}] \"{el_text[:40]}\" but stayed on same page. Try a different index."
                    rejected_notes.append(f"click [{index}] '{el_text[:40]}' — no page change")

            except Exception as e:
                last_result = f"click FAILED [{index}] \"{el_text[:40]}\": {e}. Try a different index."
                logger.warning(f"[{case_id}]   click [{index}] error: {e}")
                rejected_notes.append(f"click [{index}] exception: {e}")
                await _progress("navigation", last_result, "warn", payload={"step": step, "action": "click"})
            prev_dom, prev_fp = current_dom, current_fp
            continue

        # ── navigate (direct URL — only when URL not in indexed list) ─────────
        if act in ("navigate", "click_href"):   # accept legacy click_href too
            href = action.get("href", "").strip()
            if not href:
                last_result = "navigate action missing 'href' field"
                continue
            if href in visited:
                last_result = f"Already visited {href[:60]}. Choose a URL not yet visited."
                continue
            visited.add(href)
            nav_stack.append(page.url)
            try:
                await _progress("navigation", f"Navigating to: {href[:80]}", payload={"step": step, "action": "navigate", "href": href[:160]})
                await page.goto(href, wait_until="domcontentloaded", timeout=15_000)
                await asyncio.sleep(2)
                # Save the page we intentionally navigated to BEFORE _check_new_tabs()
                # may reassign `page` to a popup/aggregator tab (e.g. /vip-live-now).
                # We want multi-server sweep to run on the match-specific page, not the popup.
                intended_page = page
                await _check_new_tabs()
                await asyncio.sleep(2)
                steps.append({
                    "step":   step,
                    "action": "navigate",
                    "url":    page.url,
                    "href":   href[:160],
                    "reason": reason or "Navigated to URL not in current element list.",
                })
                await dismiss_overlays(page)
                await activate_player(page)
                await asyncio.sleep(2)
                if stream_check_fn():
                    await _progress("stream_signals", f"Stream found after navigating to {href[:60]}", "success")
                    return {"found": True, "steps": steps,
                            "description": f"Stream after navigate → {href}", "backend": "dom_llm", "final_page": intended_page}
                last_result = f"Navigated to {page.url[:60]} — no stream yet. Continue exploring."
            except Exception as e:
                last_result = f"navigate FAILED {href[:50]}: {e}. Try a different URL."
                logger.warning(f"[{case_id}]   navigate failed: {e}")
                rejected_notes.append(f"navigate failed '{href[:60]}': {e}")
                await _progress("navigation", last_result, "warn", payload={"step": step, "action": "navigate"})
            prev_dom, prev_fp = current_dom, current_fp
            continue

        rejected_notes.append(f"Unknown action '{act}' ignored — use click/navigate/scroll_down/go_back/player_found/give_up.")
        prev_dom, prev_fp = current_dom, current_fp

    found = stream_check_fn()
    return {
        "found":       found,
        "steps":       steps,
        "description": f"{'Stream detected' if found else 'No stream found'} after {len(steps)} steps",
        "backend":     "dom_llm",
        "final_page":  page,
    }
