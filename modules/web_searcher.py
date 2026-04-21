"""
LLM-powered web search for event context.
- Gemini models use live Google Search grounding (real-time data).
- Falls back to DuckDuckGo text search if LLM search fails.
"""

import logging
import re
from datetime import datetime, timedelta
from typing import Awaitable, Callable, Any

import litellm
from duckduckgo_search import DDGS

logger = logging.getLogger(__name__)


def _classify_api_issue(error: Exception | str, model: str) -> dict[str, Any] | None:
    """Classify LLM/provider failures that should be surfaced to the user UI."""
    s = str(error or "")
    low = s.lower()
    issue_type = None
    if any(k in low for k in ("quota", "resource_exhausted", "rate limit", "rate_limit", "429", "limit: 0")):
        issue_type = "rate_limit"
    elif any(k in low for k in ("unavailable", "503", "high demand", "service unavailable", "overloaded")):
        issue_type = "service_unavailable"
    elif any(k in low for k in ("timeout", "timed out", "deadline exceeded")):
        issue_type = "timeout"
    elif any(k in low for k in ("401", "403", "unauthorized", "forbidden", "invalid api key", "authentication")):
        issue_type = "auth"
    elif any(k in low for k in ("connection", "network", "dns", "temporarily unavailable", "transport")):
        issue_type = "network"
    elif any(k in low for k in ("provider", "badrequest", "invalid request", "invalid_argument")):
        issue_type = "provider"
    if not issue_type:
        return None
    msg = (
        f"LLM API issue during research ({issue_type}) for model '{model}'. "
        f"Error: {s[:220]}"
    )
    return {
        "type": issue_type,
        "model": model,
        "message": msg,
        "raw_error": s,
        "is_rate_limit": issue_type == "rate_limit",
    }


def _extract_year(event: str) -> str:
    m = re.search(r"\b(20\d{2})\b", event or "")
    return m.group(1) if m else ""


def _today_context() -> dict[str, str]:
    now = datetime.now().astimezone()
    today = now.date()
    yesterday = today - timedelta(days=1)
    tomorrow = today + timedelta(days=1)
    return {
        "now_iso": now.isoformat(timespec="seconds"),
        "today": today.isoformat(),
        "yesterday": yesterday.isoformat(),
        "tomorrow": tomorrow.isoformat(),
    }


def _split_competitors(teams: str) -> list[str]:
    parts = re.split(r"\b(?:vs|v|versus|at)\b|[-/|]", teams or "", flags=re.IGNORECASE)
    return [p.strip() for p in parts if p and p.strip()]


def _initialism(text: str) -> str:
    words = re.findall(r"[A-Za-z0-9]+", text or "")
    if len(words) < 2:
        return ""
    return "".join(w[0] for w in words if w).lower()


def _capitalized_phrases(text: str) -> list[str]:
    phrases = re.findall(r"\b(?:[A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,4})\b", text or "")
    out: list[str] = []
    seen: set[str] = set()
    for p in phrases:
        low = p.lower().strip()
        if low not in seen:
            seen.add(low)
            out.append(low)
    return out


def _derive_aliases(teams: str, web_context: str) -> list[str]:
    """
    Generic alias expansion:
    - keeps original competitor names
    - derives acronyms from multi-word names
    - resolves short acronyms like RCB/DC against capitalized phrases present in web_context
    - keeps meaningful component words for fuzzy matching
    """
    aliases: list[str] = []
    seen: set[str] = set()
    phrases = _capitalized_phrases(web_context)
    for side in _split_competitors(teams):
        low_side = side.lower().strip()
        if not low_side:
            continue
        if low_side not in seen:
            seen.add(low_side)
            aliases.append(low_side)

        words = re.findall(r"[A-Za-z0-9]+", side)
        if len(words) >= 2:
            init = _initialism(side)
            if init and init not in seen:
                seen.add(init)
                aliases.append(init)
        elif len(words) == 1 and len(words[0]) <= 5:
            short = words[0].lower()
            # Match acronyms against nearby capitalized phrases from web research.
            for phrase in phrases:
                if _initialism(phrase) == short and phrase not in seen:
                    seen.add(phrase)
                    aliases.append(phrase)

        for w in words:
            low = w.lower()
            if len(low) >= 4 and low not in seen:
                seen.add(low)
                aliases.append(low)

    return aliases


def extract_context_keywords(web_context: str, sport: str = "", event: str = "", teams: str = "") -> list[str]:
    """
    Pull navigation/verification-friendly clue keywords out of research text.
    These are not treated as hard facts; they are similarity hints that help us
    notice pages mentioning related terms instead of ignoring them.
    """
    alias_bits = _derive_aliases(teams or "", web_context or "")
    seed = " ".join([sport, event, teams, " ".join(alias_bits), web_context or ""])
    raw_tokens = re.findall(r"[A-Za-z0-9+]{2,}", seed)
    stop = {
        "the", "and", "for", "with", "that", "this", "from", "into", "will", "have",
        "been", "are", "was", "were", "not", "but", "you", "your", "their", "they",
        "today", "tomorrow", "yesterday", "match", "stage", "group", "season", "live",
        "watch", "official", "stream", "streaming", "rights", "holder", "company",
        "sports", "sport", "team", "teams", "event", "venue", "date", "time",
        "high", "medium", "low", "facts", "confirmed", "inferred", "signals",
    }
    strong_keep = {
        "media", "video", "player", "broadcast", "channel", "sports",
    }
    out: list[str] = []
    seen: set[str] = set()
    for tok in raw_tokens:
        low = tok.lower()
        if low in seen:
            continue
        seen.add(low)
        if low in stop:
            continue
        if low in strong_keep or len(low) >= 4:
            out.append(low)
        if len(out) >= 40:
            break
    # Add multi-word aliases too, not just tokenized parts
    for alias in alias_bits:
        low = alias.lower().strip()
        if low and low not in seen:
            out.append(low)
            seen.add(low)
        if len(out) >= 50:
            break
    return out

_SEARCH_PROMPT = """\
You are a content intelligence analyst for an antipiracy enforcement team.

Research and provide CURRENT, ACCURATE information about this specific target content.
You MUST reason relative to the current local date/time below.

Content Type : {content_type}
Category     : {sport}
Title / Name : {event}
Identifiers  : {teams}
Current local datetime : {now_iso}
Today : {today}  |  Yesterday : {yesterday}  |  Tomorrow : {tomorrow}

First determine which scenario applies:
1. LIVE_NOW — streaming/airing right now
2. RECENTLY_COMPLETED — aired/released recently (yesterday or earlier today)
3. UPCOMING — scheduled for future
4. RELEASED — already available (movie, album, episode already out)
5. UNCLEAR

Then return a structured fact sheet:

0. TARGET STATUS
   - Status: LIVE_NOW / RECENTLY_COMPLETED / UPCOMING / RELEASED / UNCLEAR
   - Brief explanation with concrete dates

1. TIMING / AVAILABILITY
   - Release date, broadcast date, or live schedule (with timezone)
   - Platform / venue / theatrical release info
   - Season / episode / format details if applicable

2. CONTENT CONTEXT
   - For sports: tournament, stage, round, format
   - For movies/TV: genre, director, cast, season/episode, studio
   - For music: album, artist, label, release context
   - For events: organizer, venue, performers, occasion

3. OFFICIAL DISTRIBUTION RIGHTS
   - Licensed TV broadcaster(s) (e.g. Star Sports, Sony LIV, HBO, Netflix)
   - Official streaming platform(s) (e.g. Hotstar, Prime Video, JioStar, Apple TV+)
   - Theatrical/physical distributor if applicable
   - Countries each license covers
   - Rights holder legal entity name

4. IDENTIFIERS FOR VISUAL VERIFICATION
   - On-screen watermarks, logos, or channel bugs visible in authorized streams
   - Official broadcast visual style (colors, lower-thirds, presentation)
   - For sports: team jersey colors, scoreboard style, stadium
   - For movies/TV: title card, production logo, cast faces
   - For music: artist appearance, concert stage, album art on screen

5. TRUST STRUCTURE
   - CONFIRMED FACTS: source-backed information
   - INFERRED / WEAK SIGNALS: uncertain, approximate, or assumed
   - FIELD CONFIDENCE: date_time/availability/broadcaster/identifiers/visual_clues: HIGH/MEDIUM/LOW

Rules:
- Use concrete dates whenever possible
- Label generic filler clearly as fallback
- Do NOT invent facts — if unknown, say so
- Be factual and specific — used by AI agents to:
  a) Navigate to the correct pirated stream on a piracy site
  b) Verify screenshots confirm the content matches the target
  c) Confirm stream is unauthorized (not from official broadcaster/CDN)
"""


async def llm_search_event_context(
    sport: str,
    event: str,
    teams: str,
    model: str,
    api_key: str | None = None,
    base_url: str | None = None,
    content_type: str = "sports",
    issue_cb: Callable[[dict[str, Any]], Awaitable[str | None]] | None = None,
) -> str:
    """
    Research the match using LLM with Google Search grounding.
    Gemini models get real-time data; others use training knowledge.
    Always falls back to DuckDuckGo on error.
    """
    prompt = _SEARCH_PROMPT.format(
        content_type=content_type, sport=sport, event=event, teams=teams, **_today_context()
    )

    from .llm_client import _safe_temperature
    from .llm_capabilities import detect, apply_grounding, recommended_grounded_models

    caps = detect(model)
    kwargs: dict = dict(
        model=model,
        messages=[{"role": "user", "content": prompt}],
        temperature=_safe_temperature(model, 0.1),
    )
    if api_key:
        kwargs["api_key"] = api_key
    if base_url:
        kwargs["base_url"] = base_url

    # Attach provider-specific grounding payload when capable.
    # Handles: Gemini (googleSearch), Groq Compound/Mini (server-side auto),
    #          Perplexity Sonar (auto), OpenAI gpt-4o-search-preview, Claude 3.5+.
    if caps.grounded_search:
        apply_grounding(kwargs, caps)
        logger.info(
            f"[web_search] grounded backend: {caps.grounded_backend} "
            f"(model={model})"
        )
    else:
        logger.warning(
            f"[web_search] ⚠ Model '{model}' is NOT capable of live web search. "
            f"Reason: {caps.reasons.get('grounded_search','unknown')}. "
            f"Research will use training knowledge (may be stale) and then "
            f"DuckDuckGo snippets as fallback. "
            f"For live grounding, set RESEARCH_LLM_MODEL to one of: "
            + ", ".join(recommended_grounded_models())
        )

    try:
        resp = await litellm.acompletion(**kwargs)
        result = (resp.choices[0].message.content or "").strip()
        logger.info(f"[web_search] LLM research complete — {len(result)} chars")
        if result:
            return result
    except Exception as e:
        err_str = str(e).lower()
        issue = _classify_api_issue(e, model=model)
        if issue:
            user_choice: str | None = None
            if issue_cb:
                try:
                    user_choice = await issue_cb(issue)
                except Exception as cb_e:
                    logger.debug(f"[web_search] issue callback failed: {cb_e}")
            if user_choice == "stop_run":
                raise _ApiIssueStopRequested(issue["message"])
        if any(k in err_str for k in ("quota", "resource_exhausted", "429", "rate_limit", "rate limit")):
            logger.warning(f"[web_search] LLM rate limit — falling back to DuckDuckGo: {e}")
            if not issue_cb:
                raise _RateLimitError(str(e))
        # If the provider rejected our tools payload (e.g. wrong shape), retry
        # once without tools before dropping to DDG — keeps user's model choice.
        if caps.grounded_search and ("tools" in err_str or "invalid" in err_str):
            logger.warning(
                f"[web_search] grounding payload rejected by provider "
                f"({caps.grounded_backend}): {e}. Retrying WITHOUT tools."
            )
            retry_kwargs = {k: v for k, v in kwargs.items() if k != "tools"}
            try:
                resp = await litellm.acompletion(**retry_kwargs)
                result = (resp.choices[0].message.content or "").strip()
                if result:
                    logger.info(f"[web_search] ungrounded retry succeeded — {len(result)} chars")
                    return result
            except Exception as e2:
                logger.warning(f"[web_search] ungrounded retry also failed: {e2}")
        logger.warning(f"[web_search] LLM search failed ({e}), falling back to DuckDuckGo")

    return await _ddg_fallback_async(sport, event, teams)


class _RateLimitError(Exception):
    """Raised when LLM quota is exhausted during web research."""


class _ApiIssueStopRequested(Exception):
    """Raised when UI decision requests stopping the run on API issues."""


async def _ddg_fallback_async(sport: str, event: str, teams: str) -> str:
    """DuckDuckGo fallback — non-blocking wrapper."""
    import asyncio
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, _ddg_fallback, sport, event, teams)


def _ddg_fallback(sport: str, event: str, teams: str, content_type: str = "sports") -> str:
    """DuckDuckGo text search fallback."""
    year = _extract_year(event)
    event_ref = f"{event} {year}".strip() if year and year not in event else event
    tctx = _today_context()
    today = tctx["today"]
    yesterday = tctx["yesterday"]
    tomorrow = tctx["tomorrow"]
    queries = [
        f"{teams} {event_ref} {sport} live streaming watch online today {today}",
        f"{teams} {event_ref} {sport} release date schedule {yesterday} {tomorrow}",
        f"{event_ref} {sport} {teams} where to watch online official platform",
        f"{event_ref} {sport} official broadcaster streaming rights holder {teams}",
        f"{event_ref} piracy unauthorized stream site blocked",
    ]
    sections: dict[str, list[str]] = {
        "Match Status": [],
        "Schedule": [],
        "Recent/Live": [],
        "Broadcast": [],
        "Coverage": [],
    }
    seen_titles: set[str] = set()
    try:
        with DDGS() as ddgs:
            for idx, q in enumerate(queries):
                if idx == 0:
                    bucket = "Match Status"
                elif idx == 1:
                    bucket = "Recent/Live"
                elif idx == 2:
                    bucket = "Schedule"
                elif idx in (3, 4):
                    bucket = "Broadcast"
                else:
                    bucket = "Coverage"
                for r in ddgs.text(q, max_results=5):
                    title = (r.get("title", "") or "").strip()
                    body = (r.get("body", "") or "").strip()
                    if not title or title.lower() in seen_titles:
                        continue
                    seen_titles.add(title.lower())
                    snippet = f"• {title}: {body[:260]}"
                    if snippet not in sections[bucket]:
                        sections[bucket].append(snippet)
        total = sum(len(v) for v in sections.values())
        logger.info(f"[web_search] DuckDuckGo returned {total} results")
    except Exception as e:
        logger.warning(f"[web_search] DuckDuckGo also failed: {e}")
        return (
            f"Web research unavailable.\n"
            f"Sport: {sport} | Event: {event} | Teams: {teams}\n"
            f"Proceed with available context."
        )
    lines = []
    lines.append(
        f"MATCH STATUS\n"
        f"Current date basis: today={today}, yesterday={yesterday}, tomorrow={tomorrow}"
    )
    for section in ("Match Status", "Recent/Live", "Schedule", "Broadcast", "Coverage"):
        if sections[section]:
            lines.append(f"{section}")
            lines.extend(sections[section][:4])
    lines.append("CONFIRMED FACTS")
    lines.append("• Search snippets above are raw web-result summaries and may include mixed confidence.")
    lines.append("INFERRED / WEAK SIGNALS")
    lines.append("• Exact captains, player form, ratings, and future-match specifics should be treated as weak unless corroborated by strong current sources.")
    lines.append("FIELD CONFIDENCE")
    lines.append("• date_time: MEDIUM")
    lines.append("• venue: MEDIUM")
    lines.append("• broadcaster: MEDIUM")
    lines.append("• teams: HIGH")
    lines.append("• captains: LOW")
    lines.append("• players: LOW")
    lines.append("• recent_form: LOW")
    lines.append("• visual_clues: LOW")
    return "\n".join(lines) if lines else f"{sport} {event} {teams}"
