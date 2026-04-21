"""
LLM-guided browser navigation agent.

Takes screenshots at each step, sends full conversation history + current screenshot
to the LLM, executes the returned action, repeats until stream found or max steps.

Strategy:
  Phase 1 — Primary navigation (navigate to player page)
  Phase 2 — If no stream found, link sweep (try every live/watch/match link)
  Phase 3 — Return result with reason
"""

import asyncio
import json
import logging
import os
import re
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin

from playwright.async_api import Page

from modules.llm_client import LLMClient

logger = logging.getLogger(__name__)

MAX_STEPS = 30          # per navigation run
LINK_SWEEP_LIMIT = 8    # max extra pages tried during link sweep

_SYSTEM_PROMPT = """\
You are an expert antipiracy investigator navigating a suspected piracy website.
Your ONLY goal: reach the actual player for the target content.

At each step you receive a screenshot. Respond ONLY with a single JSON object.

Available actions:
{"action": "click",        "selector": "CSS_SELECTOR", "reason": "..."}
{"action": "click_text",   "text": "VISIBLE_TEXT",      "reason": "..."}
{"action": "navigate",     "url": "FULL_URL",            "reason": "..."}
{"action": "scroll",       "direction": "down",          "reason": "..."}
{"action": "wait",         "seconds": 2,                 "reason": "..."}
{"action": "stream_found", "description": "what you see playing"}
{"action": "give_up",      "reason": "why stream cannot be reached"}

Rules (follow strictly):
- PRIORITY: Find the relevant listing and navigate to the SPECIFIC TARGET CONTENT
- DO NOT call stream_found just because the homepage has a video or autoplay content
- The homepage player is NOT the target — you must find the SPECIFIC TARGET page
- Dismiss popups, cookie banners, age gates, overlays FIRST before anything else
- Look for the target teams in live/match listings and click that EXACT row
- Click Watch Live, Watch Now, Live, or the match title link
- If a click opens a new tab or redirects, follow it
- Try DIFFERENT elements if the same approach fails twice
- Navigate to /live or /matches section if homepage has no match list
- Only call stream_found when you are on the SPECIFIC TARGET player page
- If stream URLs are visible in the page or network for the TARGET content, confirm stream_found
- You have {max_steps} steps — use them ALL before giving up\
"""


async def llm_guided_navigate(
    page: Page,
    llm: LLMClient,
    target_info: dict,
    screenshots_dir: str = "screenshots",
    case_id: str = "nav",
    max_steps: int = MAX_STEPS,
) -> dict:
    """
    Phase 1 — LLM screenshot navigation.
    Returns: {"found": bool, "steps": list, "description": str}
    """
    os.makedirs(screenshots_dir, exist_ok=True)

    context_block = (
        f"Category: {target_info.get('sport', '?')}\n"
        f"Event: {target_info.get('event', '?')}\n"
        f"Entities / participants: {target_info.get('teams', '?')}\n"
        f"Rights holder: {target_info.get('rights_holder', '?')}\n"
        f"Background:\n{target_info.get('web_context', '')[:600]}"
    )

    system_msg = _SYSTEM_PROMPT.replace("{max_steps}", str(max_steps))
    history: list[dict] = []
    steps:   list[dict] = []
    raw = ""

    for step in range(max_steps):
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        shot_path = os.path.join(screenshots_dir, f"{case_id}_nav_{step+1:02d}_{ts}.png")
        try:
            await page.screenshot(path=shot_path, full_page=False, type="png")
        except Exception:
            shot_path = None

        user_text = (
            f"Step {step+1}/{max_steps} — URL: {page.url}\n\n"
            f"Target:\n{context_block}\n\n"
            f"What is the next action to reach the live stream player?"
        )
        history.append({"role": "user", "content": user_text})
        messages = [{"role": "system", "content": system_msg}] + history

        try:
            raw = await llm.complete(messages=messages, image_path=shot_path)
            clean = re.sub(r"^```(?:json)?\s*|\s*```$", "", raw.strip(), flags=re.MULTILINE).strip()
            action = json.loads(clean)
        except Exception as e:
            err_str = str(e)
            # Quota exhausted (Gemini free-tier daily limit, etc.) — stop immediately
            if any(kw in err_str.lower() for kw in (
                "quota exceeded", "resource_exhausted", "limit: 0",
                "daily limit", "per day", "generativelanguage",
            )) or ("429" in err_str and "limit" in err_str.lower()):
                logger.warning(
                    f"[{case_id}] API quota exhausted at step {step+1} — stopping navigation. "
                    f"Switch model or wait 24h. Error: {err_str[:300]}"
                )
                steps.append({"step": step+1, "action": "rate_limit_exhausted", "detail": err_str[:300]})
                return {
                    "found": False,
                    "steps": steps,
                    "description": (
                        f"API quota exhausted at step {step+1}. "
                        "Switch to a different LLM model or wait 24h for quota reset."
                    ),
                }
            # Transient 429 with retry_after — wait briefly and retry the step
            if "429" in err_str:
                m = re.search(r'retry.{0,10}after[:\s]+(\d+)', err_str, re.IGNORECASE)
                retry_secs = int(m.group(1)) if m else 30
                retry_secs = min(retry_secs, 60)
                logger.warning(f"[{case_id}] Transient rate limit at step {step+1}, waiting {retry_secs}s…")
                await asyncio.sleep(retry_secs)
                steps.append({"step": step+1, "action": "rate_limit_wait", "detail": f"waited {retry_secs}s"})
                continue
            logger.warning(f"[{case_id}] Step {step+1} parse error: {e} | raw={raw[:200]}")
            history.append({"role": "assistant", "content": raw or ""})
            history.append({"role": "user", "content": f"Invalid JSON. Error: {e}. Reply ONLY with a JSON object."})
            steps.append({"step": step+1, "action": "parse_error", "detail": str(e)})
            continue

        history.append({"role": "assistant", "content": raw})
        steps.append({"step": step+1, "screenshot": shot_path, **action})
        logger.info(f"[{case_id}] Step {step+1}/{max_steps}: {action.get('action')} — {action.get('reason', action.get('description', ''))[:80]}")

        act = action.get("action")

        if act == "stream_found":
            return {"found": True, "steps": steps, "description": action.get("description", "")}

        if act == "give_up":
            return {"found": False, "steps": steps, "description": action.get("reason", "gave up")}

        # ── Execute action ──
        try:
            if act == "click":
                await page.locator(action["selector"]).first.click(timeout=7000)
                await asyncio.sleep(2)

            elif act == "click_text":
                await page.get_by_text(action["text"], exact=False).first.click(timeout=7000)
                await asyncio.sleep(2)

            elif act == "navigate":
                target_url = action.get("url", "")
                if target_url:
                    await page.goto(target_url, wait_until="domcontentloaded", timeout=20_000)
                    await asyncio.sleep(2)

            elif act == "scroll":
                dy = 800 if action.get("direction", "down") == "down" else -800
                await page.evaluate(f"window.scrollBy(0, {dy})")
                await asyncio.sleep(0.8)

            elif act == "wait":
                secs = min(int(action.get("seconds", 2)), 8)
                await asyncio.sleep(secs)

        except Exception as e:
            logger.warning(f"[{case_id}] Action '{act}' failed: {e}")
            history.append({"role": "user", "content": f"That action failed ({e}). Try a different approach."})

        await asyncio.sleep(1)

    return {
        "found": False,
        "steps": steps,
        "description": f"Reached max {max_steps} navigation steps without finding stream",
    }


async def trigger_activation_clicks(page: Page):
    """
    Actively look for and click elements that commonly hide streams or trigger Blob creation.
    Plays 'Server 1', 'HD', 'Play', 'Watch Channel' buttons.
    """
    selectors = [
        "button:has-text('play')", "a:has-text('play')",
        "button:has-text('watch')", "a:has-text('watch')",
        "button:has-text('server')", "a:has-text('server')",
        "button:has-text('stream')", "a:has-text('stream')",
        "button:has-text('hd')", "a:has-text('hd')",
        ".play-btn", ".btn-play", "#play-now", "div[class*='play']"
    ]
    
    try:
        for selector in selectors:
            elements = await page.locator(selector).all()
            for el in elements[:3]:  # Top 3 per selector
                if await el.is_visible():
                    try:
                        await el.click(timeout=3000)
                        await asyncio.sleep(1)
                    except Exception:
                        pass
    except Exception as e:
        logger.debug(f"[activation] Error during force clicks: {e}")


async def link_sweep_navigate(
    page: Page,
    base_domain: str,
    seen_stream_callback,   # callable() -> bool  — returns True if streams seen
    max_pages: int = LINK_SWEEP_LIMIT,
    depth: int = 1,
    visited_urls: set[str] = None
) -> list[str]:
    """
    Phase 2 — Active Deep Sweep.
    Recursively (up to depth 2) visits links and triggers auto-clicks to unearth streams.
    """
    if visited_urls is None:
        visited_urls = set()
        visited_urls.add(page.url)

    visited_this_call: list[str] = []

    if len(visited_urls) >= max_pages or depth > 2:
        return visited_this_call

    keywords = ["live", "watch", "match", "stream", "play", "fixture", "event", "video", "media", "server", "hd"]

    try:
        links = await page.evaluate("""() => {
            return Array.from(document.querySelectorAll('a[href]'))
                .map(a => ({ href: a.href, text: (a.innerText || a.textContent || '').trim().toLowerCase() }))
                .filter(l => l.href && l.href.startsWith('http') && l.href.length < 300)
                .slice(0, 80);
        }""")
    except Exception:
        return visited_this_call

    # Score links by relevance
    def score(l: dict) -> int:
        t = l["text"] + " " + l["href"].lower()
        return sum(3 if kw in l["href"].lower() else 1 for kw in keywords if kw in t)

    ranked = sorted(links, key=score, reverse=True)

    # Pick top 5 at each level to branch out
    for link in ranked[:5]:
        if len(visited_urls) >= max_pages:
            break
            
        if seen_stream_callback():
            logger.info(f"[link_sweep] Stream detected at depth {depth} — stopping sweep early")
            break

        href = link["href"]
        if href in visited_urls:
            continue

        parsed = urlparse(href)
        base_netloc = urlparse(base_domain).netloc or base_domain  # fallback if bare domain passed
        if parsed.netloc and parsed.netloc != base_netloc:
            continue  # stay on same domain

        try:
            logger.info(f"[link_sweep] d={depth} Visiting: {href[:80]}")
            await page.goto(href, wait_until="domcontentloaded", timeout=15_000)
            visited_urls.add(href)
            visited_this_call.append(href)
            
            # Active interaction - force triggers to activate lazy players
            await trigger_activation_clicks(page)
            await asyncio.sleep(3)  # wait for stream requests to fire
            
            if seen_stream_callback():
                logger.info(f"[link_sweep] Stream detected after activation — stopping sweep early")
                break
                
            if depth == 1:
                child_visits = await link_sweep_navigate(
                    page, base_domain, seen_stream_callback, max_pages, depth=2, visited_urls=visited_urls
                )
                visited_this_call.extend(child_visits)

        except Exception as e:
            logger.warning(f"[link_sweep] Failed {href[:60]}: {e}")

    return visited_this_call
