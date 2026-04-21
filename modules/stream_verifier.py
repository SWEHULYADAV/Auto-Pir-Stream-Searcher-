"""
LLM vision-based stream content verifier.

Single-verifier mode — the judge-LLM second-opinion layer was removed for the
Groq-only / free-tier setup. A positive YES/PARTIAL from the primary verifier
is authoritative. Streams with weak evidence land in review_required_stream_urls.

verify_stream_content() — vision verification
verify_all_streams()    — play → screenshot → verify → alert
"""

import asyncio
import json
import logging
import os
import re
from datetime import datetime, timezone
from typing import Awaitable, Callable, Any

from playwright.async_api import BrowserContext

from modules.llm_client import LLMClient
from modules.models import ObservedNetworkRequest, StreamVerificationResult
from modules.stream_player import play_and_screenshot_stream
from modules.web_searcher import _classify_api_issue

logger = logging.getLogger(__name__)


def _parse_verdict_json(raw: str) -> dict | None:
    """
    Robustly extract a verdict JSON object from vision-LLM output.

    Handles every failure mode we've seen in production:
      1. Clean JSON:                `{"matches_target": "YES"}`
      2. Markdown-fenced:           ` ```json\n{...}\n``` `
      3. List-wrapped (Groq bug):   `[{"matches_target": "YES"}]`
      4. Prose-wrapped:             `Here is my analysis: {"matches_target":...}. Hope this helps.`
      5. Nested braces in strings:  `{"desc": "score is {1-0}", "matches": "YES"}`
      6. Array of per-image dicts:  `[{"image":1,"matches":"YES"},{"image":2,...}]`
         → merges into single dict, preferring first non-null values.

    Returns parsed dict on success, None on total failure. Never raises.

    This replaces the brittle `json.loads(strip_fences(raw))` path which crashed
    with `'list' object has no attribute 'get'` whenever Groq/Gemini wrapped
    the response in an array.
    """
    if not raw:
        return None
    txt = raw.strip()
    # Strip markdown code fences
    cleaned = re.sub(r"^```(?:json)?\s*|\s*```$", "", txt, flags=re.MULTILINE).strip()

    def _maybe_unwrap_list(obj):
        """If obj is a list of dicts, merge into single dict (first wins)."""
        if isinstance(obj, list):
            if not obj:
                return None
            if all(isinstance(x, dict) for x in obj):
                merged: dict = {}
                for d in obj:
                    for k, v in d.items():
                        if k not in merged or merged[k] in (None, "", "CANNOT_DETERMINE"):
                            merged[k] = v
                return merged
            return None
        return obj if isinstance(obj, dict) else None

    # Fast path: direct parse
    try:
        result = _maybe_unwrap_list(json.loads(cleaned))
        if isinstance(result, dict):
            return result
    except Exception:
        pass

    # Slow path: find first balanced JSON object OR array in prose
    for opener, closer in (("{", "}"), ("[", "]")):
        start = cleaned.find(opener)
        while start != -1:
            depth = 0
            in_str = False
            escape = False
            for i in range(start, len(cleaned)):
                ch = cleaned[i]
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
                if ch == opener:
                    depth += 1
                elif ch == closer:
                    depth -= 1
                    if depth == 0:
                        candidate = cleaned[start:i + 1]
                        try:
                            result = _maybe_unwrap_list(json.loads(candidate))
                            if isinstance(result, dict):
                                return result
                        except Exception:
                            pass
                        break
            start = cleaned.find(opener, start + 1)

    return None


# ── Primary verification prompt ───────────────────────────────────────────────
_VERIFY_PROMPT = """\
You are a content verification expert for an antipiracy evidence system.

You are shown {image_count} screenshots of a stream/video playing on a suspected piracy website.
These screenshots are captured at different timestamps from the SAME candidate stream.

Target content we are looking for:
- Content Type: {content_type}
- Category: {sport}
- Title / Name: {event}
- Identifiers: {teams}
- Rights holder: {rights_holder}

IMPORTANT CONTEXT FOR ACCURATE ANALYSIS:
- A BLACK SCREEN or BUFFERING SPINNER means the stream IS loading — NOT a negative signal.
- For SPORTS: look for scoreboard, team jerseys, stadium, commentary graphics, broadcast watermark.
- For MOVIES/TV: look for title card, cast faces, production logo, subtitle/caption, episode info.
- For MUSIC: look for artist on stage, album art, concert visuals, music video content.
- For EVENTS: look for stage, presenters, event branding, award show graphics.
- Official broadcast watermarks (Star Sports, JioStar, Netflix, Prime Video, etc.) are key evidence.
- PARTIAL match = content type/category is clearly visible but exact title/identifiers unclear.
- If multiple screenshots show same content, trust the clearest frame.
- Do NOT answer NO just because the screen is dark or buffering.

Analyze ALL screenshots and answer:
1. Is a video/stream visible and playing? (black/buffering = loading = yes)
2. What content appears to be playing? Describe what you see in detail.
3. Does this match the target? Answer YES / PARTIAL / NO / CANNOT_DETERMINE
4. Confidence: HIGH / MEDIUM / LOW
5. Key visual evidence used.
6. If NOT matching, what does it appear to be instead?

Respond in this exact JSON format:
{{
  "stream_visible": true/false,
  "content_description": "detailed description of what is visible",
  "matches_target": "YES/PARTIAL/NO/CANNOT_DETERMINE",
  "confidence": "HIGH/MEDIUM/LOW",
  "visual_evidence": "specific visual elements that confirmed your answer",
  "notes": "any other relevant observations"
}}"""

async def verify_stream_content(
    screenshot_paths: list[str],
    llm: LLMClient,
    sport: str,
    event: str,
    teams: str,
    rights_holder: str,
    content_type: str = "sports",
) -> dict:
    """Primary LLM verification. Returns result dict."""
    prompt = _VERIFY_PROMPT.format(
        image_count=len(screenshot_paths),
        content_type=content_type, sport=sport, event=event,
        teams=teams, rights_holder=rights_holder,
    )
    try:
        raw = await llm.vision_many(screenshot_paths, prompt)
        result = _parse_verdict_json(raw)
        if result is None:
            raise ValueError("could not parse JSON from LLM output")
        logger.info(f"Primary: matches={result.get('matches_target')} conf={result.get('confidence')}")
        return result
    except Exception as e:
        logger.error(f"Stream verification failed: {e}")
        return {
            "stream_visible": None, "content_description": "Verification failed",
            "matches_target": "CANNOT_DETERMINE", "confidence": "LOW",
            "visual_evidence": "", "notes": str(e),
        }


async def verify_all_streams(
    streams: list[ObservedNetworkRequest],
    blob_streams: list[dict],
    context: BrowserContext,
    llm: LLMClient,
    target_info: dict,
    screenshots_dir: str,
    case_id: str,
    max_streams: int = 8,
    on_match_found=None,
    on_api_issue: Callable[[dict[str, Any], str], Awaitable[str]] | None = None,
) -> list[StreamVerificationResult]:
    """
    For each stream URL: play → screenshot → primary LLM → alert.
    confirmed_match=True when the primary verifier returns YES/PARTIAL.
    """
    sport         = target_info.get("sport", "")
    event         = target_info.get("event", "")
    teams         = target_info.get("teams", "")
    rights_holder = target_info.get("rights_holder", "")
    content_type  = target_info.get("content_type", "sports")

    os.makedirs(screenshots_dir, exist_ok=True)
    results: list[StreamVerificationResult] = []

    # Deduplicate — prioritise HLS/DASH manifests
    unique_urls: list[str] = []
    seen: set[str] = set()

    def _priority(url: str) -> int:
        low = url.lower()
        if ".m3u8" in low or ".mpd" in low: return 0
        if ".ts" in low or ".cmfv" in low:  return 2
        return 1

    for req in sorted(streams, key=lambda r: _priority(r.url)):
        if req.url not in seen:
            seen.add(req.url)
            unique_urls.append(req.url)
    for blob in blob_streams:
        burl = blob.get("blobUrl", "")
        if burl and burl not in seen:
            seen.add(burl)
            unique_urls.append(burl)

    # Drop raw media segments when a manifest exists for the same CDN domain.
    # .ts/.cmfv/.m4s chunks played in isolation produce black screens —
    # the LLM cannot verify 2-second segments. Manifests are the right target.
    from urllib.parse import urlparse as _up
    manifest_domains = {
        _up(u).netloc for u in unique_urls
        if ".m3u8" in u.lower() or ".mpd" in u.lower()
    }
    if manifest_domains:
        unique_urls = [
            u for u in unique_urls
            if not (
                any(ext in u.lower() for ext in (".ts", ".cmfv", ".m4s"))
                and _up(u).netloc in manifest_domains
            )
        ]

    to_verify = unique_urls[:max_streams]
    logger.info(
        f"[{case_id}] Verifying {len(to_verify)}/{len(unique_urls)} streams "
        f"(single-verifier mode — model={llm.model})"
    )

    for idx, stream_url in enumerate(to_verify):
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        shot_path = os.path.join(screenshots_dir, f"{case_id}_verify_{idx+1:02d}_{ts}.png")

        logger.info(f"[{case_id}] Stream {idx+1}/{len(to_verify)}: {stream_url[:80]}")

        play_result = await play_and_screenshot_stream(
            context=context, stream_url=stream_url,
            output_path=shot_path, wait_seconds=10,
            referer=target_info.get("page_referer") or target_info.get("suspected_url"),
        )

        svr = StreamVerificationResult(
            stream_url=stream_url,
            player_type=play_result.get("player_type", "unknown"),
            playing=play_result.get("playing", False),
            screenshot_path=play_result.get("screenshot_path"),
            screenshot_paths=play_result.get("screenshot_paths", []),
            error=play_result.get("error"),
        )

        shot_paths = (
            play_result.get("screenshot_paths")
            or ([play_result["screenshot_path"]] if play_result.get("screenshot_path") else [])
        )

        if shot_paths:
            # ── Primary LLM ───────────────────────────────────────────────
            llm_result = await verify_stream_content(
                screenshot_paths=shot_paths, llm=llm,
                sport=sport, event=event, teams=teams, rights_holder=rights_holder,
                content_type=content_type,
            )
            # Surface LLM API issues from verifier stage too (429/503/auth/etc),
            # not just navigation/research.
            issue = _classify_api_issue(llm_result.get("notes", ""), llm.model)
            if issue and on_api_issue:
                try:
                    decision = (await on_api_issue(issue, stream_url)) or "continue"
                except Exception:
                    decision = "continue"
                if decision == "retry_once":
                    await asyncio.sleep(2)
                    llm_result = await verify_stream_content(
                        screenshot_paths=shot_paths, llm=llm,
                        sport=sport, event=event, teams=teams, rights_holder=rights_holder,
                        content_type=content_type,
                    )
                elif decision == "stop":
                    raise asyncio.CancelledError("Stopped by user during verifier API issue")
            svr.matches_target      = llm_result.get("matches_target", "CANNOT_DETERMINE")
            svr.confidence          = llm_result.get("confidence", "LOW")
            svr.content_description = llm_result.get("content_description", "")
            svr.visual_evidence     = llm_result.get("visual_evidence", "")
            notes = llm_result.get("notes", "")
            if len(shot_paths) > 1:
                notes = f"{notes} | multi-shot={len(shot_paths)}"
            svr.notes = notes.strip(" |")
        else:
            svr.matches_target = "CANNOT_DETERMINE"
            svr.notes = play_result.get("error", "No screenshot captured")

        results.append(svr)

        # Alert on confirmed match
        is_match = svr.matches_target in ("YES", "PARTIAL")
        if is_match and on_match_found:
            try:
                await on_match_found(
                    stream_url=stream_url,
                    confidence=svr.confidence,
                    description=svr.content_description,
                )
            except Exception as cb_err:
                logger.warning(f"on_match_found callback error: {cb_err}")

        if idx < len(to_verify) - 1:
            await asyncio.sleep(1)

    return results
