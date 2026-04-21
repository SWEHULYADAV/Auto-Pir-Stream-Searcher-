"""
Stream Player — plays detected stream URLs in an isolated browser page
and captures a screenshot for LLM content verification.

Supports:
  - HLS  (.m3u8)  via HLS.js  (CDN)
  - DASH (.mpd)   via dash.js  (CDN)
  - Direct video  (mp4, webm)  via HTML5 <video>
  - Blob streams  → screenshot from the original page directly

No stream content is saved to disk.  Only a screenshot is captured.
"""

import asyncio
import json
import logging
import os

from playwright.async_api import Page, BrowserContext

logger = logging.getLogger(__name__)

# ── CDN URLs for players (change to local paths if offline) ─────────────────
_HLS_CDN  = "https://cdn.jsdelivr.net/npm/hls.js@latest/dist/hls.min.js"
_DASH_CDN = "https://cdn.dashjs.org/latest/dash.all.min.js"

# ── HLS Player page ──────────────────────────────────────────────────────────
_HLS_HTML = """\
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>
  * {{ margin:0; padding:0; box-sizing:border-box }}
  body {{ background:#000; overflow:hidden }}
  #v {{ width:100vw; height:100vh; display:block; object-fit:contain }}
  #hud {{ position:fixed; top:8px; left:8px; color:#fff; font:13px monospace;
          background:rgba(0,0,0,.75); padding:6px 12px; border-radius:6px;
          z-index:9999; max-width:90vw; word-break:break-all }}
</style>
</head>
<body>
<div id="hud">⏳ Loading HLS stream…</div>
<video id="v" autoplay muted playsinline></video>
<script src="{HLS_CDN}"></script>
<script>
(function(){{
  var url = {URL_JSON};
  var v   = document.getElementById('v');
  var hud = document.getElementById('hud');
  window.__ps = {{ playing:false, error:null, type:'hls' }};

  v.addEventListener('playing', function(){{
    window.__ps.playing = true;
    hud.textContent = '▶ PLAYING — ' + url;
    hud.style.background = 'rgba(0,120,0,.85)';
  }});
  v.addEventListener('error', function(){{
    window.__ps.error = 'Video element error';
    hud.textContent = '✖ Video error — ' + url;
    hud.style.background = 'rgba(140,0,0,.85)';
  }});

  if (Hls.isSupported()) {{
    var hls = new Hls({{ enableWorker:false, debug:false, maxBufferLength:10,
      xhrSetup: function(xhr, xhrUrl) {{
        // Inject Referer so CDN token checks (Akamai/CF) see the origin piracy site
        var ref = {REFERER_JSON};
        if (ref) xhr.setRequestHeader('Referer', ref);
      }}
    }});
    hls.loadSource(url);
    hls.attachMedia(v);
    hls.on(Hls.Events.MANIFEST_PARSED, function(){{ v.play().catch(function(){{}}); }});
    hls.on(Hls.Events.ERROR, function(ev, d){{
      if (d.fatal) {{
        window.__ps.error = 'HLS fatal: ' + d.type + '/' + d.details;
        hud.textContent = '✖ HLS error: ' + d.details + ' — ' + url;
        hud.style.background = 'rgba(140,0,0,.85)';
      }}
    }});
  }} else if (v.canPlayType('application/vnd.apple.mpegurl')) {{
    // Safari native HLS
    v.src = url;
    v.load();
    v.play().catch(function(){{}});
  }} else {{
    window.__ps.error = 'HLS not supported in this env';
    hud.textContent = '✖ HLS.js not supported';
  }}
}})();
</script>
</body>
</html>
"""

# ── DASH Player page ─────────────────────────────────────────────────────────
_DASH_HTML = """\
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>
  * {{ margin:0; padding:0; box-sizing:border-box }}
  body {{ background:#000; overflow:hidden }}
  #v {{ width:100vw; height:100vh; display:block; object-fit:contain }}
  #hud {{ position:fixed; top:8px; left:8px; color:#fff; font:13px monospace;
          background:rgba(0,0,0,.75); padding:6px 12px; border-radius:6px;
          z-index:9999; max-width:90vw; word-break:break-all }}
</style>
</head>
<body>
<div id="hud">⏳ Loading DASH stream…</div>
<video id="v" autoplay muted playsinline></video>
<script src="{DASH_CDN}"></script>
<script>
(function(){{
  var url = {URL_JSON};
  var v   = document.getElementById('v');
  var hud = document.getElementById('hud');
  window.__ps = {{ playing:false, error:null, type:'dash' }};

  var player = dashjs.MediaPlayer().create();
  player.initialize(v, url, true);

  player.on(dashjs.MediaPlayer.events.PLAYBACK_STARTED, function(){{
    window.__ps.playing = true;
    hud.textContent = '▶ PLAYING — ' + url;
    hud.style.background = 'rgba(0,120,0,.85)';
  }});
  player.on(dashjs.MediaPlayer.events.ERROR, function(e){{
    window.__ps.error = 'DASH: ' + JSON.stringify(e.error||e);
    hud.textContent = '✖ DASH error — ' + url;
    hud.style.background = 'rgba(140,0,0,.85)';
  }});
}})();
</script>
</body>
</html>
"""

# ── Direct video / fallback page ─────────────────────────────────────────────
_DIRECT_HTML = """\
<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<style>
  * {{ margin:0; padding:0; box-sizing:border-box }}
  body {{ background:#000; overflow:hidden }}
  #v {{ width:100vw; height:100vh; display:block; object-fit:contain }}
  #hud {{ position:fixed; top:8px; left:8px; color:#fff; font:13px monospace;
          background:rgba(0,0,0,.75); padding:6px 12px; border-radius:6px;
          z-index:9999; max-width:90vw; word-break:break-all }}
</style>
</head>
<body>
<div id="hud">⏳ Loading…</div>
<video id="v" autoplay muted playsinline controls></video>
<script>
(function(){{
  var url = {URL_JSON};
  var v   = document.getElementById('v');
  var hud = document.getElementById('hud');
  window.__ps = {{ playing:false, error:null, type:'direct' }};

  v.src = url;
  v.load();
  v.play().catch(function(err){{
    window.__ps.error = err.toString();
    hud.textContent = '✖ Play error: ' + err.message;
    hud.style.background = 'rgba(140,0,0,.85)';
  }});
  v.addEventListener('playing', function(){{
    window.__ps.playing = true;
    hud.textContent = '▶ PLAYING — ' + url;
    hud.style.background = 'rgba(0,120,0,.85)';
  }});
  v.addEventListener('error', function(){{
    window.__ps.error = 'Video load error (' + (v.error ? v.error.code : '?') + ')';
    hud.textContent = '✖ Load error — ' + url;
    hud.style.background = 'rgba(140,0,0,.85)';
  }});
}})();
</script>
</body>
</html>
"""


def _pick_player(stream_url: str) -> tuple[str, str]:
    """Return (player_type, html_template) for a given stream URL."""
    low = stream_url.lower()
    if ".mpd" in low or "/dash/" in low:
        return "dash", _DASH_HTML.replace("{DASH_CDN}", _DASH_CDN)
    if ".m3u8" in low or "/hls/" in low or "chunklist" in low or "playlist" in low:
        return "hls", _HLS_HTML.replace("{HLS_CDN}", _HLS_CDN)
    return "direct", _DIRECT_HTML


async def play_and_screenshot_stream(
    context: BrowserContext,
    stream_url: str,
    output_path: str,
    wait_seconds: int = 10,
    screenshot_count: int = 3,
    referer: str | None = None,
) -> dict:
    """
    Open stream_url in a new isolated page with an injected player.
    Wait for playback to start, then take a screenshot.

    Args:
        context:       Playwright BrowserContext (reuse existing)
        stream_url:    The raw HLS/DASH/direct video URL to play
        output_path:   Where to save the PNG screenshot
        wait_seconds:  How long to wait for buffering before screenshot
        referer:       Optional Referer header — inject into HLS.js xhrSetup
                       so Akamai/CloudFront Referer-based token checks pass.

    Returns a dict:
        {
            "success": bool,
            "screenshot_path": str | None,
            "screenshot_paths": list[str],
            "error": str | None,
            "player_type": str,   # hls | dash | direct | blob
            "playing": bool,
        }
    """
    result: dict = {
        "success": False,
        "screenshot_path": None,
        "screenshot_paths": [],
        "error": None,
        "player_type": "unknown",
        "playing": False,
    }

    # Blob URLs are opaque — can't load them in a fresh page
    if stream_url.startswith("blob:"):
        result["player_type"] = "blob"
        result["error"] = "Blob URL cannot be opened in isolated page"
        return result

    player_type, html_template = _pick_player(stream_url)
    url_json     = json.dumps(stream_url)   # safely quoted JS string
    referer_json = json.dumps(referer or "")  # safely quoted JS string — prevents injection
    html = html_template.replace("{URL_JSON}", url_json).replace("{REFERER_JSON}", referer_json)
    result["player_type"] = player_type

    page: Page | None = None
    try:
        page = await context.new_page()
        await page.set_viewport_size({"width": 1280, "height": 720})

        # Inject the player HTML directly (avoids navigation / CSP on other origins)
        await page.set_content(html, wait_until="domcontentloaded", timeout=20_000)

        # Wait for playback: 3s minimum then poll until playing/error/timeout
        wait = max(5, min(wait_seconds, 20))
        await asyncio.sleep(3)
        for _tick in range(wait - 3):
            try:
                state = await page.evaluate("() => window.__ps || {}")
                if state.get("playing") or state.get("error"):
                    break
            except Exception:
                break
            await asyncio.sleep(1)

        # Read final player state
        try:
            state = await page.evaluate("() => window.__ps || {}")
            result["playing"] = bool(state.get("playing", False))
            if state.get("error"):
                result["error"] = state["error"]
        except Exception:
            pass

        # Capture multiple frames over a short window — sports overlays/scoreboards
        # often appear a bit later than the first playable frame.
        os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
        base, ext = os.path.splitext(output_path)
        shot_paths: list[str] = []
        total_shots = max(1, min(screenshot_count, 3))
        for idx in range(total_shots):
            shot_path = output_path if idx == 0 else f"{base}_shot{idx+1}{ext}"
            if idx > 0:
                await asyncio.sleep(2)
                try:
                    state = await page.evaluate("() => window.__ps || {}")
                    result["playing"] = bool(state.get("playing", result["playing"]))
                    if state.get("error") and not result["error"]:
                        result["error"] = state["error"]
                except Exception:
                    pass
            await page.screenshot(path=shot_path, full_page=False, type="png")
            shot_paths.append(shot_path)
        result["screenshot_path"] = output_path
        result["screenshot_paths"] = shot_paths
        result["success"] = True
        logger.info(
            f"[stream_player] {player_type} | playing={result['playing']} | shots={len(shot_paths)} | {stream_url[:80]}"
        )

    except Exception as e:
        result["error"] = str(e)
        logger.error(f"[stream_player] Error playing {stream_url[:80]}: {e}")
    finally:
        if page is not None:
            try:
                await page.close()
            except Exception:
                pass

    return result
