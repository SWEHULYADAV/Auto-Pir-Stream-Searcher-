"""
Browser-based evidence collector.
Visits suspected infringing pages and captures:
  - Full-page + viewport screenshots with SHA-256 hashes
  - Network stream requests (HLS/DASH/MP4) from all frames including iframes
  - Blob stream detection via URL.createObjectURL hook
  - MSE (Media Source Extensions) detection via MediaSource.addSourceBuffer hook
  - JavaScript variable scan — finds stream URLs buried in window.* objects
  - Iframe chain exploration (up to 3 levels deep)
  - LLM verification of each detected stream by playing it in an isolated page
  - Page title, final URL, visible text
  - Visual overlay panel showing detected stream URLs
  - Bot detection bypass (webdriver, plugins, chrome fingerprint)
  - Visibility/blur stream-kill prevention
"""

import asyncio
import hashlib
import json
import logging
import os
import re
import time as _time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from playwright.async_api import (
    Page, Browser, BrowserContext, Request, Response, Frame
)

from .config import settings
from .models import ScreenshotEvidence, ObservedNetworkRequest, IframeSource
from .storage import ensure_domain_result_dirs, relative_results_path
from .notifier import notify_live_progress, request_user_decision

logger = logging.getLogger(__name__)


def resolve_backend(preference: str = "auto"):
    """
    Resolve the browser backend once and return:
      (async_playwright_callable, backend_label)

    Supports:
      - patchright
      - playwright
      - auto (patchright if installed, else playwright)
    """
    pref = (preference or "auto").lower().strip()

    def _load_patchright():
        from patchright.async_api import async_playwright as _pr  # type: ignore
        return _pr

    def _load_playwright():
        from playwright.async_api import async_playwright as _pw
        return _pw

    if pref == "patchright":
        try:
            fn = _load_patchright()
            logger.info("stealth_backend: patchright (CDP leak patches active)")
            return fn, "patchright"
        except ImportError as e:
            logger.error(
                "STEALTH_BACKEND=patchright but package not installed "
                f"({e}). Install via `pip install patchright` + "
                "`patchright install chromium`. Falling back to playwright."
            )
            return _load_playwright(), "playwright(fallback-from-patchright)"

    if pref == "playwright":
        logger.info("stealth_backend: playwright (stock)")
        return _load_playwright(), "playwright"

    try:
        fn = _load_patchright()
        logger.info("stealth_backend: patchright (auto-selected)")
        return fn, "patchright"
    except ImportError:
        logger.info("stealth_backend: playwright (patchright not installed)")
        return _load_playwright(), "playwright"


_CDP_STREAM_URL_RE = re.compile(
    r"(\.m3u8|\.mpd|/manifest(?:/|\?|\.)|/master\.m3u8|/index\.m3u8|"
    r"\.m4s(\?|$)|\.ts(\?|$)|\.cmf[va]|/hls/|/dash/|\.mp4(\?|$)|\.webm(\?|$))",
    re.IGNORECASE,
)


class CDPInitiatorCollector:
    """
    Lightweight CDP attachment that records initiator chains for stream-URL
    requests. Install once per page via `attach(page)`.
    """

    def __init__(self, case_id: str, max_depth: int = 8, max_entries: int = 50):
        self.case_id = case_id
        self.max_depth = max(1, int(max_depth))
        self.max_entries = max(1, int(max_entries))
        self.chains: list[dict[str, Any]] = []
        self._sessions: list[Any] = []
        self._seen_urls: set[str] = set()

    async def attach(self, page) -> bool:
        try:
            context = page.context
            session = await context.new_cdp_session(page)
            await session.send("Network.enable")
            session.on("Network.requestWillBeSent", self._on_request_will_be_sent)
            self._sessions.append(session)
            return True
        except Exception as e:
            logger.debug(f"[{self.case_id}] CDP attach failed (non-fatal): {e}")
            return False

    def _on_request_will_be_sent(self, params: dict) -> None:
        try:
            req = params.get("request", {}) or {}
            url = req.get("url", "") or ""
            if not url or url.startswith(("data:", "blob:", "about:")):
                return
            if not _CDP_STREAM_URL_RE.search(url):
                return
            if url in self._seen_urls:
                return
            if len(self.chains) >= self.max_entries:
                return
            self._seen_urls.add(url)

            initiator = params.get("initiator", {}) or {}
            stack = initiator.get("stack", {}) or {}
            frames_raw = []
            for frame in (stack.get("callFrames") or [])[: self.max_depth]:
                frames_raw.append({
                    "url": frame.get("url", ""),
                    "function": frame.get("functionName", ""),
                    "line": frame.get("lineNumber"),
                    "col": frame.get("columnNumber"),
                })

            self.chains.append({
                "request_url": url,
                "method": req.get("method", ""),
                "resource_type": params.get("type", ""),
                "document_url": params.get("documentURL", ""),
                "initiator_type": initiator.get("type", ""),
                "initiator_url": initiator.get("url", ""),
                "initiator_line": initiator.get("lineNumber"),
                "call_frames": frames_raw,
                "timestamp": params.get("wallTime"),
                "request_id": params.get("requestId", ""),
                "frame_id": params.get("frameId", ""),
                "loader_id": params.get("loaderId", ""),
            })
        except Exception as e:
            logger.debug(f"[{self.case_id}] CDP event parse error (non-fatal): {e}")

    async def detach(self) -> None:
        for session in self._sessions:
            try:
                await session.detach()
            except Exception:
                pass
        self._sessions.clear()

    def summary(self) -> dict:
        return {
            "enabled": True,
            "chains_captured": len(self.chains),
            "unique_stream_urls": len(self._seen_urls),
            "max_depth": self.max_depth,
            "chains": self.chains,
        }


async def _check_stream_live(stream_url: str, proxy: str | None = None, referer: str | None = None) -> dict:
    """
    HTTP-verify that a stream URL is actually serving live data.
    For m3u8: checks for HLS markers (#EXTM3U).
    For mpd/others: checks HTTP 200/206 with content.
    Returns dict: {live, status, is_hls, reason}
    """
    if stream_url.startswith("blob:"):
        return {"live": True, "status": 0, "is_hls": False, "reason": "blob (browser-local)"}

    # WebSocket streams: probe the HTTP equivalent — WS servers respond with 400/426
    is_websocket = stream_url.startswith(("wss://", "ws://"))
    check_url = stream_url
    if stream_url.startswith("wss://"):
        check_url = "https://" + stream_url[6:]
    elif stream_url.startswith("ws://"):
        check_url = "http://" + stream_url[5:]

    try:
        import httpx
        parsed = urlparse(check_url)
        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "Accept": "*/*",
            "Origin": f"{parsed.scheme}://{parsed.netloc}",
        }
        if referer:
            headers["Referer"] = referer
        if is_websocket:
            # Send Upgrade header so the server recognises this as a WS probe
            headers["Upgrade"] = "websocket"
            headers["Connection"] = "Upgrade"
        client_kwargs = {"follow_redirects": True, "timeout": 10, "verify": False}
        if proxy:
            client_kwargs["proxy"] = proxy
        async with httpx.AsyncClient(**client_kwargs) as client:
            r = await client.get(check_url, headers=headers)
        if is_websocket:
            # Filter out signaling WebSockets — only media streams have /stream /live /hls /media /video in path
            path = urlparse(check_url).path.lower()
            is_likely_media = any(p in path for p in ("/stream", "/live", "/hls", "/media", "/video", "/ws"))
            live = r.status_code < 500 and is_likely_media
            return {
                "live": live,
                "status": r.status_code,
                "is_hls": False,
                "reason": f"WS endpoint HTTP {r.status_code} ({'media stream' if live else 'signaling/not media'})",
            }
        live = r.status_code in (200, 206) and len(r.content) > 50
        preview = r.text[:300] if live else ""
        is_hls = "#EXTM3U" in preview or "#EXT-X-" in preview
        if live:
            return {
                "live": True,
                "status": r.status_code,
                "is_hls": is_hls,
                "reason": f"HTTP {r.status_code} {'HLS' if is_hls else 'stream'}",
            }
        # 401/403 = the URL responded with an auth wall. This could be a legit
        # token-protected stream OR a dead/wrong URL masquerading behind the CDN's
        # default error. Keep the evidence but explicitly mark it as "token_required"
        # — NOT "live" — so the final report doesn't overstate confidence.
        if r.status_code in (401, 403):
            return {
                "live": False,
                "token_required": True,
                "status": r.status_code,
                "is_hls": False,
                "reason": f"HTTP {r.status_code} — auth/token required (URL preserved; live-confirmation pending session token)",
            }
        return {
            "live": False,
            "status": r.status_code,
            "is_hls": False,
            "reason": f"HTTP {r.status_code} empty/error",
        }
    except Exception as e:
        return {"live": False, "status": 0, "is_hls": False, "reason": str(e)[:80]}


def _desktop_screenshot(path: str) -> bool:
    """
    Capture the full desktop (includes browser URL bar) using PIL.
    Only works in headed (non-headless) mode with a display.
    Returns True on success.
    """
    try:
        from PIL import ImageGrab
        img = ImageGrab.grab()
        img.save(path, "PNG")
        return True
    except Exception as e:
        logger.debug(f"Desktop screenshot failed: {e}")
        return False


# ── Stream URL patterns and content-types ────────────────────────────────────
# Split by confidence: STRONG = unambiguous stream signal; WEAK = needs corroborating
# content-type or another signal to avoid false positives (e.g. `/get/ads/`).
_STREAM_URL_PATTERNS_STRONG = (
    # Adaptive streaming manifests/segments
    ".m3u8", ".mpd", ".f4m", ".m4s", ".cmf", ".ts",
    "/hls/", "/dash/", "/chunklist",
    "playlist.m3u8", "master.m3u8",
    # Direct video containers
    ".mp4", ".mkv", ".avi", ".mov", ".webm",
    # Audio stream containers (music piracy)
    ".mp3", ".m4a", ".aac", ".flac", ".ogg",
    # Known piracy embed CDN hosts — if the URL is against these, it's a stream
    "doodstream", "streamtape", "filemoon", "vidmoly", "mixdrop",
    "voe.sx", "upstream", "gounlimited", "uqload", "embedsb",
    "streamwish", "vidsrc", "vidoza", "wolfstream", "vudeo",
    "okru.ru", "vkprime", "vkvideo", "sbplay", "bigwarp",
    "mp4upload", "mixdrop", "hxfile", "streamlare", "supervideo",
    "lulustream", "abstream", "sendvid", "streamhub", "rapidcloud",
)
# Weak patterns: must be paired with a streaming content-type or another signal.
_STREAM_URL_PATTERNS_WEAK = (
    "/live/", "/stream/", "/cdn/", "/download/", "/file/", "/get/",
    "manifest", "playlist",
)
_STREAM_URL_PATTERNS = _STREAM_URL_PATTERNS_STRONG + _STREAM_URL_PATTERNS_WEAK

_STREAM_CONTENT_TYPES = (
    "application/vnd.apple.mpegurl",
    "application/x-mpegurl",
    "application/dash+xml",
    "video/mp2t",
    "video/mp4",
    "video/webm",
    "video/x-matroska",
    "audio/mp4",
    "audio/mpeg",
    "audio/x-m4a",
    "audio/ogg",
    "audio/flac",
)
# octet-stream is too generic to be a standalone signal; it is accepted only when
# the URL path also carries a media hint (handled in _candidate_stream_requests).
_STREAM_CONTENT_TYPES_OCTET = ("application/octet-stream", "binary/octet-stream")
_NON_STREAM_EXTENSIONS = (
    ".js", ".css", ".html", ".htm", ".json", ".ico", ".png", ".jpg", ".jpeg",
    ".gif", ".svg", ".webp", ".woff", ".woff2", ".ttf", ".map", ".txt", ".xml",
    ".srt", ".vtt",  # subtitle files
)
_NON_STREAM_URL_HINTS = (
    "hls.min.js", "dash.all.min.js", "dashjs", "video.js", "jwplayer",
    "p2p-engine.min.js", "partytown", "analytics", "googletagmanager",
    "thumbnail", "poster", "preview", "sprite", "storyboard",
)
# ── Ad/affiliate/popunder domains that serve "hero" demo videos (.mp4/.webm) ──
#
# These domains constantly host decorative background videos, demo reels, and
# promo clips that LOOK like streams (they have video/* content-type and .mp4
# or .webm extensions) but are NEVER the pirated target content — they are
# affiliate popunder traffic and betting ads. Tagging any URL from these hosts
# as a "stream" leads to wasted verification cycles and false positives in the
# LLM judge output (see qxbroker.com demo-video bug in live runs).
_NON_STREAM_DOMAINS = (
    # Binary options / forex affiliate popunders (most common on sports piracy sites)
    "qxbroker.com", "quotex.com", "pocketoption.com", "iqoption.com",
    "olymptrade.com", "binance.com", "expertoption.com",
    # Gambling/betting affiliate networks
    "stake.com", "stake.ac", "stake.us", "stake.bet",
    "1win.com", "1win.site", "1win.pro", "1xbet.com", "1xbet.ltd",
    "betway.com", "bet365.com", "parimatch.com", "22bet.com",
    "melbet.com", "linebet.com", "megapari.com", "betwinner.com",
    # Push-ad / popunder / affiliate trackers
    "propellerads.com", "adsterra.com", "poponclick.com", "pushground.com",
    "popads.net", "popcash.net", "hilltopads.com", "trafficjunky.com",
    "exoclick.com", "juicyads.com", "adnium.com", "revcontent.com",
    "outbrain.com", "taboola.com",
    # Affiliate click-redirect domains
    "qxbroker.net", "broker-partners.com", "click-partner.com",
)
_PLAYER_ERROR_RE = re.compile(
    r"(technical issue|session expired|failed to play|please refresh|please reload|"
    r"stream unavailable|playback error|media could not be loaded|video unavailable)",
    re.IGNORECASE,
)

# ── Stealth + detection hooks ─────────────────────────────────────────────────
# NOTE: raw string (r""") so JS regex backslashes like \. are not re-interpreted
# by Python. Playwright hands this string verbatim to the browser.
STEALTH_JS = r"""
(function () {
    // --- Bot detection bypass ---
    Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
    Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });
    window.chrome = { runtime: {}, loadTimes: function(){}, csi: function(){}, app: {} };
    Object.defineProperty(navigator, 'plugins', {
        get: () => { const a = [1,2,3]; a.item=()=>null; a.namedItem=()=>null; a.refresh=()=>{}; return a; }
    });

    // --- DevTools Detector Masking ---
    // Neutralize console.table timing-based DevTools detection
    (function() {
        try {
            var _origCT = console.table;
            Object.defineProperty(console, 'table', {
                get: function() { return _origCT; },
                set: function() {},
                configurable: true
            });
        } catch(e) {}
        // Mask RegExp.test toString trick (/.*/.test trick used by devtools detectors)
        try {
            var _origRE = RegExp.prototype.test;
            RegExp.prototype.test = function(s) { return _origRE.call(this, s); };
            try { RegExp.prototype.test.toString = _origRE.toString.bind(_origRE); } catch(e) {}
        } catch(e) {}
        // Mask window.outerWidth/outerHeight delta — devtools-open indicator
        try {
            Object.defineProperty(window, 'outerWidth',  { get: () => window.innerWidth,  configurable: true });
            Object.defineProperty(window, 'outerHeight', { get: () => window.innerHeight, configurable: true });
        } catch(e) {}
        // Mask console.log/.warn/.debug length trick (some detectors inspect Function.length)
        try {
            ['log','warn','debug','info','error'].forEach(function(m) {
                var _o = console[m];
                var _w = function() { return _o.apply(console, arguments); };
                try { _w.toString = _o.toString.bind(_o); } catch(e) {}
                try { Object.defineProperty(console, m, { value: _w, writable: true, configurable: true }); } catch(e) {}
            });
        } catch(e) {}
    })();

    // --- State-Change Watcher (MutationObserver auto-click) ---
    // Watches for new play/close/dismiss buttons appearing after countdown timers expire
    (function() {
        if (window.__titanMutationWatcher) return;
        window.__titanMutationWatcher = true;
        window.__titanAutoClicks = [];
        window.__titanCleanupHooks = window.__titanCleanupHooks || [];
        var CLICK_RE = /\b(play|watch|stream|close|dismiss|skip|continue|start|ok|proceed)\b/i;
        var IGNORE_RE = /\b(login|signup|register|download|casino|bet)\b/i;
        try {
            var observer = new MutationObserver(function(mutations) {
                mutations.forEach(function(mut) {
                    mut.addedNodes.forEach(function(node) {
                        if (!node || node.nodeType !== 1) return;
                        var checkEl = function(el) {
                            var tag = (el.tagName||'').toLowerCase();
                            var txt = (el.innerText||el.textContent||'').trim().slice(0,80);
                            var cls = (el.className||'').toString().toLowerCase();
                            if (IGNORE_RE.test(txt)) return;
                            var isClickable = tag==='button'||tag==='a'||el.getAttribute('onclick')||
                                /btn|button|close|play|overlay|popup/.test(cls);
                            if (!isClickable || !CLICK_RE.test(txt+' '+cls)) return;
                            try {
                                var r = el.getBoundingClientRect();
                                if (r.width < 10 || r.height < 10) return;
                                var zi = parseInt(window.getComputedStyle(el).zIndex,10)||0;
                                if (zi < 10 && !(/close|dismiss|play|watch/.test(cls))) return;
                                window.__titanAutoClicks.push({txt:txt, ts:Date.now()});
                                setTimeout(function(){ try{el.click();}catch(e){} }, 250);
                            } catch(e) {}
                        };
                        checkEl(node);
                        try { node.querySelectorAll('button,a,[onclick],[role="button"]').forEach(checkEl); } catch(e) {}
                    });
                });
            });
            observer.observe(document.documentElement, { childList: true, subtree: true });
            window.__titanCleanupHooks.push(function() {
                try { observer.disconnect(); } catch(e) {}
                try { window.__titanMutationWatcher = false; } catch(e) {}
            });
        } catch(e) {}
    })();

    // --- Hardware Fingerprint Randomizer ---
    (function() {
        var _hwc = [4,6,8,10,12,16][Math.floor(Math.random()*6)];
        var _dm  = [4,8,16][Math.floor(Math.random()*3)];
        try { Object.defineProperty(navigator,'hardwareConcurrency',{get:()=>_hwc}); } catch(e){}
        try { Object.defineProperty(navigator,'deviceMemory',{get:()=>_dm}); } catch(e){}
    })();
    // Canvas 2D pixel-level noise (defeats canvas fingerprinting)
    (function() {
        var _origGID = CanvasRenderingContext2D.prototype.getImageData;
        CanvasRenderingContext2D.prototype.getImageData = function(x,y,w,h) {
            var d = _origGID.call(this,x,y,w,h);
            for (var i=0; i<d.data.length; i+=4) {
                d.data[i]   = Math.max(0,Math.min(255,d.data[i]  +(Math.random()*4-2)|0));
                d.data[i+1] = Math.max(0,Math.min(255,d.data[i+1]+(Math.random()*4-2)|0));
                d.data[i+2] = Math.max(0,Math.min(255,d.data[i+2]+(Math.random()*4-2)|0));
            }
            return d;
        };
    })();
    // WebGL renderer/vendor string rotation
    (function() {
        var _rnd_r = [
            'ANGLE (NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0)',
            'ANGLE (AMD Radeon RX 580 Direct3D11 vs_5_0 ps_5_0)',
            'ANGLE (Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0)',
            'ANGLE (NVIDIA GeForce GTX 1660 SUPER Direct3D11 vs_5_0 ps_5_0)',
        ][Math.floor(Math.random()*4)];
        var _rnd_v = ['Google Inc. (NVIDIA)','Google Inc. (AMD)','Google Inc. (Intel)'][Math.floor(Math.random()*3)];
        var _patch = function(Ctx) {
            if (!Ctx) return;
            var _orig = Ctx.prototype.getParameter;
            Ctx.prototype.getParameter = function(p) {
                if (p===37445) return _rnd_v;
                if (p===37446) return _rnd_r;
                return _orig.call(this,p);
            };
        };
        try { _patch(WebGLRenderingContext); } catch(e){}
        try { _patch(WebGL2RenderingContext); } catch(e){}
    })();

    // --- Visibility/blur stream killers ---
    Object.defineProperty(document, 'hidden',          { get: () => false });
    Object.defineProperty(document, 'visibilityState', { get: () => 'visible' });
    document.addEventListener = (function(orig) {
        return function(type, fn, opts) {
            if (type === 'visibilitychange') return;
            return orig.call(this, type, fn, opts);
        };
    })(document.addEventListener);
    window.addEventListener = (function(orig) {
        return function(type, fn, opts) {
            if (type === 'blur' || type === 'pagehide') return;
            return orig.call(this, type, fn, opts);
        };
    })(window.addEventListener);

    // --- Anti-Tamper Proxy ---
    const protectFunc = (orig, wrapper) => {
        const prox = new Proxy(wrapper, {
            get: (target, prop) => prop === 'toString' ? orig.toString.bind(orig) : target[prop]
        });
        return prox;
    };

    // --- Blob URL detection (URL.createObjectURL) ---
    const _origCreate = URL.createObjectURL;
    URL.createObjectURL = protectFunc(_origCreate, function(obj) {
        const blobUrl = _origCreate.call(URL, obj);
        try {
            window.__evidenceBlobStreams = window.__evidenceBlobStreams || [];
            window.__evidenceBlobStreams.push({
                blobUrl: blobUrl,
                type: obj && obj.constructor ? obj.constructor.name : 'unknown',
                ts: new Date().toISOString()
            });
        } catch(e) {}
        return blobUrl;
    });

    // --- Web Worker interception ---
    if (window.Worker) {
        const _OrigWorker = window.Worker;
        window.Worker = function(scriptURL, opts) {
            try {
                window.__evidenceWorkers = window.__evidenceWorkers || [];
                window.__evidenceWorkers.push({ url: String(scriptURL), ts: new Date().toISOString() });
                if (typeof scriptURL === 'string' && scriptURL.startsWith('blob:')) {
                    window.__evidenceBlobStreams = window.__evidenceBlobStreams || [];
                    window.__evidenceBlobStreams.push({
                        blobUrl: scriptURL, type: 'Worker', ts: new Date().toISOString()
                    });
                }
            } catch(e) {}
            return new _OrigWorker(scriptURL, opts);
        };
        try { window.Worker.toString = _OrigWorker.toString.bind(_OrigWorker); } catch(e) {}
    }

    // --- Service Worker interception (Proxies) ---
    if (navigator.serviceWorker && navigator.serviceWorker.register) {
        const _origSW = navigator.serviceWorker.register;
        navigator.serviceWorker.register = function(scriptURL, options) {
            try {
                window.__evidenceSW = window.__evidenceSW || [];
                window.__evidenceSW.push({ url: String(scriptURL), ts: new Date().toISOString() });
            } catch(e) {}
            return _origSW.apply(this, arguments);
        };
    }

    // --- window.open interception (popunder / popup ad evidence) ---
    //
    // Piracy sites love the popunder pattern:
    //   <a href="/real/target" onclick="window.open(adUrl,'_blank'); return true;">
    // The ad opens AND the real link *sometimes* navigates. Worse, some sites
    // chain it with a reverse-popunder: main tab becomes the ad, new tab holds
    // the content. Blocking popunder-style window.open entirely solves both:
    //   - Still log the popup for forensic evidence (url, name, ts).
    //   - Return a fake Window stub so onclick="if(window.open(...))" paths
    //     keep executing their real navigation branch.
    (function() {
        var _origOpen = window.open;
        var _AD_PATTERNS = [
            /popads|popcash|popunder|propellerads|adsterra|hilltopads|exoclick/i,
            /juicyads|trafficjunky|poponclick|pushground|revcontent|taboola/i,
            /outbrain|stake\.(com|ac|us|bet)|1win|1xbet|betway|parimatch/i,
            /22bet|melbet|linebet|bet365|qxbroker|quotex|pocketoption/i,
            /iqoption|olymptrade|expertoption|stortla|lp_key=|click_id=/i,
            /^about:blank$/i  // empty popunders
        ];
        function _isAdUrl(u) {
            if (!u) return false;
            try { return _AD_PATTERNS.some(function(r){ return r.test(String(u)); }); }
            catch(e) { return false; }
        }
        // Fake Window-ish stub so code paths like:
        //   var w = window.open(ad); if (w) w.opener = null;
        // don't throw NullPointerException.
        function _fakeWindow() {
            return {
                closed: true, opener: null, location: {href: ''},
                close: function(){}, focus: function(){}, blur: function(){},
                document: {write: function(){}, close: function(){}}
            };
        }
        window.open = function(url, name, features) {
            var urlStr = String(url || '');
            try {
                window.__evidencePopups = window.__evidencePopups || [];
                window.__evidencePopups.push({
                    url: urlStr, name: String(name || ''),
                    blocked: _isAdUrl(urlStr),
                    ts: new Date().toISOString()
                });
            } catch(e) {}
            // Block known-ad popunders — return fake window so caller doesn't crash
            if (_isAdUrl(urlStr)) return _fakeWindow();
            // Allow everything else (legitimate popups are rare on piracy sites)
            return _origOpen ? _origOpen.call(this, url, name, features) : null;
        };
        try { window.open.toString = _origOpen.toString.bind(_origOpen); } catch(e) {}
    })();

    // --- Location hijack guard (reverse-popunder defense) ---
    //
    // Reverse-popunder pattern: a click handler sets
    //   window.location = 'https://ad.example/?click_id=...'
    // immediately after calling window.open(realTarget). The main tab becomes
    // the ad, the popup holds the real content. We defeat this by wrapping
    // location assignment and rejecting writes that target known ad hosts.
    // (Same-site navigation is untouched — the real /schedule/ice-hockey link
    //  still works.)
    (function() {
        var _AD_HOST_RE = /(popads|popcash|propellerads|adsterra|hilltopads|exoclick|juicyads|trafficjunky|poponclick|pushground|stake\.(com|ac|us|bet)|1win|1xbet|betway|parimatch|22bet|melbet|linebet|qxbroker|quotex|pocketoption|iqoption|olymptrade|stortla|broker-partners)/i;
        function _hostOf(u) {
            try { return new URL(u, location.href).hostname; } catch(e) { return ''; }
        }
        function _shouldBlock(u) {
            var s = String(u || '');
            if (!s || s.startsWith('javascript:') || s.startsWith('#')) return false;
            var h = _hostOf(s);
            return _AD_HOST_RE.test(h) || _AD_HOST_RE.test(s);
        }
        try {
            var _origAssign = window.location.assign.bind(window.location);
            var _origReplace = window.location.replace.bind(window.location);
            window.location.assign = function(u) {
                if (_shouldBlock(u)) {
                    try { (window.__evidencePopups = window.__evidencePopups || []).push({
                        url: String(u), name:'location.assign', blocked:true,
                        ts: new Date().toISOString()
                    }); } catch(e) {}
                    return;
                }
                return _origAssign(u);
            };
            window.location.replace = function(u) {
                if (_shouldBlock(u)) {
                    try { (window.__evidencePopups = window.__evidencePopups || []).push({
                        url: String(u), name:'location.replace', blocked:true,
                        ts: new Date().toISOString()
                    }); } catch(e) {}
                    return;
                }
                return _origReplace(u);
            };
        } catch(e) {}
    })();

    // --- Console error capture (player errors like "Token expired", "Stream not found") ---
    (function() {
        window.__evidenceConsoleErrors = [];
        var _origErr  = console.error;
        var _origWarn = console.warn;
        function _capture(level, args) {
            try {
                window.__evidenceConsoleErrors.push({
                    level: level,
                    msg: Array.from(args).map(function(a){ return String(a); }).join(' ').slice(0, 300),
                    ts: new Date().toISOString()
                });
            } catch(e) {}
        }
        console.error = function() { _capture('error', arguments); return _origErr.apply(this, arguments); };
        console.warn  = function() { _capture('warn',  arguments); return _origWarn.apply(this, arguments); };
        try {
            console.error.toString = _origErr.toString.bind(_origErr);
            console.warn.toString  = _origWarn.toString.bind(_origWarn);
        } catch(e) {}
    })();

    // --- MSE (Media Source Extensions) codec detection + segment byte tracking ---
    // We capture every appendBuffer() call so even DRM-lite pirate players that
    // feed binary segments into an MSE SourceBuffer (without exposing a manifest
    // URL in the network tab) still leave forensic breadcrumbs.
    if (window.MediaSource && MediaSource.prototype.addSourceBuffer) {
        const _origASB = MediaSource.prototype.addSourceBuffer;
        MediaSource.prototype.addSourceBuffer = protectFunc(_origASB, function(mimeType) {
            try {
                window.__evidenceMSE = window.__evidenceMSE || [];
                var rec = { mimeType: mimeType, ts: new Date().toISOString(),
                            appends: 0, bytes: 0, lastAppendTs: null };
                window.__evidenceMSE.push(rec);
                var sb = _origASB.call(this, mimeType);
                try {
                    var _origApp = sb.appendBuffer && sb.appendBuffer.bind(sb);
                    if (_origApp) {
                        sb.appendBuffer = function(chunk) {
                            try {
                                rec.appends = (rec.appends || 0) + 1;
                                var len = (chunk && chunk.byteLength) ? chunk.byteLength :
                                          (chunk && chunk.length) ? chunk.length : 0;
                                rec.bytes = (rec.bytes || 0) + len;
                                rec.lastAppendTs = new Date().toISOString();
                            } catch(e) {}
                            return _origApp(chunk);
                        };
                    }
                } catch(e) {}
                return sb;
            } catch(e) {
                return _origASB.call(this, mimeType);
            }
        });
    }

    // --- HTMLMediaElement.src / srcObject capture ---
    // Many modern players skip <source> elements and just do `video.src = ...`
    // (or `video.srcObject = mediaSource`). Intercept the setters so that URL is
    // recorded as an evidence stream regardless of whether it ever hits the
    // network tab (blob: / MediaSource URLs typically don't).
    (function() {
        try {
            var protoV = HTMLMediaElement.prototype;
            var descr  = Object.getOwnPropertyDescriptor(protoV, 'src');
            if (descr && descr.set) {
                var _origSet = descr.set;
                Object.defineProperty(protoV, 'src', {
                    get: descr.get,
                    set: function(v) {
                        try {
                            window.__evidenceMediaSrc = window.__evidenceMediaSrc || [];
                            window.__evidenceMediaSrc.push({
                                tag: this.tagName, url: String(v || ''),
                                ts: new Date().toISOString(),
                            });
                        } catch(e) {}
                        return _origSet.call(this, v);
                    },
                    configurable: true,
                });
            }
        } catch(e) {}
        try {
            var protoV = HTMLMediaElement.prototype;
            var d2 = Object.getOwnPropertyDescriptor(protoV, 'srcObject');
            if (d2 && d2.set) {
                var _origSO = d2.set;
                Object.defineProperty(protoV, 'srcObject', {
                    get: d2.get,
                    set: function(v) {
                        try {
                            window.__evidenceMediaSrcObject = window.__evidenceMediaSrcObject || [];
                            window.__evidenceMediaSrcObject.push({
                                tag: this.tagName,
                                ctor: v && v.constructor ? v.constructor.name : 'null',
                                ts: new Date().toISOString(),
                            });
                        } catch(e) {}
                        return _origSO.call(this, v);
                    },
                    configurable: true,
                });
            }
        } catch(e) {}
    })();

    // --- fetch() / XHR stream URL capture ---
    // Some CDNs are talked to only through fetch() with short-lived tokens that
    // never leave the Performance Observer's resource timing (timing buffer
    // gets rotated). Recording at the call site gives us the URL at least once.
    (function() {
        if (window._fetchHooked) return;
        window._fetchHooked = true;
        var _origFetch = window.fetch;
        window.fetch = function(input, init) {
            try {
                var u = (typeof input === 'string') ? input : (input && input.url) || '';
                if (u) {
                    window.__evidenceFetchLog = window.__evidenceFetchLog || [];
                    window.__evidenceFetchLog.push({ url: String(u), ts: Date.now() });
                }
            } catch(e) {}
            return _origFetch.apply(this, arguments);
        };
        try { window.fetch.toString = _origFetch.toString.bind(_origFetch); } catch(e) {}

        try {
            var _origOpen = XMLHttpRequest.prototype.open;
            XMLHttpRequest.prototype.open = function(method, url) {
                try {
                    window.__evidenceXhrLog = window.__evidenceXhrLog || [];
                    window.__evidenceXhrLog.push({ url: String(url || ''), method: String(method||''), ts: Date.now() });
                } catch(e) {}
                return _origOpen.apply(this, arguments);
            };
        } catch(e) {}
    })();

    // --- Service Worker fetch bridge ---
    // When a page registers a SW that intercepts media fetches, the SW's own
    // network activity is invisible to DevTools-style observers. Subscribing
    // to the sw controller's message channel gives us a best-effort hook —
    // many players actually post a READY/STREAM_URL message back to the page.
    (function() {
        try {
            if (!navigator.serviceWorker) return;
            navigator.serviceWorker.addEventListener('message', function(evt) {
                try {
                    window.__evidenceSwMessages = window.__evidenceSwMessages || [];
                    var d = evt.data;
                    window.__evidenceSwMessages.push({
                        data: typeof d === 'string' ? d.slice(0, 500) :
                              (d ? JSON.stringify(d).slice(0, 500) : ''),
                        ts: Date.now(),
                    });
                } catch(e) {}
            });
        } catch(e) {}
    })();

    // --- WebSocket stream URL capture (wss:// for low-latency real-time sports) ---
    // Tracks binary vs text frames: media streams always send binary (ArrayBuffer/Blob),
    // signaling sockets (WebRTC SDP, chat, notifications) only send JSON text.
    if (window.WebSocket) {
        const _OrigWS = window.WebSocket;
        window.WebSocket = function(url, protocols) {
            const ws = protocols ? new _OrigWS(url, protocols) : new _OrigWS(url);
            try {
                const urlStr = String(url);
                if (urlStr.startsWith('wss://') || urlStr.startsWith('ws://')) {
                    window.__evidenceWSStreams = window.__evidenceWSStreams || [];
                    const entry = { url: urlStr, ts: new Date().toISOString(), binaryFrames: 0, textFrames: 0 };
                    window.__evidenceWSStreams.push(entry);
                    ws.addEventListener('message', function(evt) {
                        try {
                            if (evt.data instanceof ArrayBuffer) {
                                entry.binaryFrames++;
                                // MPEG-TS sync byte 0x47: Low-Latency HLS sends binary .ts chunks
                                // over WebSocket. byteLength > 188 (one TS packet) confirms media.
                                if (evt.data.byteLength > 188) {
                                    var arr = new Uint8Array(evt.data);
                                    if (arr[0] === 0x47) {
                                        entry.mpegts = true;
                                        entry.type = 'mpegts_binary';
                                    }
                                }
                            } else if (evt.data instanceof Blob) {
                                entry.binaryFrames++;
                            } else {
                                entry.textFrames++;
                            }
                        } catch(e) {}
                    });
                }
            } catch(e) {}
            return ws;
        };
        window.WebSocket.prototype = _OrigWS.prototype;
        window.WebSocket.CONNECTING = _OrigWS.CONNECTING;
        window.WebSocket.OPEN       = _OrigWS.OPEN;
        window.WebSocket.CLOSING    = _OrigWS.CLOSING;
        window.WebSocket.CLOSED     = _OrigWS.CLOSED;
    }

    // --- WebRTC P2P Stream Interception ---
    // Modern pirate players use RTCPeerConnection for browser-to-browser P2P streams
    // that never appear in XHR/fetch traffic. We hook the constructor to capture ICE
    // candidates (contain CDN server IPs) and data-channel URL leaks.
    (function() {
        if (!window.RTCPeerConnection) return;
        var _OrigRTC = window.RTCPeerConnection;
        function _PatchedRTC(config, constraints) {
            var pc = constraints ? new _OrigRTC(config, constraints) : new _OrigRTC(config);
            window.__evidenceWebRTC = window.__evidenceWebRTC || [];
            // Capture ICE candidates — contain actual relay/TURN server IPs
            pc.addEventListener('icecandidate', function(ev) {
                if (!ev.candidate) return;
                var cand = ev.candidate.candidate || '';
                var _ipRe = new RegExp('(\\\\d{1,3}\\\\.\\\\d{1,3}\\\\.\\\\d{1,3}\\\\.\\\\d{1,3})');
                var ip = (_ipRe.exec(cand)||[])[1] || null;
                window.__evidenceWebRTC.push({type:'ice', candidate:cand.slice(0,200), ip:ip, ts:new Date().toISOString()});
            });
            // Capture SDP — contains codec/media-line info
            var _origSLD = pc.setLocalDescription.bind(pc);
            pc.setLocalDescription = function(desc) {
                if (desc && desc.sdp) {
                    var lines = desc.sdp.split('\n').filter(function(l){ return /^[mac]=/.test(l); }).slice(0,8);
                    window.__evidenceWebRTC.push({type:'sdp', media_lines:lines, ts:new Date().toISOString()});
                }
                return _origSLD(desc);
            };
            // Data channel URL intercept — some P2P players pass HLS segment URLs via data channel
            var _origCDC = pc.createDataChannel.bind(pc);
            pc.createDataChannel = function(label, opts) {
                var dc = _origCDC(label, opts);
                window.__evidenceWebRTC.push({type:'datachannel', label:label, ts:new Date().toISOString()});
                dc.addEventListener('message', function(ev) {
                    if (typeof ev.data !== 'string') return;
                    var _urlRe = new RegExp('https?://[^\\s"\'<>\\x00]{10,}','g');
                    var urls = ev.data.match(_urlRe);
                    if (urls) window.__evidenceWebRTC.push({type:'dc_urls', label:label, urls:urls.slice(0,6), ts:new Date().toISOString()});
                });
                return dc;
            };
            return pc;
        }
        _PatchedRTC.prototype = _OrigRTC.prototype;
        try { _PatchedRTC.toString = _OrigRTC.toString.bind(_OrigRTC); } catch(e) {}
        window.RTCPeerConnection = _PatchedRTC;
    })();

    // --- WebAssembly Memory Hook ---
    // Pirates hide HLS manifest URLs inside compiled WASM modules. We hook
    // WebAssembly.instantiate to scan exported memory for HTTP URL patterns.
    (function() {
        if (!window.WebAssembly) return;
        var _scanInstance = function(result, label) {
            try {
                var instance = result && result.instance ? result.instance : result;
                window.__evidenceWASM = window.__evidenceWASM || [];
                var entry = { module: label, ts: new Date().toISOString(), urls: [] };
                // Scan exported linear memory (first 512KB) for URL strings
                if (instance && instance.exports && instance.exports.memory) {
                    var mem = new Uint8Array(instance.exports.memory.buffer, 0, Math.min(instance.exports.memory.buffer.byteLength, 524288));
                    var chunk = ''; var urls = [];
                    for (var i = 0; i < mem.length; i++) {
                        var b = mem[i];
                        if (b >= 32 && b < 127) {
                            chunk += String.fromCharCode(b);
                        } else {
                            if (chunk.length > 12) {
                                var _wRe = new RegExp('https?://[^\\s"\'<>\\x00]{10,}','g');
                    var m = chunk.match(_wRe);
                                if (m) urls = urls.concat(m);
                            }
                            chunk = '';
                            if (urls.length >= 8) break;
                        }
                    }
                    entry.urls = urls.slice(0, 8);
                }
                window.__evidenceWASM.push(entry);
            } catch(e) {}
        };
        var _origInst = WebAssembly.instantiate;
        WebAssembly.instantiate = function(src, imp) {
            return _origInst(src, imp).then(function(r){ _scanInstance(r,'instantiate'); return r; });
        };
        if (WebAssembly.instantiateStreaming) {
            var _origIS = WebAssembly.instantiateStreaming;
            WebAssembly.instantiateStreaming = function(src, imp) {
                return _origIS(src, imp).then(function(r){ _scanInstance(r,'instantiateStreaming'); return r; });
            };
        }
    })();

    // --- Playerjs intercept (cricket sites: crichd, smartcric, touchcric, crictime) ---
    // Playerjs encodes stream URLs as base64: playerjs.file("aHR0cHM6...") or Playerjs({file:...})
    // We proxy the global before the real script loads via MutationObserver.
    (function() {
        function _b64tryDecode(s) {
            try {
                var d = atob(s);
                if (d && (d.startsWith('http') || d.startsWith('//'))) return d.startsWith('//') ? 'https:' + d : d;
            } catch(e) {}
            return s.startsWith('http') ? s : null;
        }
        function _capturePlayerjs(fileArg) {
            var url = null;
            if (typeof fileArg === 'string' && fileArg.length > 15) {
                url = _b64tryDecode(fileArg);
            } else if (fileArg && typeof fileArg === 'object') {
                var f = fileArg.file || fileArg.src || fileArg.url || '';
                if (f) url = _b64tryDecode(f);
            }
            if (url) {
                window.__evidenceJSStreams = window.__evidenceJSStreams || [];
                window.__evidenceJSStreams.push({ key: 'playerjs', value: url });
            }
        }
        // Intercept Playerjs constructor (called as new Playerjs("id", {file:...}))
        var _OrigPlayerjs = window.Playerjs;
        Object.defineProperty(window, 'Playerjs', {
            configurable: true,
            get: function() { return _OrigPlayerjs; },
            set: function(fn) {
                _OrigPlayerjs = function() {
                    try {
                        var args = Array.from(arguments);
                        // args[1] is usually the config object
                        if (args[1]) _capturePlayerjs(args[1]);
                        else if (args[0] && typeof args[0] === 'object') _capturePlayerjs(args[0]);
                    } catch(e) {}
                    return fn ? fn.apply(this, arguments) : undefined;
                };
                try { _OrigPlayerjs.prototype = fn.prototype; } catch(e) {}
            }
        });
        // Intercept playerjs.file() call (lowercase variant used on many sites)
        var _origPlayerjs2 = window.playerjs;
        Object.defineProperty(window, 'playerjs', {
            configurable: true,
            get: function() { return _origPlayerjs2; },
            set: function(fn) {
                _origPlayerjs2 = fn;
                if (fn && typeof fn === 'function' && !fn.__pjPatched) {
                    var _origFile = fn.file;
                    fn.file = function(src) { _capturePlayerjs(src); return _origFile ? _origFile.call(fn, src) : undefined; };
                    fn.__pjPatched = true;
                }
            }
        });
    })();

    // --- JavaScript stream URL scanner (window.* deep scan) ---
    setTimeout(function() {
        try {
            var found = [];
            var patterns = ['.m3u8', '.mpd', '/hls/', '/dash/', '.m4s', 'chunklist'];
            function scanObj(obj, depth) {
                if (depth > 3 || !obj || typeof obj !== 'object') return;
                Object.keys(obj).forEach(function(k) {
                    try {
                        var v = obj[k];
                        if (typeof v === 'string' && v.length > 15 && v.length < 500) {
                            if ((v.startsWith('http://') || v.startsWith('https://') || v.startsWith('wss://') || v.startsWith('ws://')) &&
                                patterns.some(function(p){ return v.toLowerCase().includes(p); })) {
                                found.push({ key: k, value: v });
                            }
                        } else if (typeof v === 'object' && v !== null) {
                            scanObj(v, depth + 1);
                        }
                    } catch(e) {}
                });
            }
            scanObj(window, 0);
            // Also scan data-file attributes (crichd pattern)
            document.querySelectorAll('[data-file],[data-src],[data-url],[data-stream]').forEach(function(el) {
                var val = el.getAttribute('data-file') || el.getAttribute('data-src') ||
                          el.getAttribute('data-url') || el.getAttribute('data-stream') || '';
                if (val && val.length > 15) {
                    try {
                        var decoded = atob(val);
                        if (decoded.startsWith('http')) val = decoded;
                    } catch(e) {}
                    if (val.startsWith('http') && patterns.some(function(p){ return val.toLowerCase().includes(p); })) {
                        found.push({ key: 'data-attr', value: val });
                    }
                }
            });
            if (found.length) {
                window.__evidenceJSStreams = window.__evidenceJSStreams || [];
                window.__evidenceJSStreams = window.__evidenceJSStreams.concat(found);
            }
        } catch(e) {}
    }, 3000);
})();
"""

# ── Evidence overlay injected after capture ───────────────────────────────────
_OVERLAY_JS = """
(function() {
    if (document.getElementById('__evidence_overlay')) return;

    const urls   = window.__detectedStreamUrls || [];
    const blobs  = window.__evidenceBlobStreams || [];
    const mse    = window.__evidenceMSE || [];
    const jsUrls = window.__evidenceJSStreams || [];

    const panel = document.createElement('div');
    panel.id = '__evidence_overlay';
    panel.style.cssText = [
        'position:fixed', 'top:10px', 'right:10px', 'z-index:2147483647',
        'background:rgba(10,10,10,0.92)', 'color:#00ff88',
        'font:12px/1.5 monospace', 'padding:12px 16px', 'border-radius:8px',
        'border:1.5px solid #00ff88', 'max-width:520px', 'max-height:80vh',
        'overflow-y:auto', 'box-shadow:0 4px 24px rgba(0,255,136,0.15)',
        'pointer-events:none'
    ].join(';');

    const ts = new Date().toUTCString();
    let html = '<b style="color:#fff;font-size:13px">&#9654; STREAM EVIDENCE CAPTURE</b><br>';
    html += '<span style="color:#aaa;font-size:10px">' + ts + '</span>';
    html += '<hr style="border-color:#333;margin:6px 0">';
    html += '<b style="color:#ffcc00">Page:</b> <span style="color:#fff">' + location.href + '</span><br><br>';

    if (urls.length > 0) {
        html += '<b style="color:#ff6b6b">&#9726; Network Streams (' + urls.length + ')</b><br>';
        urls.forEach(function(u, i) {
            html += '<span style="color:#aaa">[' + (i+1) + ']</span> ';
            html += '<span style="color:#00ff88">' + u + '</span><br>';
        });
    } else {
        html += '<span style="color:#888">No HLS/DASH requests detected yet</span><br>';
    }

    if (blobs.length > 0) {
        html += '<br><b style="color:#ff6b6b">&#9726; Blob/MSE Streams (' + blobs.length + ')</b><br>';
        blobs.forEach(function(b, i) {
            html += '<span style="color:#aaa">[' + (i+1) + ']</span> ';
            html += '<span style="color:#ffaa00">' + b.blobUrl + '</span>';
            html += ' <span style="color:#888">(' + b.type + ')</span><br>';
        });
    }

    if (mse.length > 0) {
        html += '<br><b style="color:#ff6b6b">&#9726; MSE Codecs (' + mse.length + ')</b><br>';
        mse.forEach(function(m) {
            html += '<span style="color:#aaa;font-size:10px">' + m.mimeType + '</span><br>';
        });
    }

    if (jsUrls.length > 0) {
        html += '<br><b style="color:#ff6b6b">&#9726; JS Variable Streams (' + jsUrls.length + ')</b><br>';
        jsUrls.forEach(function(j) {
            html += '<span style="color:#aaa">' + j.key + ':</span> ';
            html += '<span style="color:#00ccff">' + j.value + '</span><br>';
        });
    }

    html += '<hr style="border-color:#333;margin:6px 0">';
    html += '<span style="color:#888;font-size:10px">Evidence collection tool — for authorised antipiracy use</span>';
    panel.innerHTML = html;
    document.body.appendChild(panel);
})();
"""


# ── Humanized interaction ─────────────────────────────────────────────────────
# Replaces robotic fixed sleeps with jittered scroll/move/dwell patterns so that
# signal-based anti-bot (Akamai Pixel, PerimeterX Human Challenge, CF Interaction
# score) sees a "real" session even in headless mode.
async def _humanize_page(page: Page, seed: str | None = None, aggressive: bool = False) -> None:
    """Perform a short burst of human-like reading/scroll/movement.
    Non-fatal if any step errors (e.g. page navigated away mid-interaction)."""
    import random as _rnd
    rng = _rnd.Random(seed) if seed else _rnd

    try:
        # Random mouse wiggle — draws a tiny curve, not a straight line.
        vp = await page.evaluate("() => ({w: window.innerWidth, h: window.innerHeight})")
        w, h = int(vp.get("w", 1280)), int(vp.get("h", 900))
        for _ in range(rng.randint(3, 6)):
            x = rng.randint(int(w * 0.2), int(w * 0.8))
            y = rng.randint(int(h * 0.2), int(h * 0.8))
            await page.mouse.move(x, y, steps=rng.randint(5, 15))
            await asyncio.sleep(rng.uniform(0.12, 0.35))
    except Exception:
        pass

    # Progressive scroll — readers pause, scroll a bit, pause again.
    try:
        steps = rng.randint(3, 7) if not aggressive else rng.randint(6, 12)
        for _ in range(steps):
            dy = rng.randint(200, 600)
            await page.evaluate("(dy) => window.scrollBy({top: dy, behavior: 'smooth'})", dy)
            await asyncio.sleep(rng.uniform(0.4, 1.1))
        # Scroll back up a little — real users don't scroll only forward.
        await page.evaluate("() => window.scrollBy({top: -200, behavior: 'smooth'})")
        await asyncio.sleep(rng.uniform(0.3, 0.8))
    except Exception:
        pass

    # Occasional keyboard activity — arrow-down scroll simulating reading.
    try:
        if rng.random() < 0.4:
            for _ in range(rng.randint(2, 5)):
                await page.keyboard.press("ArrowDown")
                await asyncio.sleep(rng.uniform(0.12, 0.38))
    except Exception:
        pass


# ── JS challenge detector (Cloudflare / hCaptcha / Turnstile / Akamai BM) ────
_CHALLENGE_SELECTORS = (
    # Cloudflare JS challenge / Turnstile
    "#cf-challenge-running", "#challenge-running", "#cf-chl-widget",
    ".cf-browser-verification", ".cf-turnstile", "#challenge-form",
    "iframe[src*='challenges.cloudflare.com']",
    # hCaptcha
    "iframe[src*='hcaptcha.com']", ".h-captcha", "#h-captcha",
    # reCAPTCHA
    "iframe[src*='recaptcha']", ".g-recaptcha",
    # DataDome
    "#cmsg", "iframe[src*='datadome']",
    # PerimeterX
    "#px-captcha", "iframe[src*='perimeterx']",
    # Generic "Please enable JS / Checking your browser"
    "[data-testid='challenge-widget']",
)

async def _detect_js_challenge(page: Page) -> dict | None:
    """Return {kind, selector, title} if a challenge is on-screen, else None."""
    try:
        title = (await page.title()) or ""
    except Exception:
        title = ""
    title_low = title.lower()

    challenge_titles = (
        "just a moment", "attention required", "checking your browser",
        "access denied", "cloudflare", "verify you are human",
        "pardon our interruption", "security check",
    )
    if any(t in title_low for t in challenge_titles):
        return {"kind": "title", "selector": None, "title": title}

    for sel in _CHALLENGE_SELECTORS:
        try:
            el = await page.query_selector(sel)
            if el:
                kind = "cloudflare" if "cf" in sel or "cloudflare" in sel or "turnstile" in sel else \
                       "hcaptcha"   if "hcaptcha" in sel or "h-captcha" in sel else \
                       "recaptcha"  if "recaptcha" in sel else \
                       "datadome"   if "datadome" in sel or "cmsg" in sel else \
                       "perimeterx" if "perimeterx" in sel or "px-captcha" in sel else \
                       "generic"
                return {"kind": kind, "selector": sel, "title": title}
        except Exception:
            continue
    return None


async def _wait_for_challenge_resolution(page: Page, max_seconds: int = 20) -> bool:
    """Poll every 1s until the challenge clears or the timeout hits.
    Cloudflare's interstitial auto-resolves in ~5s for most bot-score thresholds
    when fingerprint + IP + TLS handshake all look clean. Returns True if cleared."""
    deadline = _time.monotonic() + max_seconds
    while _time.monotonic() < deadline:
        det = await _detect_js_challenge(page)
        if det is None:
            return True
        await asyncio.sleep(1)
    return False


# ── Iframe chain explorer ─────────────────────────────────────────────────────
async def _explore_iframe_chain(
    page:      Page,
    seen_urls: set[str],
    depth:     int = 0,
    max_depth: int = 4,
) -> list[IframeSource]:
    """
    Truly recursive iframe exploration via frame.child_frames.
    Traverses the full frame tree (not just page.frames flat list) so multi-hop
    embed chains (player → ads-bypass → actual CDN iframe) are all captured.
    """
    return await _explore_frame(page.main_frame, page.url, seen_urls, depth=0, max_depth=max_depth)


async def _inspect_iframe_candidates(page: Page) -> dict:
    """
    Human-style inspect workflow:
      1. Enumerate visible iframes from rendered DOM
      2. Score which iframe is most likely the stream selector / player wrapper
      3. Extract iframe tag + src + nearby context for evidence

    Returns:
      {
        "candidates": [...],
        "selected": {...} | None,
      }
    """
    try:
        payload = await page.evaluate(r"""() => {
            const STREAM_RE = /\b(video|stream|watch|play|player|server|source|mirror|channel|embed|live|hd)\b/i;
            const iframeInfo = [];
            document.querySelectorAll('iframe').forEach((el, idx) => {
                try {
                    const rect = el.getBoundingClientRect();
                    const visible = rect.width > 40 && rect.height > 40;
                    const src = el.getAttribute('src') || '';
                    const title = el.getAttribute('title') || '';
                    const id = el.id || '';
                    const name = el.getAttribute('name') || '';
                    const cls = (el.className || '').toString();
                    const allow = el.getAttribute('allow') || '';
                    const sandbox = el.getAttribute('sandbox') || '';
                    const parent = el.parentElement;
                    const parentText = ((parent?.innerText || parent?.textContent || '') + ' ' +
                                        (parent?.previousElementSibling?.innerText || '') + ' ' +
                                        (parent?.closest('section,article,div,main')?.innerText || ''))
                                        .replace(/\s+/g, ' ').trim().slice(0, 240);
                    const attrText = [src, title, id, name, cls, allow, sandbox, parentText].join(' ');
                    let score = 0;
                    if (visible) score += 6;
                    if (rect.width >= 300 && rect.height >= 180) score += 6;
                    if (STREAM_RE.test(attrText)) score += 10;
                    if (/server\s*\d+|video\s*\d+|source\s*\d+|mirror\s*\d+|channel\s*\d+/i.test(attrText)) score += 10;
                    if (src && !/about:blank|about:srcdoc/i.test(src)) score += 6;
                    if (/doubleclick|googlesyndication|adservice|pop|bet|casino|tracker|analytics/i.test(src)) score -= 18;
                    iframeInfo.push({
                        index: idx,
                        src,
                        title,
                        id,
                        name,
                        class_name: cls,
                        allow,
                        sandbox,
                        visible,
                        width: Math.round(rect.width),
                        height: Math.round(rect.height),
                        parent_text: parentText,
                        outer_html: (el.outerHTML || '').slice(0, 1200),
                        score,
                    });
                } catch(e) {}
            });
            iframeInfo.sort((a, b) => (b.score - a.score) || (b.width * b.height - a.width * a.height));
            return iframeInfo;
        }""")
    except Exception:
        payload = []

    selected = payload[0] if payload else None
    return {
        "candidates": payload[:12],
        "selected": selected,
    }


async def _search_blob_in_dom_and_frames(page: Page) -> list[dict]:
    """
    Human fallback after iframe search fails:
      - Ctrl+F for blob in Elements / Sources equivalent
      - search current document and child frames for blob URLs
    """
    found: list[dict] = []
    seen: set[str] = set()

    async def _scan_frame(frame, scope: str) -> None:
        try:
            frame_payload = await frame.evaluate(r"""() => {
                const html = document.documentElement?.outerHTML || '';
                const body = document.body?.innerText || '';
                const scripts = Array.from(document.scripts || []).map(s => s.textContent || '').join('\n');
                const blobRe = /blob:[a-z0-9+.-]+\/[a-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+/ig;
                const hits = [];
                const collect = (src, kind) => {
                    const matches = src.match(blobRe) || [];
                    matches.forEach(m => hits.push({ url: m, kind }));
                };
                collect(html, 'html');
                collect(body, 'text');
                collect(scripts, 'script');
                return hits.slice(0, 40);
            }""")
        except Exception:
            frame_payload = []
        for item in frame_payload or []:
            url = item.get("url", "")
            if url and url not in seen:
                seen.add(url)
                found.append({
                    "url": url,
                    "kind": item.get("kind", "blob_search"),
                    "frame_url": frame.url or page.url,
                    "scope": scope,
                })

    await _scan_frame(page.main_frame, "main_frame")
    for idx, frame in enumerate(page.frames):
        if frame == page.main_frame:
            continue
        await _scan_frame(frame, f"child_frame_{idx}")

    return found


async def _explore_frame(
    frame,
    parent_url: str,
    seen_urls:  set[str],
    depth:      int,
    max_depth:  int,
) -> list[IframeSource]:
    """Recursive helper — walks frame.child_frames at each level."""
    if depth >= max_depth:
        return []

    sources: list[IframeSource] = []

    try:
        for child in frame.child_frames:
            frame_url = child.url
            if not frame_url or frame_url in ("about:blank", "about:srcdoc", ""):
                continue
            if frame_url in seen_urls:
                continue
            seen_urls.add(frame_url)

            iframe_info = IframeSource(src=frame_url, depth=depth, parent_url=parent_url)

            try:
                payload = await child.evaluate("""() => {
                    const videos = document.querySelectorAll('video, source');
                    const srcs   = Array.from(videos).map(el => el.currentSrc || el.src || '').filter(Boolean);
                    return {
                        hasVideo:    videos.length > 0,
                        videoSrcs:   srcs,
                        blobStreams: window.__evidenceBlobStreams || [],
                        mseCodecs:   window.__evidenceMSE        || [],
                        jsStreams:   (window.__evidenceJSStreams  || []).map(e => e.value || '').filter(Boolean),
                    };
                }""")
                iframe_info.has_video    = payload.get("hasVideo", False)
                iframe_info.blob_streams = payload.get("blobStreams", [])

                for vsrc in payload.get("videoSrcs", []):
                    if vsrc.startswith(("http://", "https://", "blob:", "wss://", "ws://")) and any(p in vsrc.lower() for p in _STREAM_URL_PATTERNS):
                        iframe_info.inner_stream_urls.append(vsrc)
                for jsurl in payload.get("jsStreams", []):
                    if (jsurl.startswith(("http://", "https://", "blob:", "wss://", "ws://"))
                            and any(p in jsurl.lower() for p in _STREAM_URL_PATTERNS)
                            and jsurl not in iframe_info.inner_stream_urls):
                        iframe_info.inner_stream_urls.append(jsurl)

                # blob: iframe deep scan — some players wrap the real player in a
                # Blob URL iframe. Read its innerHTML and regex-scan for stream URLs.
                if frame_url.startswith("blob:"):
                    try:
                        from .source_navigator import extract_streams_from_source
                        blob_html = await child.evaluate(
                            "() => document.documentElement?.innerHTML || ''"
                        )
                        if blob_html:
                            inner_streams = extract_streams_from_source(blob_html)
                            for iu in inner_streams:
                                if iu not in iframe_info.inner_stream_urls:
                                    iframe_info.inner_stream_urls.append(iu)
                            if inner_streams:
                                logger.info(
                                    f"  [iframe d={depth}] blob: iframe yielded "
                                    f"{len(inner_streams)} stream URL(s) via source scan"
                                )
                    except Exception:
                        pass

                logger.info(
                    f"  [iframe d={depth}] {frame_url[:80]} "
                    f"hasVideo={iframe_info.has_video} streams={len(iframe_info.inner_stream_urls)}"
                )
            except Exception:
                pass

            sources.append(iframe_info)

            # ▶ Recurse into this frame's own children
            child_sources = await _explore_frame(
                child, frame_url, seen_urls, depth + 1, max_depth
            )
            sources.extend(child_sources)

    except Exception as e:
        logger.warning(f"[iframe explorer] Error at depth {depth}: {e}")

    return sources


async def collect_page_evidence(
    url: str,
    case_id: str,
    screenshots_dir: str = "screenshots",
    target_info: dict | None = None,
    headed_mode: bool | None = None,
    skip_live_check: bool | None = None,
) -> dict:
    """
    Visit a URL and collect full evidence:
      - Network stream requests + iframe exploration + blob/MSE/JS detection
      - LLM navigation to find the stream player
      - LLM verification of each stream by playing it
      - Screenshots + overlay

    Returns dict with all collected evidence.
    """
    if screenshots_dir == "screenshots":
        _, screenshots_path_obj, _ = ensure_domain_result_dirs(url)
        screenshots_dir = str(screenshots_path_obj)
    else:
        Path(screenshots_dir).mkdir(parents=True, exist_ok=True)

    result = {
        "url": url,
        "final_url": url,
        "page_title": None,
        "screenshots": [],
        "observed_stream_requests": [],
        "blob_streams_detected": [],
        "mse_codecs_detected": [],
        "js_stream_vars": [],
        "iframe_sources": [],
        "iframe_inspection": {"candidates": [], "selected": None},
        "dom_blob_search_results": [],
        "stream_verification_results": [],
        "visible_text_sample": "",
        "infringing_content_visible": False,
        "confirmed_match": False,
        "confirmed_stream_url": None,
        "live_verified_count": 0,
        "desktop_screenshot_captured": False,
        "desktop_screenshot_path": None,
        "player_error": None,
        "error": None,
        "navigation": {},
        # Gemini intelligence features
        "ad_networks_detected": [],        # Money Trail: ad/gambling sponsors
        "stream_context_vault": {},        # Context Vault: exact headers per stream URL
        "bitrate_forensic": {},            # Bitrate: Mbps per stream (legal proof of active transmission)
        # Supreme layer
        "webrtc_evidence": [],             # WebRTC P2P: ICE candidates, SDP, data-channel URLs
        "wasm_evidence": [],               # WASM memory scan: URLs extracted from binary modules
        "popup_evidence": [],              # window.open() intercepts — popunder ad evidence
        "economic_forensics": {},          # Crypto wallets, UPI IDs, betting affiliate IDs
        "indian_nexus": {},                # Telegram groups, WhatsApp links, regional language
        "manifest_segment_cdns": [],       # CDN domains extracted from m3u8 manifest lines
        "console_errors": [],              # console.error/warn from player JS (token expired, etc.)
    }

    # Effective skip_live_check: caller override takes priority over settings
    _effective_skip_live = skip_live_check if skip_live_check is not None else settings.skip_live_check

    _seen: dict[str, ObservedNetworkRequest] = {}
    _seen_iframe_urls: set[str] = set()

    # ── Cookie persistence helpers ────────────────────────────────────────────
    # Saves/loads Playwright session cookies per domain so retries and future
    # visits skip popup/age-verification flows that were already completed.
    def _cookie_path() -> Path:
        raw_domain = urlparse(url).netloc
        # Sanitize: keep only safe filename chars (alnum, dot, hyphen) to prevent
        # path traversal or filesystem issues with unusual domain names / IDN
        safe_domain = re.sub(r"[^A-Za-z0-9.\-]", "_", raw_domain)[:80]
        _, _, reports_dir = ensure_domain_result_dirs(url)
        return reports_dir / f"session_cookies_{safe_domain}.json"

    async def _save_session_cookies(ctx: BrowserContext) -> None:
        try:
            cookies = await ctx.cookies()
            if cookies:
                _cookie_path().write_text(json.dumps(cookies, ensure_ascii=False), encoding="utf-8")
                logger.debug(f"[{case_id}] Session cookies saved ({len(cookies)} cookies)")
        except Exception as _e:
            logger.debug(f"[{case_id}] Cookie save failed: {_e}")

    async def _load_session_cookies(ctx: BrowserContext) -> int:
        cpath = _cookie_path()
        if not cpath.exists():
            return 0
        try:
            cookies = json.loads(cpath.read_text(encoding="utf-8"))
            if cookies:
                await ctx.add_cookies(cookies)
                logger.info(f"[{case_id}] Loaded {len(cookies)} saved session cookies")
                return len(cookies)
        except Exception as _e:
            logger.debug(f"[{case_id}] Cookie load failed: {_e}")
        return 0

    # ── Money Trail: known ad/gambling network patterns ───────────────────────
    _AD_NETWORK_PATTERNS = (
        "propellerads", "1xbet", "adsterra", "traffjunky", "exoclick",
        "juicyads", "trafficjunky", "popads", "popcash", "hilltopads",
        "revcontent", "outbrain", "taboola", "adnium", "pushground",
        "betway", "bet365", "parimatch", "melbet", "22bet", "linebet",
    )
    _ad_seen: set[str] = set()

    # ── Bitrate tracking: fragment sizes over time ────────────────────────────
    _fragment_log: list[tuple[float, str, int]] = []  # (monotonic_ts, url, bytes)

    def _is_stream_url(req_url: str) -> bool:
        if not req_url.startswith(("http://", "https://", "blob:", "wss://", "ws://")):
            return False  # reject HLS.js event names, bare strings, etc.
        low = req_url.lower()
        host = urlparse(low).netloc or ""
        # Reject affiliate/ad/popunder hosts outright — they serve "hero" demo videos
        # (.mp4/.webm with video/* Content-Type) that look like streams but are ads.
        if host and any(
            host == d or host.endswith("." + d) for d in _NON_STREAM_DOMAINS
        ):
            return False
        path = urlparse(low).path or ""
        if any(path.endswith(ext) for ext in _NON_STREAM_EXTENSIONS):
            return False
        if any(hint in low for hint in _NON_STREAM_URL_HINTS):
            return False
        return any(p in low for p in _STREAM_URL_PATTERNS)

    def _is_stream_content_type(ct: str) -> bool:
        low = ct.lower()
        return any(t in low for t in _STREAM_CONTENT_TYPES)

    def _is_octet_stream_ct(ct: str) -> bool:
        low = ct.lower()
        return any(t in low for t in _STREAM_CONTENT_TYPES_OCTET)

    def _has_strong_url_signal(low_url: str) -> bool:
        return any(p in low_url for p in _STREAM_URL_PATTERNS_STRONG)

    def _has_weak_url_signal(low_url: str) -> bool:
        return any(p in low_url for p in _STREAM_URL_PATTERNS_WEAK)

    def _has_confirmed_stream() -> bool:
        """
        True only when at least one seen request carries a HIGH-confidence
        stream signal. Prevents premature "stream found" exits triggered by
        weak URL patterns (e.g. `/cdn/`, `/download/`, `/get/`) that merely
        happen to be part of asset paths like `/cdn/app.js`.

        A confirmed stream has:
          - Strong URL pattern hit (.m3u8/.mpd/.ts/known embed CDN), OR
          - Streaming content-type (application/vnd.apple.mpegurl, video/*,
            application/dash+xml, audio/mp4 etc.), OR
          - Weak URL pattern PAIRED with a streaming content-type
            (i.e. BOTH signals present — corroborated).
          - iframe video src / MSE / service-worker / source-code tag —
            these are strong signals by source, not pattern.

        Weak URL alone is NEVER enough.
        """
        for req in _seen.values():
            low_url = (req.url or "").lower()
            low_ct = (req.content_type or "").lower()
            src = (getattr(req, "source", "") or "").lower()
            # Strong sources from observation layer
            if src in ("mse", "iframe", "source_code", "service_worker", "blob"):
                return True
            if req.resource_type in ("iframe_video_src", "js_variable", "websocket"):
                return True
            # HTTP-level strong signals
            if _is_stream_content_type(low_ct):
                return True
            if _has_strong_url_signal(low_url):
                return True
            # Corroborated weak: weak URL + octet-stream content-type
            if _has_weak_url_signal(low_url) and _is_octet_stream_ct(low_ct):
                return True
        return False

    def _candidate_stream_requests() -> list[ObservedNetworkRequest]:
        out: list[ObservedNetworkRequest] = []
        for req in _seen.values():
            low_url = req.url.lower()
            low_ct = (req.content_type or "").lower()
            path = urlparse(low_url).path or ""
            host = urlparse(low_url).netloc or ""
            # Belt-and-suspenders: reject ad/affiliate popunder hosts here as well,
            # in case a URL slipped past _is_stream_url via content-type only.
            if host and any(host == d or host.endswith("." + d) for d in _NON_STREAM_DOMAINS):
                continue
            if req.status_code and req.status_code >= 400 and ("text/html" in low_ct or "application/json" in low_ct):
                continue
            if "text/html" in low_ct and not req.url.startswith("blob:"):
                continue
            if any(path.endswith(ext) for ext in _NON_STREAM_EXTENSIONS):
                continue
            if any(hint in low_url for hint in _NON_STREAM_URL_HINTS):
                continue

            # Assign detection_confidence tier before appending
            if req.url.startswith("blob:"):
                req.detection_confidence = "HIGH"
                out.append(req)
                continue
            if _is_stream_content_type(low_ct) and any(p in low_url for p in (".m3u8", ".mpd", "chunklist", "playlist")):
                req.detection_confidence = "HIGH"   # manifest + media content-type
                out.append(req)
                continue
            if _is_stream_content_type(low_ct):
                req.detection_confidence = "MEDIUM"  # media CT but generic URL
                out.append(req)
                continue
            # octet-stream: accept only if URL also hints at media/streaming — avoids
            # pulling ZIPs, installers, and arbitrary binaries into the stream list.
            if _is_octet_stream_ct(low_ct) and (_has_strong_url_signal(low_url) or _has_weak_url_signal(low_url)):
                req.detection_confidence = "LOW"
                out.append(req)
                continue
            if any(p in low_url for p in (".m3u8", ".mpd", ".m4s", ".cmf", "chunklist")):
                req.detection_confidence = "HIGH"    # clear manifest extension
                out.append(req)
                continue
            if ".ts" in low_url:
                req.detection_confidence = "MEDIUM"  # segment, not manifest
                out.append(req)
                continue
            if req.resource_type in ("iframe_video_src", "js_variable", "websocket") and _is_stream_url(req.url):
                req.detection_confidence = "MEDIUM"
                out.append(req)
                continue
            # Strong URL pattern alone qualifies. Weak patterns require a corroborating
            # signal (media resource_type or a piracy-CDN ref header, etc.) — this is
            # captured by resource_type=="media"/"xhr" with an octet content-type above.
            if _has_strong_url_signal(low_url):
                req.detection_confidence = "LOW"
                out.append(req)
                continue
            # Drop weak-only matches entirely (was producing `/get/ads/`, `/download/font.woff` noise).
        # Sort so downstream budgets consume HIGH first, then MEDIUM, then LOW.
        _rank = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
        out.sort(key=lambda r: _rank.get(r.detection_confidence or "LOW", 3))
        return out

    async def _on_request(req: Request):
        req_url = req.url

        # ── Money Trail: detect ad/gambling network sponsors ──────────────
        req_domain = urlparse(req_url).netloc.lower()
        if any(p in req_domain for p in _AD_NETWORK_PATTERNS) and req_domain not in _ad_seen:
            _ad_seen.add(req_domain)
            # Try to extract affiliate/pub ID from the URL
            affiliate_match = re.search(r"(?:pub_?id|affiliate|zone_?id|partner|ref)[=_]([a-z0-9_-]{3,})", req_url, re.I)
            entry = {
                "domain": req_domain,
                "url": req_url[:200],
                "affiliate_id": affiliate_match.group(1) if affiliate_match else None,
            }
            result["ad_networks_detected"].append(entry)
            logger.info(f"[{case_id}] Money Trail: {req_domain} affiliate={entry.get('affiliate_id')}")

        if req.resource_type in ("media", "xhr", "fetch", "other") and _is_stream_url(req_url):
            _seen[req_url] = ObservedNetworkRequest(
                url=req_url,
                domain=urlparse(req_url).netloc,
                method=req.method,
                resource_type=req.resource_type,
                observed_at=datetime.now(timezone.utc),
                source="network",
            )
            # ── Context Vault: save request headers for court replay ──
            # Security: cookie and authorization are redacted — they are session
            # secrets; saving them in plain-text reports risks credential exposure
            # if the results directory is ever exfiltrated or accidentally shared.
            try:
                hdrs = dict(req.headers)
                _SAFE_HEADERS = frozenset({
                    "user-agent", "referer", "origin",
                    "accept", "accept-language", "x-requested-with",
                })
                _REDACT = frozenset({"cookie", "authorization", "proxy-authorization"})
                safe_hdrs = {}
                for k, v in hdrs.items():
                    kl = k.lower()
                    if kl in _SAFE_HEADERS:
                        safe_hdrs[k] = v
                    elif kl in _REDACT:
                        safe_hdrs[k] = "[REDACTED]"
                result["stream_context_vault"][req_url] = {
                    "headers": safe_hdrs,
                    "vlc_command": (
                        f'vlc "{req_url}"'
                        + (f' --http-user-agent="{hdrs.get("user-agent","")}"' if hdrs.get("user-agent") else "")
                        + (f' --http-referrer="{hdrs.get("referer","")}"' if hdrs.get("referer") else "")
                    ),
                }
            except Exception:
                pass

    async def _on_response(resp: Response):
        ct = resp.headers.get("content-type", "")
        resp_url = resp.url

        # ── Bitrate Forensic: track media fragment sizes ───────────────────
        is_fragment = resp_url.lower().endswith((".ts", ".m4s", ".cmfv", ".cmfa"))
        if is_fragment:
            try:
                cl = resp.headers.get("content-length", "")
                if cl and cl.isdigit():
                    _fragment_log.append((_time.monotonic(), resp_url, int(cl)))
            except Exception:
                pass

        # Reject ad/affiliate popunder hosts (e.g. qxbroker demo videos) even when
        # they have streaming content-type — prevents demo reels from polluting _seen.
        _resp_host = urlparse(resp_url.lower()).netloc or ""
        _is_ad_host = _resp_host and any(
            _resp_host == d or _resp_host.endswith("." + d) for d in _NON_STREAM_DOMAINS
        )
        if not _is_ad_host and (_is_stream_content_type(ct) or _is_stream_url(resp_url)):
            existing = _seen.get(resp_url)
            if existing:
                existing.status_code = resp.status
                existing.content_type = ct.split(";")[0].strip()
            else:
                _seen[resp_url] = ObservedNetworkRequest(
                    url=resp_url,
                    domain=urlparse(resp_url).netloc,
                    method="GET",
                    resource_type="media",
                    status_code=resp.status,
                    content_type=ct.split(";")[0].strip(),
                    observed_at=datetime.now(timezone.utc),
                    source="network",
                )

            # ── m3u8 manifest capture: read body, extract CDN segment URLs ──
            # M3U8 manifests contain the actual CDN server hosting segments —
            # those CDN IPs prove which hosting provider is serving the piracy.
            if ".m3u8" in resp_url.lower() or "mpegurl" in ct.lower():
                try:
                    body = await resp.body()
                    if body and b"#EXTM3U" in body:
                        manifest_text = body[:4096].decode("utf-8", errors="ignore")
                        # Extract segment CDN domains from manifest lines
                        seg_urls = re.findall(r'https?://[^\s\n"\'<>]+\.ts(?:\?[^\s\n"\'<>]*)?', manifest_text)
                        seg_domains = list(dict.fromkeys(urlparse(u).netloc for u in seg_urls if urlparse(u).netloc))
                        entry = _seen.get(resp_url)
                        if entry and not getattr(entry, "notes", None):
                            entry.notes = (
                                f"M3U8 manifest ({len(manifest_text)} chars) | "
                                f"segment CDNs: {', '.join(seg_domains[:5]) or 'none'}"
                            )
                        if seg_domains:
                            logger.info(
                                f"[{case_id}] M3U8 manifest captured: "
                                f"{len(seg_urls)} segments across CDNs: {seg_domains[:4]}"
                            )
                        # Register each unique segment CDN domain as a stream host
                        result.setdefault("manifest_segment_cdns", [])
                        for sd in seg_domains:
                            if sd not in result["manifest_segment_cdns"]:
                                result["manifest_segment_cdns"].append(sd)
                except Exception:
                    pass

    # ── Centralized ad/tracker domain list (also used by dom_navigator) ─────
    # Defined here once so dom_navigator can import instead of duplicating.
    _AD_DOMAINS_SET = frozenset((
        "doubleclick", "googlesyndication", "adservice", "adnxs",
        "taboola", "outbrain", "popads", "popcash", "popunder",
        "exoclick", "trafficjunky", "juicyads", "adsterra",
        "propellerads", "hilltopads", "mgid", "revcontent",
        "zedo", "bidvertiser", "clicksor", "adbull", "adcash",
        "ero-advertising", "plugrush", "trafficfactory",
    ))

    def _attach_dialog_handler(target_page) -> None:
        """
        Auto-dismiss JS alert/confirm/prompt/beforeunload dialogs.

        Piracy sites often fire `alert("Disable your adblocker!")`,
        `confirm("Are you 18+?")`, or anti-bot `window.prompt(...)` calls
        that BLOCK Playwright indefinitely until the dialog is handled.
        Without this, navigation hangs on the first anti-adblock popup.

        Strategy: accept `beforeunload` (so we can navigate away freely),
        dismiss everything else (say "cancel" to confirmations so we
        don't accidentally accept adult content age-gates or ad permissions).
        """
        def _handle(dlg):
            dtype = getattr(dlg, "type", "")
            msg = (getattr(dlg, "message", "") or "")[:80]
            logger.info(
                f"[{case_id}] auto-dismissed {dtype} dialog: {msg!r}"
            )
            try:
                if dtype == "beforeunload":
                    asyncio.ensure_future(dlg.accept())
                else:
                    asyncio.ensure_future(dlg.dismiss())
            except Exception:
                pass
        try:
            target_page.on("dialog", _handle)
        except Exception:
            pass

    def _attach_context_listeners(context: BrowserContext, protected_ids: set) -> None:
        """
        protected_ids: set of id(page) values that must never be auto-closed.
        Caller adds the main page's id immediately after context.new_page().
        The async handler runs in the next event-loop tick, so the id is already
        in the set before any close decision is made.
        """
        context.on("request", _on_request)
        context.on("response", _on_response)

        # Auto-close ad/junk popup pages that piracy sites burst-open in background.
        # IMPORTANT: never close about:blank — it is always the main Playwright page
        # mid-navigation. Real ad popups always navigate to an actual ad URL.
        def _on_new_page(new_page) -> None:
            # Dialog handler attaches immediately — even ad tabs can fire
            # alert()/confirm() before we close them, and unhandled dialogs
            # block the entire context, not just the popup page.
            _attach_dialog_handler(new_page)

            async def _handle():
                try:
                    # Wait for the page to actually navigate somewhere
                    await new_page.wait_for_load_state("domcontentloaded", timeout=8000)
                    url = new_page.url or ""
                    low = url.lower()

                    # Skip pages that haven't navigated yet — harmless, leave them
                    if not url or url in ("about:blank", "about:newtab"):
                        return

                    # Skip data: / javascript: — benign or already handled
                    if url.startswith(("data:", "javascript:")):
                        return

                    # Only close known ad-network domains
                    if any(d in low for d in _AD_DOMAINS_SET):
                        await new_page.close()
                        logger.info(f"[{case_id}] auto-closed ad tab: {url[:70]}")
                        return

                    # Close social / share / OAuth / login / popup tabs.
                    # These are never valid stream players — piracy sites
                    # open them as share-button spam or affiliate redirects.
                    try:
                        from .dom_navigator import _is_social_junk
                        if _is_social_junk(url):
                            await new_page.close()
                            logger.info(f"[{case_id}] auto-closed social/share junk tab: {url[:70]}")
                            return
                    except Exception:
                        pass

                    logger.info(f"[{case_id}] background tab (kept): {url[:70]}")
                except Exception:
                    pass
            asyncio.ensure_future(_handle())

        context.on("page", _on_new_page)

    async def _goto_with_http_fallback(page: Page, start_url: str) -> str:
        attempted_url = start_url
        try:
            await page.goto(attempted_url, wait_until="domcontentloaded", timeout=settings.browser_timeout)
        except Exception as e:
            err_text = str(e)
            if attempted_url.startswith("https://") and (
                "ERR_CONNECT_FAIL" in err_text or "ERR_CONNECTION" in err_text
            ):
                attempted_url = "http://" + attempted_url.removeprefix("https://")
                logger.warning(f"[{case_id}] HTTPS failed, retrying HTTP: {attempted_url}")
                await page.goto(attempted_url, wait_until="domcontentloaded", timeout=settings.browser_timeout)
            else:
                raise
        return attempted_url

    async def _detect_player_failure(page: Page) -> dict | None:
        """
        Detect common player/session-expired overlays in the main page or iframes.
        These often appear after a link technically loads but the stream itself
        cannot start without refresh/retry/token renewal.
        """
        async def _frame_text(frame) -> str:
            try:
                return await frame.evaluate("() => (document.body?.innerText || '').slice(0, 6000)")
            except Exception:
                return ""

        page_text = await _frame_text(page.main_frame)
        m = _PLAYER_ERROR_RE.search(page_text or "")
        if m:
            return {
                "scope": "main_page",
                "url": page.url,
                "message": m.group(0),
                "text_sample": (page_text or "")[:400],
            }

        for frame in page.frames:
            if frame is page.main_frame:
                continue
            text = await _frame_text(frame)
            m = _PLAYER_ERROR_RE.search(text or "")
            if m:
                return {
                    "scope": "iframe",
                    "url": frame.url or page.url,
                    "message": m.group(0),
                    "text_sample": (text or "")[:400],
                }
        return None

    def _autosave(stage: str = "") -> None:
        """Write current result snapshot to disk immediately — crash/quota recovery."""
        try:
            from pathlib import Path as _Path
            partial_path = _Path(screenshots_dir).parent / "reports" / f"report_{case_id}_partial.json"
            partial_path.parent.mkdir(parents=True, exist_ok=True)
            snap: dict = {}
            for k, v in result.items():
                if k == "visible_text_sample":
                    continue
                if k == "observed_stream_requests":
                    snap[k] = [
                        r.model_dump(mode="json") if hasattr(r, "model_dump") else r
                        for r in v
                    ]
                elif k == "screenshots":
                    snap[k] = [
                        s.model_dump(mode="json") if hasattr(s, "model_dump") else s
                        for s in v
                    ]
                else:
                    snap[k] = v
            snap["_partial"] = True
            snap["_stage"] = stage
            snap["_saved_at"] = datetime.now(timezone.utc).isoformat()
            partial_path.write_text(
                json.dumps(snap, indent=2, ensure_ascii=False, default=str),
                encoding="utf-8",
            )
        except Exception as _e:
            logger.debug(f"[{case_id}] Partial save failed: {_e}")

    async def _nuke_top_overlays(page: Page) -> int:
        """
        Find the topmost Z-index overlays (countdown/timer "Close"/"X" buttons)
        and click them. Returns number of elements clicked.
        Separate from _engage_iframes — this specifically targets modal overlays
        that block the player after a countdown timer expires.
        """
        try:
            return await page.evaluate("""() => {
                var clicked = 0;
                var CLOSE_RE = /^([\\u00d7\\u2715\\u2716\\u274c]|x|close|dismiss|skip|got it|ok|continue|proceed)$/i;
                var PLAY_RE  = /^(play|watch|start|stream|go live|open player)$/i;
                var all = Array.from(document.querySelectorAll('*'));
                var cands = all.map(function(el) {
                    try {
                        var st = window.getComputedStyle(el);
                        var zi = parseInt(st.zIndex, 10) || 0;
                        var pos = st.position;
                        if (zi < 50) return null;
                        if (pos !== 'fixed' && pos !== 'absolute' && pos !== 'sticky') return null;
                        var r = el.getBoundingClientRect();
                        if (r.width < 8 || r.height < 8) return null;
                        return { el: el, zi: zi };
                    } catch(e) { return null; }
                }).filter(Boolean);
                cands.sort(function(a,b){ return b.zi - a.zi; });
                cands.slice(0,12).forEach(function(c) {
                    var el = c.el;
                    var txt = (el.innerText||el.textContent||'').trim();
                    var cls = (el.className||'').toString().toLowerCase();
                    var aria = (el.getAttribute('aria-label')||'').toLowerCase();
                    // Direct element is a close/play button
                    if (CLOSE_RE.test(txt) || PLAY_RE.test(txt) ||
                        /close|dismiss|skip/.test(aria) || /btn-close|icon-close|close-btn/.test(cls)) {
                        try { el.click(); clicked++; } catch(e) {}
                        return;
                    }
                    // Scan direct children for close/play buttons
                    try {
                        el.querySelectorAll('button,a,[role="button"],[onclick]').forEach(function(ch) {
                            var ct = (ch.innerText||ch.textContent||'').trim();
                            var cc = (ch.className||'').toString().toLowerCase();
                            if (CLOSE_RE.test(ct) || PLAY_RE.test(ct) || /close|dismiss/.test(cc)) {
                                try { ch.click(); clicked++; } catch(e) {}
                            }
                        });
                    } catch(e) {}
                });
                return clicked;
            }""")
        except Exception:
            return 0

    async def _engage_iframes(page: Page) -> int:
        """
        Click center of each visible iframe element + high z-index play overlays.
        After each click, polls for up to 6s for a video element to appear
        (heavy anti-bot iframes take 3-5s to load the actual player).
        Returns number of interactions made.
        """
        clicks = 0
        try:
            iframe_els = await page.query_selector_all("iframe")
            try:
                pre_video_count = await page.evaluate(
                    "() => document.querySelectorAll('video, source[type*=\"video\"]').length"
                )
            except Exception:
                pre_video_count = 0

            for el in iframe_els[:6]:
                try:
                    box = await el.bounding_box()
                    if not box or box["width"] < 10 or box["height"] < 10:
                        continue
                    cx = box["x"] + box["width"] / 2
                    cy = box["y"] + box["height"] / 2
                    await page.mouse.move(cx, cy)
                    await asyncio.sleep(0.1)
                    await page.mouse.click(cx, cy)
                    clicks += 1
                    # Poll up to 6s for a new video element (12 × 0.5s)
                    for _ in range(12):
                        await asyncio.sleep(0.5)
                        try:
                            vid_count = await page.evaluate(
                                "() => document.querySelectorAll('video, source[type*=\"video\"]').length"
                            )
                            if vid_count > pre_video_count:
                                pre_video_count = vid_count
                                break
                        except Exception:
                            break
                except Exception:
                    pass
        except Exception:
            pass

        # Top-layer overlay nuke (countdown "X"/"Close" buttons)
        nuke_clicks = await _nuke_top_overlays(page)
        clicks += nuke_clicks

        return clicks

    async def _finalize_and_verify(page: Page, context: BrowserContext) -> None:
        """Collect all streams, explore iframes, verify each stream via LLM."""
        await notify_live_progress(case_id, "stream_scan", "Monitoring page/network for stream signals")
        
        # ── EXTREME AUTONOMOUS MODE: MULTI-SERVER SWEEP ─────────────────────────
        from .dom_navigator import _EXTRACT_AND_INDEX_JS, _CLICK_BY_INDEX_JS, dismiss_overlays
        from .models import ServerEvidence

        result["isp_evidence_vault"] = []
        try:
            # 1. Identify all interactive elements on the page
            dom_items = await page.evaluate(_EXTRACT_AND_INDEX_JS)
            
            # 2. Filter for Server/Link/Source/Mirror/Movie/Anime/Quality/Language/Channel buttons.
            # Exhaustive coverage: piracy sites label alternates as Server N, Link N, Mirror N,
            # Play N, Option N, Source N, Part N, plus language and quality selectors.

            # ── Denylists: EXCLUDE social share / auth / junk buttons ──
            # Piracy sites embed Twitter/Reddit/WhatsApp share buttons whose
            # href contains the page URL (which mentions "stream" / "watch"),
            # triggering false-positive sweeps. Filter by domain AND text.
            _SHARE_HOST_SIGNATURES = (
                "whatsapp.com", "wa.me",
                "facebook.com", "fb.com", "fbcdn",
                "twitter.com", "x.com",
                "t.me", "telegram.org", "telegram.me",
                "reddit.com",
                "vk.com", "vk.ru", "oauth.vk.com",
                "weibo.com", "service.weibo.com",
                "linkedin.com", "pinterest.com", "tumblr.com",
                "line.me", "getpocket.com", "flipboard.com",
                "/share/", "/sharer/", "share.php", "share_dialog",
                "share?url=", "intent/tweet", "intent/post",
                "/submit?url=", "/send/?text=",
                # Betting / affiliate popunders that match "bet"/"odds"
                "stake.com", "stake.ac", "stake.us", "1win.", "bet365.",
                "parimatch.", "22bet.", "linebet.", "qxbroker",
            )
            _SOCIAL_BUTTON_TEXT = frozenset({
                "whatsapp", "facebook", "fb", "twitter", "x",
                "reddit", "telegram", "vk", "weibo", "line",
                "tumblr", "pinterest", "linkedin", "youtube",
                "instagram", "tiktok", "snapchat", "discord",
                "share", "tweet", "follow", "subscribe", "join us",
                "join our channel", "join telegram", "follow us",
            })
            # Also reject: landing-page hero text that happens to contain
            # stream/watch keywords but is NOT a server button.
            # Heuristic: very long text (>50 chars) rarely labels a server.
            # Server labels are typically "Server 1", "HD", "English" etc.

            server_items = []
            for item in dom_items:
                raw_text = item.get("text", "")
                low_text = raw_text.lower().strip()
                low_href = item.get("href", "").lower()
                # Reject 1: social share / affiliate domains (in href)
                if low_href and any(sig in low_href for sig in _SHARE_HOST_SIGNATURES):
                    continue
                # Reject 2: button whose visible text is a social platform name
                if low_text in _SOCIAL_BUTTON_TEXT:
                    continue
                # Reject 3: very long "hero" text (page headings, descriptions)
                # Server/quality labels are short. Real labels: "Server 1",
                # "English HD", "Watch Live", "720p". Hero text: "Watch Live
                # Coverage of Sports Events | Football Streams". Use 50 chars
                # as cutoff — covers 99.9% of true server buttons.
                if len(raw_text) > 50:
                    continue
                # Reject 4: page-header/nav tabs that contain generic stream words
                # but lead to non-server pages (e.g. "Streaming Now", "Live Scores")
                _NAV_TAB_TEXTS = frozenset({
                    "streaming now", "live scores", "live score", "upcoming games",
                    "upcoming", "schedule", "home", "help chat", "live chat",
                    "contact", "about", "privacy", "terms", "dmca", "dmca notice",
                    "privacy policy", "sitemap",
                })
                if low_text in _NAV_TAB_TEXTS:
                    continue
                # Reject 5: sport/category tabs on landing pages.
                # Sites like qatarstreams.me expose a sidebar with
                # "Tennis", "Ice Hockey", "Football", "Basketball" etc.
                # These are CATEGORY FILTERS, not stream servers — clicking them
                # navigates to a listing page, not a player. Without this guard,
                # the multi-server sweep wastes ~2 min clicking each sport tab.
                # The LLM navigator should pick the correct sport ONCE via
                # click_ref/click_role, not the blunt keyword sweep.
                _SPORT_CATEGORY_TEXTS = frozenset({
                    "tennis", "football", "soccer", "basketball", "baseball",
                    "cricket", "golf", "hockey", "ice hockey", "field hockey",
                    "rugby", "am. football", "am football", "american football",
                    "boxing", "mma", "ufc", "wwe", "wrestling",
                    "darts", "snooker", "pool", "billiards",
                    "volleyball", "handball", "badminton", "table tennis",
                    "motorsports", "motorsport", "racing", "motogp",
                    "formula 1", "formula one", "f1", "nascar", "rally",
                    "cycling", "swimming", "athletics", "track and field",
                    "gymnastics", "skiing", "snowboard", "surfing",
                    "esports", "gaming", "chess", "darts",
                    "olympics", "winter olympics", "commonwealth games",
                    # Generic sport words that appear as tabs
                    "sports", "all sports", "live sports",
                })
                if low_text in _SPORT_CATEGORY_TEXTS:
                    continue

                universal_keywords = (
                    # Generic alternates
                    "server", "link", "source", "mirror", "option", "choice",
                    "player", "embed", "backup", "main", "alpha", "beta", "gamma",
                    "premium", "vip", "turbo", "express", "fast", "hdp",
                    "stream", "play ", "watch", "loader",
                    # Quality selectors
                    "quality", "1080p", "720p", "480p", "360p", "240p", "144p",
                    "hd", "sd", "fhd", "uhd", "4k", "2k", "cam",
                    "auto", "bluray", "web-dl", "webdl", "webrip", "hdrip", "dvdrip",
                    # Language selectors (generic + common for piracy)
                    "language", "lang", "sub", "dub", "subbed", "dubbed", "multi",
                    "english", "hindi", "arabic", "urdu", "spanish", "tamil", "telugu",
                    "bangla", "bengali", "french", "portuguese", "deutsch", "german",
                    "italian", "russian", "turkish", "vietnamese", "indonesian", "malay",
                    "japanese", "korean", "chinese", "thai", "filipino", "persian",
                    "latino", "latin",
                    # Channel / part / episode navigation
                    "ch1", "ch2", "ch3", "ch4", "ch5", "ch ", "channel",
                    "part 1", "part 2", "part 3", "episode", "ep ", " ep",
                    # Known embed CDN names (button labels often reveal these)
                    "vidcloud", "fcloud", "megadrop", "hydrahd", "flix",
                    "doodstream", "streamtape", "filemoon", "vidsrc", "streamwish",
                    "mixdrop", "upstream", "voe", "vidmoly", "uqload",
                )
                if any(x in low_text for x in universal_keywords) or any(x in low_href for x in universal_keywords):
                    server_items.append(item)
                elif re.match(r"(server|link|source|mirror|sub|dub|part|option|player|mirror|embed|play|watch|ch)\s*[\-_#]?\s*\d+", low_text):
                    server_items.append(item)
            
            # Deduplicate by text to avoid clicking the same server 5 times
            unique_server_items = []
            seen_server_names = set()
            for it in server_items:
                if it["text"] not in seen_server_names:
                    seen_server_names.add(it["text"])
                    unique_server_items.append(it)
                    
            if unique_server_items:
                await notify_live_progress(case_id, "stream_scan", f"Extreme Mode Action: Multi-Server Sweep initiated. Found {len(unique_server_items)} potential stream sources.")

                # Humanize once more before drilling into multi-server buttons.
                # Cloudflare Turnstile's "interaction score" is tied to mouse events
                # between renders; a fresh burst here keeps us below their bot threshold.
                if settings.humanize_interaction:
                    try:
                        await _humanize_page(page, seed=urlparse(url).netloc, aggressive=True)
                    except Exception:
                        pass

                # Process up to 6 servers to avoid endless loops
                # Adaptive sweep cap: scale with the number of detected alt-buttons up to the
                # configured upper bound, so dense pages (10+ servers × languages) get full coverage
                # while simple pages don't waste time clicking phantom dedupe clones.
                if settings.adaptive_caps:
                    # Guard: adaptive_sweep_max must never force us below sweep_cap
                    # even under bad .env config. sweep_cap is the floor.
                    _adaptive_sweep_ceiling = max(settings.sweep_cap, settings.adaptive_sweep_max)
                    _sweep_cap = max(
                        settings.sweep_cap,
                        min(
                            max(settings.sweep_cap, len(unique_server_items)),
                            _adaptive_sweep_ceiling,
                        ),
                    )
                else:
                    _sweep_cap = settings.sweep_cap
                logger.info(f"[{case_id}] sweep cap: {_sweep_cap} (detected {len(unique_server_items)} buttons)")
                for i, srv in enumerate(unique_server_items[:_sweep_cap]):
                    await notify_live_progress(case_id, "stream_scan", f"Sweeping Server {i+1}/{len(unique_server_items[:_sweep_cap])}: {srv['text']}")
                    
                    # Track what we had before clicking
                    pre_seen_urls = set(_seen.keys())
                    pre_blobs_count = len(await page.evaluate("() => window.__evidenceBlobStreams || []"))
                    
                    # Click the server button
                    click_res = await page.evaluate(_CLICK_BY_INDEX_JS, srv["index"])
                    await asyncio.sleep(1)
                    await dismiss_overlays(page)
                    # Engage iframes + nuke overlay buttons that may block the player
                    await _engage_iframes(page)

                    # ── Bitrate Audit: wait for media traffic, not just time ────────
                    # Check _fragment_log before/after; if bytes flowing, this server
                    # has an active stream — no need to keep sweeping others.
                    frag_before = len(_fragment_log)
                    wait_start = _time.monotonic()
                    wait_budget = min(12, settings.stream_wait_seconds)
                    while _time.monotonic() - wait_start < wait_budget:
                        await asyncio.sleep(2)
                        if len(_fragment_log) > frag_before:
                            logger.info(f"[{case_id}] Bitrate audit: media traffic detected on '{srv['text']}' — stopping sweep early")
                            await notify_live_progress(case_id, "stream_scan", f"Media traffic confirmed on {srv['text']} — bitrate audit passed", "success")
                            break
                    
                    # Capture new streams
                    post_seen_urls = set(_seen.keys())
                    new_stream_urls = list(post_seen_urls - pre_seen_urls)
                    
                    post_blobs = await page.evaluate("() => window.__evidenceBlobStreams || []")
                    new_blobs = post_blobs[pre_blobs_count:]
                    
                    # Take a screenshot for this specific server context
                    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                    safe = urlparse(url).netloc.replace(".", "_").replace(":", "_")
                    srv_shot_name = f"{case_id}_{safe}_{ts}_SERVER_{i+1}.png"
                    srv_shot_path = os.path.join(screenshots_dir, srv_shot_name)
                    
                    shot_ok = False
                    try:
                        await page.screenshot(path=srv_shot_path, full_page=False, type="png")
                        shot_ok = True
                    except Exception:
                        pass
                        
                    # Quick parallel live-check per server (populates live_streams field)
                    live_urls: list[str] = []
                    if new_stream_urls and not _effective_skip_live:
                        _per_server_live_cap = settings.per_server_live_check_cap
                        _lc_tasks = [
                            _check_stream_live(su, proxy=settings.proxy_url, referer=url)
                            for su in new_stream_urls[:_per_server_live_cap]
                        ]
                        _lc_results = await asyncio.gather(*_lc_tasks, return_exceptions=True)
                        live_urls = [
                            su for su, res in zip(new_stream_urls[:_per_server_live_cap], _lc_results)
                            if isinstance(res, dict) and res.get("live")
                        ]

                    # Save to vault
                    sev = ServerEvidence(
                        server_name=srv["text"],
                        clicked_at=datetime.now(timezone.utc),
                        stream_urls=new_stream_urls,
                        blob_streams=new_blobs,
                        live_streams=live_urls,
                        screenshots=[relative_results_path(srv_shot_path)] if shot_ok else [],
                    )
                    result["isp_evidence_vault"].append(sev)
                    logger.info(f"[{case_id}] Vault: {srv['text']} -> {len(new_stream_urls)} streams, {len(new_blobs)} blobs")
                    # Bitrate audit early-exit: if this server produced media traffic, stop sweeping
                    if len(_fragment_log) > frag_before and new_stream_urls:
                        logger.info(f"[{case_id}] Multi-server sweep: confirmed active stream on '{srv['text']}', stopping early")
                        break
        except Exception as e:
            logger.error(f"[{case_id}] Multi-server sweep error: {e}")
        # ────────────────────────────────────────────────────────────────────────────

        # ── Adaptive Media Wait: poll for <video> playing instead of fixed sleep ─
        # Injects a "playing" sentinel into the page; polls every second until
        # video starts OR timeout. Catches lazy-loaded players that wake up late.
        try:
            await page.evaluate("""() => {
                window.__evidenceVideoPlaying = false;
                document.querySelectorAll('video').forEach(function(v) {
                    v.addEventListener('playing', function() { window.__evidenceVideoPlaying = true; }, {once:true});
                    v.addEventListener('timeupdate', function() {
                        if (v.currentTime > 0.5) window.__evidenceVideoPlaying = true;
                    }, {once:true});
                    // Video already playing?
                    if (!v.paused && v.readyState >= 3) window.__evidenceVideoPlaying = true;
                });
            }""")
        except Exception:
            pass

        _adaptive_waited = 0
        _budget = settings.stream_wait_seconds
        while _adaptive_waited < _budget:
            await asyncio.sleep(2)
            _adaptive_waited += 2
            try:
                playing = await page.evaluate("() => !!window.__evidenceVideoPlaying")
                if playing:
                    logger.info(f"[{case_id}] Adaptive wait: <video> playing event detected after {_adaptive_waited}s")
                    break
            except Exception:
                pass
            if _seen:  # streams already detected → no need to wait further
                break

        player_error = await _detect_player_failure(page)
        if player_error:
            result["player_error"] = player_error
            msg = (
                f"Player error detected ({player_error.get('scope')}) — "
                f"{player_error.get('message')}. Trying reload/recovery once."
            )
            logger.warning(f"[{case_id}] {msg} @ {player_error.get('url','')[:120]}")
            await notify_live_progress(
                case_id,
                "player_error",
                msg,
                "warn",
                payload={"url": player_error.get("url"), "scope": player_error.get("scope"), "message": player_error.get("message")},
            )
            try:
                from .dom_navigator import dismiss_overlays, activate_player
                await page.reload(wait_until="domcontentloaded", timeout=settings.browser_timeout)
                await asyncio.sleep(2)
                await dismiss_overlays(page)
                await activate_player(page)
                await asyncio.sleep(max(4, min(settings.stream_wait_seconds, 10)))
                retry_error = await _detect_player_failure(page)
                if retry_error:
                    result["player_error"] = retry_error
                    await notify_live_progress(
                        case_id,
                        "player_error",
                        f"Player still shows error after reload: {retry_error.get('message')}",
                        "warn",
                        payload={"url": retry_error.get("url"), "scope": retry_error.get("scope")},
                    )
                else:
                    result["player_error"] = None
                    await notify_live_progress(
                        case_id,
                        "player_error",
                        "Player recovered after reload/retry",
                        "success",
                    )
            except Exception as recovery_err:
                await notify_live_progress(
                    case_id,
                    "player_error",
                    f"Player recovery attempt failed: {str(recovery_err)[:160]}",
                    "warn",
                )

        result["final_url"] = page.url
        result["page_title"] = await page.title()
        result["observed_stream_requests"] = _candidate_stream_requests()

        # ── Blob / MSE / JS var / WebRTC / WASM collection ─────────────
        blob_entries = await page.evaluate("() => window.__evidenceBlobStreams || []")
        result["blob_streams_detected"] = blob_entries

        mse_entries = await page.evaluate("() => window.__evidenceMSE || []")
        result["mse_codecs_detected"] = mse_entries

        js_stream_vars = await page.evaluate("() => window.__evidenceJSStreams || []")
        result["js_stream_vars"] = js_stream_vars
        # Add playerjs / data-attr decoded URLs into _seen so they get verified
        for js_entry in js_stream_vars:
            js_url = js_entry.get("value", "") if isinstance(js_entry, dict) else str(js_entry)
            if js_url and js_url not in _seen and _is_stream_url(js_url):
                _seen[js_url] = ObservedNetworkRequest(
                    url=js_url,
                    domain=urlparse(js_url).netloc,
                    method="GET",
                    resource_type=f"js_var_{js_entry.get('key','scan') if isinstance(js_entry, dict) else 'scan'}",
                    observed_at=datetime.now(timezone.utc),
                    source="js_var",
                )
                logger.info(f"[{case_id}] JS stream var captured: {js_url[:80]} (key={js_entry.get('key','?') if isinstance(js_entry, dict) else '?'})")

        # ── Performance API: resource timing ────────────────────────────────
        # window.performance.getEntriesByType('resource') is the browser's own ledger
        # of every network resource it fetched (XHR, fetch, preload, iframe, img,
        # media, …). This catches media URLs that were fetched before our Request
        # listener attached OR that came from a frame we never got a handle to.
        try:
            perf_entries = await page.evaluate(
                "() => (window.performance && window.performance.getEntriesByType) ? "
                "window.performance.getEntriesByType('resource').map(e => ({"
                "url: e.name, initiatorType: e.initiatorType, duration: e.duration, "
                "transferSize: e.transferSize || 0, nextHopProtocol: e.nextHopProtocol || ''"
                "})) : []"
            )
        except Exception:
            perf_entries = []
        result["performance_resources"] = len(perf_entries)
        for pe in perf_entries:
            p_url = pe.get("url", "")
            if not p_url or p_url in _seen:
                continue
            if not _is_stream_url(p_url):
                continue
            _seen[p_url] = ObservedNetworkRequest(
                url=p_url,
                domain=urlparse(p_url).netloc,
                method="GET",
                resource_type=f"perf_{pe.get('initiatorType','other')}",
                observed_at=datetime.now(timezone.utc),
                source="perf",
                notes=f"xferSize={pe.get('transferSize',0)} proto={pe.get('nextHopProtocol','')}",
            )

        # ── HTMLMediaElement.src setter captures (video.src = ...) ───────────
        media_src_entries = await page.evaluate("() => window.__evidenceMediaSrc || []")
        for mse_rec in media_src_entries:
            m_url = (mse_rec.get("url") or "").strip()
            if m_url and m_url not in _seen and _is_stream_url(m_url):
                _seen[m_url] = ObservedNetworkRequest(
                    url=m_url,
                    domain=urlparse(m_url).netloc,
                    method="GET",
                    resource_type=f"media_src_{mse_rec.get('tag','video').lower()}",
                    observed_at=datetime.now(timezone.utc),
                    source="mse",
                )
        if media_src_entries:
            logger.info(f"[{case_id}] video/audio.src assignments: {len(media_src_entries)}")

        # ── fetch() / XHR call-site log ─────────────────────────────────────
        fetch_log = await page.evaluate("() => window.__evidenceFetchLog || []")
        xhr_log   = await page.evaluate("() => window.__evidenceXhrLog || []")
        for fl in (fetch_log + xhr_log):
            f_url = (fl.get("url") or "").strip()
            if f_url and f_url not in _seen and _is_stream_url(f_url):
                _seen[f_url] = ObservedNetworkRequest(
                    url=f_url,
                    domain=urlparse(f_url).netloc,
                    method=fl.get("method") or "GET",
                    resource_type="fetch_call",
                    observed_at=datetime.now(timezone.utc),
                    source="network",
                )

        # ── Service Worker message bridge ────────────────────────────────────
        sw_messages = await page.evaluate("() => window.__evidenceSwMessages || []")
        result["sw_messages"] = sw_messages[:50]
        # Mine SW postMessage payloads for URLs (many players emit STREAM_URL/READY)
        import re as _re_local
        url_re = _re_local.compile(r"https?://[^\s\"'<>]+")
        for swm in sw_messages:
            data = swm.get("data") or ""
            for match in url_re.findall(data)[:20]:
                if match not in _seen and _is_stream_url(match):
                    _seen[match] = ObservedNetworkRequest(
                        url=match,
                        domain=urlparse(match).netloc,
                        method="GET",
                        resource_type="sw_postmessage",
                        observed_at=datetime.now(timezone.utc),
                        source="sw",
                    )

        # WebRTC P2P evidence — ICE candidates + SDP media lines + data-channel URLs
        webrtc_entries = await page.evaluate("() => window.__evidenceWebRTC || []")
        result["webrtc_evidence"] = webrtc_entries
        # Inject any data-channel URLs as stream candidates
        for entry in webrtc_entries:
            for dc_url in entry.get("urls", []):
                if dc_url and dc_url not in _seen and _is_stream_url(dc_url):
                    _seen[dc_url] = ObservedNetworkRequest(
                        url=dc_url,
                        domain=urlparse(dc_url).netloc,
                        method="GET",
                        resource_type="webrtc_datachannel",
                        observed_at=datetime.now(timezone.utc),
                        source="webrtc",
                    )

        # WASM memory scan — URLs extracted from WebAssembly linear memory
        wasm_entries = await page.evaluate("() => window.__evidenceWASM || []")
        result["wasm_evidence"] = wasm_entries
        for wentry in wasm_entries:
            for w_url in wentry.get("urls", []):
                if w_url and w_url not in _seen and _is_stream_url(w_url):
                    _seen[w_url] = ObservedNetworkRequest(
                        url=w_url,
                        domain=urlparse(w_url).netloc,
                        method="GET",
                        resource_type="wasm_memory",
                        observed_at=datetime.now(timezone.utc),
                        source="wasm",
                    )
        if webrtc_entries:
            logger.info(f"[{case_id}] WebRTC: {len(webrtc_entries)} entries (ICE/SDP/DC)")
        if wasm_entries:
            logger.info(f"[{case_id}] WASM: {len(wasm_entries)} modules scanned")

        # Popup/popunder evidence (window.open intercepts — money trail + ad model proof)
        popup_entries = await page.evaluate("() => window.__evidencePopups || []")
        result["popup_evidence"] = popup_entries
        if popup_entries:
            logger.info(f"[{case_id}] Popups: {len(popup_entries)} window.open() calls intercepted")

        # Console errors — player errors like "Token expired", "Stream not found"
        # are diagnostic gold for understanding why a stream is protected/failing.
        console_errors = await page.evaluate("() => window.__evidenceConsoleErrors || []")
        result["console_errors"] = console_errors
        if console_errors:
            err_summary = "; ".join(e.get("msg", "")[:60] for e in console_errors[:3])
            logger.info(f"[{case_id}] Console errors ({len(console_errors)}): {err_summary}")

        # Collect WebSocket stream URLs (wss:// real-time streams)
        # Prefer sockets that received binary frames (media) over text-only (signaling).
        ws_streams = await page.evaluate("() => window.__evidenceWSStreams || []")
        for ws in ws_streams:
            ws_url = ws.get("url", "")
            if not ws_url or ws_url in _seen:
                continue
            binary_frames = ws.get("binaryFrames", 0)
            text_frames   = ws.get("textFrames", 0)
            path = urlparse(ws_url).path.lower()
            media_path = any(p in path for p in ("/stream", "/live", "/hls", "/media", "/video", "/ws", "/edge", "/rtmp", "/wrtc", "/broadcast"))
            # Accept if: received binary data (definitive media signal), OR has media-like path
            # Reject if: only text frames received AND path has no media signals (signaling socket)
            if text_frames > 0 and binary_frames == 0 and not media_path:
                logger.debug(f"[{case_id}] WebSocket skipped as signaling (text-only, no media path): {ws_url[:70]}")
                continue
            if ws.get("mpegts"):
                logger.info(f"[{case_id}] WebSocket LL-HLS (MPEG-TS binary frames) confirmed: {ws_url[:70]}")
            _seen[ws_url] = ObservedNetworkRequest(
                url=ws_url,
                domain=urlparse(ws_url).netloc,
                method="GET",
                resource_type="websocket",
                observed_at=datetime.now(timezone.utc),
                source="network",
            )

        # Add any JS-found stream URLs into the _seen dict too
        for entry in js_stream_vars:
            raw_url = entry.get("value", "")
            if raw_url and raw_url not in _seen and _is_stream_url(raw_url):
                _seen[raw_url] = ObservedNetworkRequest(
                    url=raw_url,
                    domain=urlparse(raw_url).netloc if raw_url.startswith("http") else "js-var",
                    method="GET",
                    resource_type="js_variable",
                    observed_at=datetime.now(timezone.utc),
                    source="js_var",
                )
        result["observed_stream_requests"] = _candidate_stream_requests()

        # ── Iframe chain exploration ─────────────────────────────────────
        iframe_inspection = await _inspect_iframe_candidates(page)
        result["iframe_inspection"] = iframe_inspection
        selected_iframe = iframe_inspection.get("selected")
        if selected_iframe:
            await notify_live_progress(
                case_id,
                "iframe_scan",
                f"Selected likely stream iframe #{selected_iframe.get('index')} "
                f"({selected_iframe.get('width')}x{selected_iframe.get('height')})",
                "success",
                payload={
                    "iframe_src": selected_iframe.get("src"),
                    "iframe_score": selected_iframe.get("score"),
                },
            )
        else:
            await notify_live_progress(
                case_id,
                "iframe_scan",
                "No strong stream-selector iframe found — falling back to DOM blob search",
                "warn",
            )

        iframe_sources = await _explore_iframe_chain(page, _seen_iframe_urls)
        result["iframe_sources"] = iframe_sources
        candidate_streams = _candidate_stream_requests()
        result["observed_stream_requests"] = candidate_streams
        await notify_live_progress(
            case_id,
            "stream_scan",
            f"Collected {len(candidate_streams)} candidate streams, {len(result['blob_streams_detected'])} blobs, {len(iframe_sources)} iframes",
            payload={"streams": len(candidate_streams), "blobs": len(result["blob_streams_detected"]), "iframes": len(iframe_sources)},
        )

        # Add iframe-discovered stream URLs + blob streams to main collections
        for isrc in iframe_sources:
            for inner_url in isrc.inner_stream_urls:
                if not inner_url.startswith(("http://", "https://", "blob:", "wss://", "ws://")):
                    continue  # skip HLS.js event names and other non-URL strings
                if inner_url not in _seen:
                    _seen[inner_url] = ObservedNetworkRequest(
                        url=inner_url,
                        domain=urlparse(inner_url).netloc if inner_url.startswith("http") else "iframe",
                        method="GET",
                        resource_type="iframe_video_src",
                        observed_at=datetime.now(timezone.utc),
                        source="iframe",
                    )
            for blob in isrc.blob_streams:
                if blob not in result["blob_streams_detected"]:
                    result["blob_streams_detected"].append(blob)

        # ── Inspect-style Ctrl+F blob fallback ──────────────────────────
        dom_blob_hits = await _search_blob_in_dom_and_frames(page)
        result["dom_blob_search_results"] = dom_blob_hits
        if dom_blob_hits:
            for hit in dom_blob_hits:
                blob_url = hit.get("url", "")
                if not blob_url:
                    continue
                if not any((b.get("blobUrl") == blob_url) for b in result["blob_streams_detected"] if isinstance(b, dict)):
                    result["blob_streams_detected"].append({
                        "blobUrl": blob_url,
                        "type": "dom_search",
                        "scope": hit.get("scope"),
                        "frame_url": hit.get("frame_url"),
                    })
            await notify_live_progress(
                case_id,
                "blob_search",
                f"DOM/source blob search found {len(dom_blob_hits)} blob reference(s)",
                "success",
                payload={"blobs": [b.get("url") for b in dom_blob_hits[:5]]},
            )

        candidate_streams = _candidate_stream_requests()
        result["observed_stream_requests"] = candidate_streams

        # ── HTTP live-check each detected stream URL ─────────────────────
        # Verify streams are actually serving data (not dead CDN links)
        live_stream_urls: list[str] = []
        if candidate_streams:
            if _effective_skip_live:
                # Token-rotated CDNs: live check races with expiry, skip and verify all directly
                await notify_live_progress(
                    case_id, "stream_check",
                    f"skip_live_check=True — skipping HTTP verification, sending all {len(candidate_streams)} streams to LLM verifier",
                    "info",
                )
                for req in candidate_streams:
                    req.live_verified = True
                    req.live_check_reason = "skip_live_check=True"
                    live_stream_urls.append(req.url)
            else:
                await notify_live_progress(case_id, "stream_check", f"HTTP-verifying {len(candidate_streams)} detected stream URL(s) are live")
                # Parallel live-checks (bounded) — ~5x faster than serial, but we cap
                # concurrency so a page with 80 candidate URLs doesn't open 80
                # simultaneous TLS handshakes (which CF/Akamai rate-limit).
                _sema = asyncio.Semaphore(max(1, settings.stream_live_check_concurrency))
                async def _bounded_check(req_: ObservedNetworkRequest):
                    async with _sema:
                        return await _check_stream_live(req_.url, proxy=settings.proxy_url, referer=page.url)
                live_check_tasks = [_bounded_check(req) for req in candidate_streams]
                live_check_results = await asyncio.gather(*live_check_tasks, return_exceptions=True)
                for req, chk in zip(candidate_streams, live_check_results):
                    if isinstance(chk, Exception):
                        chk = {"live": False, "status": 0, "reason": str(chk)[:80]}
                    req.live_verified = chk.get("live", False)
                    req.live_check_reason = chk.get("reason", "")
                    if chk.get("live"):
                        live_stream_urls.append(req.url)
                    logger.info(
                        f"[{case_id}] live_check {'✓' if chk.get('live') else '✗'} "
                        f"{req.url[:70]} — {chk.get('reason','')}"
                    )
                await notify_live_progress(
                    case_id, "stream_check",
                    f"{len(live_stream_urls)}/{len(candidate_streams)} streams confirmed live via HTTP",
                    level="success" if live_stream_urls else "warn",
                    payload={"live": len(live_stream_urls), "total": len(candidate_streams)},
                )
        result["live_verified_count"] = len(live_stream_urls)

        # ── Bitrate Forensic: compute Mbps for each stream domain ─────────────
        if _fragment_log:
            now_ts = _time.monotonic()
            window = [entry for entry in _fragment_log if now_ts - entry[0] <= 30]
            domain_bytes: dict[str, int] = {}
            domain_window: dict[str, float] = {}
            for fts, furl, fbytes in window:
                base = urlparse(furl).netloc
                domain_bytes[base] = domain_bytes.get(base, 0) + fbytes
                domain_window[base] = max(domain_window.get(base, 0), now_ts - fts)
            for base, total_bytes in domain_bytes.items():
                elapsed = max(domain_window.get(base, 10), 1)
                mbps = round((total_bytes * 8) / elapsed / 1_000_000, 2)
                result["bitrate_forensic"][base] = {
                    "total_bytes": total_bytes,
                    "elapsed_sec": round(elapsed, 1),
                    "mbps": mbps,
                    "active": mbps >= 0.3,  # 0.3+ Mbps = actively transmitting video
                }
                logger.info(f"[{case_id}] Bitrate forensic: {base} = {mbps} Mbps ({'ACTIVE' if mbps >= 0.3 else 'low'})")

        # ── Partial save ───────────────────────────────────────────────────────
        _autosave("post_stream_check")

        # ── Overlay injection + evidence screenshots ─────────────────────
        # Screenshots are ONLY taken when at least one stream URL was detected
        if candidate_streams:
            all_stream_urls = [r.url for r in candidate_streams]
            await page.evaluate("(urls) => { window.__detectedStreamUrls = urls; }", all_stream_urls)
            await page.evaluate(_OVERLAY_JS)
            await asyncio.sleep(1)

            timestamp_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
            safe_domain = urlparse(url).netloc.replace(".", "_").replace(":", "_")

            vp_filename = f"{case_id}_{safe_domain}_{timestamp_str}_viewport.png"
            vp_path = os.path.join(screenshots_dir, vp_filename)
            await page.screenshot(path=vp_path, full_page=False, type="png")
            result["screenshots"].append(ScreenshotEvidence(
                filename=relative_results_path(vp_path),
                filepath=os.path.abspath(vp_path),
                file_hash_sha256=_sha256_file(vp_path),
                captured_at=datetime.now(timezone.utc),
                page_url=page.url,
                page_title=result["page_title"],
                visible_content_description="Viewport screenshot with stream overlay",
            ))

            fp_filename = f"{case_id}_{safe_domain}_{timestamp_str}_fullpage.png"
            fp_path = os.path.join(screenshots_dir, fp_filename)
            await page.screenshot(path=fp_path, full_page=True, type="png")
            result["screenshots"].append(ScreenshotEvidence(
                filename=relative_results_path(fp_path),
                filepath=os.path.abspath(fp_path),
                file_hash_sha256=_sha256_file(fp_path),
                captured_at=datetime.now(timezone.utc),
                page_url=page.url,
                page_title=result["page_title"],
                visible_content_description="Full-page screenshot",
            ))

            # ── Desktop screenshot (includes browser URL bar) ────────────
            # Headed mode only — captures browser chrome so URL bar is visible
            # in court evidence without any editing or annotation
            _effective_headless = settings.headless if headed_mode is None else (not headed_mode)
            if not _effective_headless:
                await asyncio.sleep(0.5)  # let OS render the window
                ds_filename = f"{case_id}_{safe_domain}_{timestamp_str}_desktop.png"
                ds_path = os.path.join(screenshots_dir, ds_filename)
                if _desktop_screenshot(ds_path):
                    result["screenshots"].append(ScreenshotEvidence(
                        filename=relative_results_path(ds_path),
                        filepath=os.path.abspath(ds_path),
                        file_hash_sha256=_sha256_file(ds_path),
                        captured_at=datetime.now(timezone.utc),
                        page_url=page.url,
                        page_title=result["page_title"],
                        visible_content_description="Desktop screenshot with browser URL bar (headed mode)",
                    ))
                    result["desktop_screenshot_captured"] = True
                    result["desktop_screenshot_path"] = relative_results_path(ds_path)
                    logger.info(f"[{case_id}] Desktop screenshot captured (URL bar visible)")
                    await notify_live_progress(
                        case_id,
                        "screenshots",
                        "Desktop screenshot captured with browser URL bar visible",
                        "success",
                        payload={"desktop_screenshot": relative_results_path(ds_path)},
                    )

            logger.info(f"[{case_id}] Screenshots captured. Streams: {len(candidate_streams)} live: {len(live_stream_urls)}")
            await notify_live_progress(case_id, "screenshots", f"Captured evidence screenshots for {len(candidate_streams)} stream signals ({len(live_stream_urls)} live-verified)")
            _autosave("post_screenshots")
        else:
            logger.info(f"[{case_id}] No streams detected — skipping screenshots")
            await notify_live_progress(case_id, "screenshots", "No stream signals detected yet; screenshots skipped", "warn")

        # ── Heuristic infringing content check ──────────────────────────
        body_text = await page.evaluate("() => document.body?.innerText || ''")
        result["visible_text_sample"] = body_text[:4000]
        lower_text = body_text.lower()
        target_tokens = re.findall(
            r"[a-z0-9]{3,}",
            " ".join([
                target_info.get("sport", "") if target_info else "",
                target_info.get("event", "") if target_info else "",
                target_info.get("teams", "") if target_info else "",
                " ".join((target_info.get("keywords", []) if target_info else [])[:12]),
            ]).lower(),
        )
        generic_indicators = ["live", "stream", "watch", "player", "video", "media", "broadcast", "channel"]
        content_indicators = list(dict.fromkeys(generic_indicators + target_tokens))
        dom_media = await page.evaluate("""() => ({
            videos: document.querySelectorAll('video, source').length,
            iframes: document.querySelectorAll('iframe').length,
        })""")
        result["infringing_content_visible"] = (
            any(ind in lower_text for ind in content_indicators)
            or bool(dom_media.get("videos"))
            or bool(dom_media.get("iframes"))
            or bool(result["blob_streams_detected"])
        )

        # ── Economic Forensics + Indian Nexus scan ────────────────────────
        # Scan full page HTML for crypto wallets, UPI IDs, betting affiliate IDs,
        # Telegram/WhatsApp links — strong legal evidence of who owns/funds the site.
        try:
            page_html = await page.evaluate("() => document.documentElement?.outerHTML || ''")
            _html_text = page_html[:300_000]  # cap at 300 KB for performance

            # ── Economic Forensics ────────────────────────────────────────
            _BTC_RE  = re.compile(r'\b(bc1[a-zA-HJ-NP-Z0-9]{25,87}|[13][a-zA-HJ-NP-Z0-9]{25,34})\b')
            _ETH_RE  = re.compile(r'\b(0x[a-fA-F0-9]{40})\b')
            _UPI_RE  = re.compile(r'\b([a-zA-Z0-9.\-_]{2,64}@(?:okicici|okhdfcbank|oksbi|okaxis|ybl|upi|paytm|ibl|pingpay|apl|barodampay|ezeepay|freecharge|kotak|rbl|hdfc|icici|sbi|axisbank|indianbank|mahb|myicici|okbizaxis|sbi|timecosmos|unipay|waicici|abbebank|allbank|axl|barodampay|cnrb|csbpay|dbs|dcb|dlb|eazypay|federal|finobank|idbi|indostar|iobnet|jkb|jsb|kbl|kcc|kvb|lime|mahb|msn|myairtel|okhdfcbank|okicicibank|oksbi|okaxis|payphi|pbs|pnb|pockets|postbank|psb|pytm|rbl|rblbank|saraswat|sib|tjsb|tmb|uboi|uco|ujjivan|upi|utib|utib0000rbl|vijb|yesbank)[a-zA-Z0-9.]*)\b', re.I)
            _CRYPTO_ADDR_RE = re.compile(r'\b(T[a-zA-HJ-NP-Z0-9]{33})\b')  # TRON/USDT TRC20
            _BETTING_AFF_RE = re.compile(r'(?:ref|aff|partner|promo)[=_/-]([a-zA-Z0-9_\-]{4,32})', re.I)

            btc_wallets   = list(dict.fromkeys(_BTC_RE.findall(_html_text)))[:10]
            eth_wallets   = list(dict.fromkeys(_ETH_RE.findall(_html_text)))[:10]
            tron_wallets  = list(dict.fromkeys(_CRYPTO_ADDR_RE.findall(_html_text)))[:10]
            upi_ids       = list(dict.fromkeys(_UPI_RE.findall(_html_text)))[:10]
            betting_affs  = list(dict.fromkeys(m for m in _BETTING_AFF_RE.findall(_html_text)))[:10]

            economic_forensics = {
                "crypto_wallets": btc_wallets + eth_wallets + tron_wallets,
                "upi_ids":        upi_ids,
                "betting_affiliate_ids": betting_affs,
                "ads_tracking_ids": [e.get("affiliate_id") for e in result.get("ad_networks_detected", []) if e.get("affiliate_id")],
                "monetization_notes": (
                    f"{len(btc_wallets + eth_wallets + tron_wallets)} crypto wallet(s), "
                    f"{len(upi_ids)} UPI ID(s), "
                    f"{len(betting_affs)} betting affiliate(s)"
                ),
            }
            result["economic_forensics"] = economic_forensics
            if any([btc_wallets, eth_wallets, tron_wallets, upi_ids, betting_affs]):
                logger.info(f"[{case_id}] Economic forensics: {economic_forensics['monetization_notes']}")

            # ── Indian Nexus ──────────────────────────────────────────────
            _TG_RE  = re.compile(r'https?://(?:t\.me|telegram\.(?:me|dog))/([a-zA-Z0-9_+]{3,64})', re.I)
            _WA_RE  = re.compile(r'https?://(?:wa\.me|chat\.whatsapp\.com)/([a-zA-Z0-9+]{8,})', re.I)
            _INSTA_RE = re.compile(r'https?://(?:www\.)?instagram\.com/([a-zA-Z0-9_.]{2,40})/?', re.I)
            _HINDI_RE = re.compile(r'[\u0900-\u097F]{4,}')  # Devanagari script
            _REGIONAL_RE = re.compile(r'[\u0980-\u09FF\u0A00-\u0A7F\u0A80-\u0AFF\u0B00-\u0B7F\u0B80-\u0BFF\u0C00-\u0C7F\u0C80-\u0CFF\u0D00-\u0D7F]{4,}')  # Bengali/Punjabi/Gujarati/Oriya/Telugu/Kannada/Malayalam

            telegram_groups  = list(dict.fromkeys(_TG_RE.findall(_html_text)))[:20]
            whatsapp_links   = list(dict.fromkeys(f"https://wa.me/{m}" for m in _WA_RE.findall(_html_text)))[:10]
            instagram_links  = list(dict.fromkeys(_INSTA_RE.findall(_html_text)))[:10]
            hindi_found      = bool(_HINDI_RE.search(_html_text))
            regional_found   = bool(_REGIONAL_RE.search(_html_text))
            lang_hint = "Hindi/Devanagari" if hindi_found else ("Regional Indian script" if regional_found else None)

            indian_nexus = {
                "telegram_groups":          telegram_groups,
                "whatsapp_links":           whatsapp_links,
                "instagram_handles":        instagram_links,
                "regional_language_detected": lang_hint,
                "social_aliasing":          [{"platform": "telegram", "handle": g} for g in telegram_groups[:5]],
            }
            result["indian_nexus"] = indian_nexus
            if telegram_groups or whatsapp_links:
                logger.info(f"[{case_id}] Indian nexus: {len(telegram_groups)} Telegram, {len(whatsapp_links)} WhatsApp, lang={lang_hint}")

        except Exception as _ef_err:
            logger.debug(f"[{case_id}] Economic/nexus scan failed (non-fatal): {_ef_err}")

        # ── Per-stream LLM verification ──────────────────────────────────
        # Include blob_entries in condition — MSE-only sites have no network streams
        if target_info and (candidate_streams or blob_entries):
            verification_streams = [req for req in candidate_streams if req.live_verified]
            # Adaptive verify cap: scale with the number of live-verified / high-confidence
            # candidates so simple pages don't pay for extra LLM calls, while busy multi-CDN
            # pages get the full budget. Bounded by settings.adaptive_verify_max.
            _high_count = sum(1 for r in candidate_streams if r.detection_confidence == "HIGH")
            if settings.adaptive_caps:
                # Guard: adaptive_verify_max must never collapse the cap below
                # max_verify_streams even under bad .env config. We always
                # honour max_verify_streams as the floor.
                _adaptive_ceiling = max(
                    settings.max_verify_streams, settings.adaptive_verify_max
                )
                _verify_cap = max(
                    settings.max_verify_streams,
                    min(
                        max(settings.max_verify_streams, _high_count or settings.max_verify_streams),
                        _adaptive_ceiling,
                    ),
                )
            else:
                _verify_cap = settings.max_verify_streams
            if verification_streams:
                verify_msg = (
                    f"Verifying up to {_verify_cap} live-verified candidate streams with LLM "
                    f"({len(verification_streams)}/{len(candidate_streams)} live, high-conf={_high_count})"
                )
            else:
                verification_streams = candidate_streams
                verify_msg = (
                    f"No live-verified streams yet; falling back to verifying up to "
                    f"{_verify_cap} raw candidate streams with LLM"
                )
            await notify_live_progress(
                case_id,
                "verification",
                verify_msg,
                "info" if verification_streams and verification_streams is candidate_streams else "success",
                payload={"live_verified": len([r for r in candidate_streams if r.live_verified]), "total": len(candidate_streams)},
            )
            from .llm_client import verify_client_from_config
            from .stream_verifier import verify_all_streams
            llm = verify_client_from_config(settings)

            confirmed_match_url: list[str] = []  # mutable container for callback

            async def _on_match(stream_url: str, confidence: str, description: str):
                logger.info(
                    f"\n{'='*60}\n"
                    f"  🚨 MATCH CONFIRMED  —  {confidence}\n"
                    f"  Stream : {stream_url}\n"
                    f"  LLM    : {description[:120]}\n"
                    f"{'='*60}"
                )
                confirmed_match_url.append(stream_url)

            async def _on_verify_api_issue(issue: dict, stream_url: str) -> str:
                issue_msg = issue.get("message") or "LLM API issue during stream verification."
                await notify_live_progress(
                    case_id,
                    "verification",
                    f"⚠ {issue_msg}",
                    "warn",
                )
                decision = await request_user_decision(
                    job_id=case_id,
                    stage="verification",
                    message=(
                        f"Verifier model '{issue.get('model')}' hit API issue "
                        f"({issue.get('type')}) while checking stream.\n\n"
                        f"Stream: {stream_url[:180]}"
                    ),
                    options=[
                        {"id": "retry_once", "label": "Retry this stream once"},
                        {"id": "continue", "label": "Skip this stream, continue run"},
                        {"id": "stop", "label": "Stop this run"},
                    ],
                    prompt_id=f"{case_id}:verify_api_issue:{issue.get('type','unknown')}",
                    timeout_seconds=30.0,
                    default_choice="continue",
                )
                return decision

            svrs = await verify_all_streams(
                streams=verification_streams,
                blob_streams=blob_entries,
                context=context,
                llm=llm,
                target_info=target_info,
                screenshots_dir=screenshots_dir,
                case_id=case_id,
                max_streams=_verify_cap,
                on_match_found=_on_match,
                on_api_issue=_on_verify_api_issue,
            )
            result["stream_verification_results"] = svrs

            if confirmed_match_url:
                result["confirmed_match"] = True
                result["confirmed_stream_url"] = confirmed_match_url[0]
                result["infringing_content_visible"] = True
                await notify_live_progress(case_id, "verification", "Target stream confirmed by verifier", "success")
            _autosave("post_verification")

    async def _run_basic_collection() -> None:
        """Full pipeline: LLM navigation + link sweep + Playwright capture."""
        _headless = settings.headless if headed_mode is None else (not headed_mode)
        # ── Stealth backend selection (playwright ↔ patchright) ──────────────
        # Patchright adds CDP-level leak patches that reduce bot detection on
        # fingerprint-heavy sites (CreepJS: 100%→67%). We keep this behind a
        # setting so you can A/B test. Import lazily so optional dependency
        # doesn't break runs when patchright isn't installed.
        _async_pw, _backend_label = resolve_backend(settings.stealth_backend)
        result.setdefault("notes_meta", {})["stealth_backend"] = _backend_label
        async with _async_pw() as pw:
            proxy_config = {"server": settings.proxy_url} if settings.proxy_url else None
            browser: Browser = await pw.chromium.launch(
                headless=_headless,
                args=["--no-sandbox", "--disable-setuid-sandbox", "--mute-audio",
                      "--disable-dev-shm-usage"],
                proxy=proxy_config,
            )
            # ── Fingerprint profile (rotating, deterministic per domain) ─────
            # Deterministic per-domain keeps retries looking like the same user
            # coming back — not a fleet of different OS/locales switching mid-flow,
            # which is a red flag for CF/Akamai bot-score heuristics.
            context_kwargs: dict = {"ignore_https_errors": True}
            fp_patch_js = ""
            if settings.fingerprint_rotate:
                try:
                    from .fingerprint import pick_profile, build_context_kwargs, build_navigator_patch_js
                    _seed = urlparse(url).netloc or url
                    _profile = pick_profile(seed=_seed)
                    context_kwargs.update(build_context_kwargs(_profile))
                    fp_patch_js = build_navigator_patch_js(_profile)
                    logger.info(
                        f"[{case_id}] fp-profile: locale={_profile['locale']} "
                        f"tz={_profile['timezone_id']} vp={_profile['viewport']} "
                        f"platform={_profile['platform']}"
                    )
                except Exception as _fp_err:
                    logger.debug(f"[{case_id}] fingerprint rotation failed, using defaults: {_fp_err}")
                    context_kwargs.update({
                        "viewport": {"width": 1280, "height": 900},
                        "user_agent": (
                            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
                        ),
                        "locale": "en-US",
                    })
            else:
                context_kwargs.update({
                    "viewport": {"width": 1280, "height": 900},
                    "user_agent": (
                        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                        "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
                    ),
                    "locale": "en-US",
                })

            context = await browser.new_context(**context_kwargs)
            if fp_patch_js:
                await context.add_init_script(script=fp_patch_js)
            await context.add_init_script(script=STEALTH_JS)

            # ── EasyList network-layer ad/popunder blocker ───────────────────
            # This kills popunder scripts, trackers, and click-hijack ad calls
            # at the request level — before their JS can even run. Allowlist
            # protects same-site + known stream hosts so legit embeds survive.
            _ad_block_stats = {"blocked": 0, "allowed_protected": 0}
            _page_host_target = (urlparse(url).hostname or "").lower()
            if settings.easylist_enabled:
                try:
                    from .ad_block import get_blocker, parse_extra_allowlist
                    _blocker = await get_blocker(
                        settings.easylist_cache_dir,
                        settings.easylist_refresh_hours,
                    )
                    _extra_allow = parse_extra_allowlist(settings.ad_allowlist_extra)
                    if _blocker is not None:
                        async def _easylist_route(route, request):
                            try:
                                req_url = request.url or ""
                                # Always let the user's target page + its own
                                # subresources through. Only care about
                                # third-party ad/tracker calls.
                                if _blocker.should_block(req_url, _page_host_target, _extra_allow):
                                    _ad_block_stats["blocked"] += 1
                                    await route.abort("blockedbyclient")
                                    return
                                await route.continue_()
                            except Exception:
                                # Any failure → fall open (never break runs)
                                try:
                                    await route.continue_()
                                except Exception:
                                    pass
                        await context.route("**/*", _easylist_route)
                        logger.info(
                            f"[{case_id}] EasyList blocker active "
                            f"(target={_page_host_target}, extra_allow={len(_extra_allow)})"
                        )
                except Exception as _abe:
                    logger.warning(f"[{case_id}] EasyList init failed ({_abe}) — continuing without it")

            # ── Load persisted session cookies (skips popup/age-verification replay) ──
            await _load_session_cookies(context)

            # ── 1. Total Iframe Piercing Hook ──────────────────────────────
            async def _inject_to_frame(frame):
                try:
                    await frame.evaluate(STEALTH_JS)
                except Exception:
                    pass
            context.on("page", lambda p: p.on("frameattached", lambda f: asyncio.ensure_future(_inject_to_frame(f))))
            _protected = set()
            _attach_context_listeners(context, _protected)
            page: Page = await context.new_page()
            _protected.add(id(page))   # main page — never auto-close
            # Attach dialog auto-dismiss to main page BEFORE any navigation,
            # so anti-adblock alerts fired during page-load don't freeze us.
            _attach_dialog_handler(page)

            # ── CDP Hardener: neutralize infinite debugger; loops ─────────────
            # Piracy sites inject `debugger;` in loops to stall automation tools.
            # Debugger.setSkipAllPauses tells V8 to silently ignore all pause requests.
            try:
                _cdp = await context.new_cdp_session(page)
                await _cdp.send("Debugger.enable")
                await _cdp.send("Debugger.setSkipAllPauses", {"skip": True})
                logger.info(f"[{case_id}] CDP Hardener: debugger traps disabled")
            except Exception as _cdp_e:
                logger.debug(f"[{case_id}] CDP Hardener unavailable: {_cdp_e}")

            # ── CDP Initiator-chain collector (forensic evidence upgrade) ─────
            # Records the full JS call stack that fetches each stream manifest/
            # segment. Proves the piracy page orchestrated the delivery — not a
            # random CDN background ping. Lightweight: stream URLs only.
            _cdp_chain_collector = None
            if settings.cdp_initiator_chains:
                try:
                    _cdp_chain_collector = CDPInitiatorCollector(
                        case_id=case_id,
                        max_depth=settings.cdp_chain_max_depth,
                        max_entries=settings.cdp_chains_max_entries,
                    )
                    ok = await _cdp_chain_collector.attach(page)
                    if ok:
                        logger.info(f"[{case_id}] CDP initiator-chain collector active")
                    else:
                        _cdp_chain_collector = None
                except Exception as _cc_e:
                    logger.debug(f"[{case_id}] CDP chain collector unavailable: {_cc_e}")
                    _cdp_chain_collector = None

            actual_url = await _goto_with_http_fallback(page, url)
            await asyncio.sleep(4)

            # ── JS challenge (Cloudflare / hCaptcha / Turnstile / DataDome) ────
            # A fresh fingerprint usually clears CF in ~5s. Give it a budget;
            # if still present, log and fall back to the existing CAPTCHA signal
            # branch below (which will flag player_error and trigger headed mode
            # or proxy rotation on the next retry strategy).
            if settings.challenge_detect:
                det = await _detect_js_challenge(page)
                if det:
                    logger.info(
                        f"[{case_id}] JS challenge detected: kind={det['kind']} "
                        f"selector={det.get('selector')} title={det.get('title','')[:80]}"
                    )
                    await notify_live_progress(
                        case_id, "challenge",
                        f"Anti-bot challenge on landing page ({det['kind']}) — waiting up to "
                        f"{settings.challenge_wait_seconds}s for auto-resolve",
                        "warn",
                    )
                    cleared = await _wait_for_challenge_resolution(page, settings.challenge_wait_seconds)
                    if cleared:
                        logger.info(f"[{case_id}] JS challenge cleared")
                        await notify_live_progress(case_id, "challenge", "Challenge cleared", "success")
                    else:
                        logger.warning(f"[{case_id}] JS challenge NOT cleared within budget")
                        result.setdefault("challenge_blocked", True)
                        result.setdefault("notes_partial", []).append(
                            f"unresolved_challenge={det['kind']}"
                        )
                        await notify_live_progress(
                            case_id, "challenge",
                            f"Challenge not auto-resolved ({det['kind']}); trying humanize + retry",
                            "warn",
                        )

            # ── Humanize: jittered scroll/move/dwell — improves bot-scores ─────
            if settings.humanize_interaction:
                try:
                    await _humanize_page(page, seed=urlparse(url).netloc)
                except Exception as _h_err:
                    logger.debug(f"[{case_id}] humanize failed (non-fatal): {_h_err}")

            # ── CAPTCHA / parking page early detection ────────────────────────
            _CAPTCHA_SIGNALS = (
                "recaptcha", "hcaptcha", "captcha", "i am not a robot",
                "verify you are human", "complete the security check",
                "cloudflare turnstile",
            )
            _PARKING_SIGNALS = (
                "this domain is for sale", "domain for sale", "parked domain",
                "godaddy", "namecheap parking", "domain expired",
                "under construction", "coming soon", "buy this domain",
            )
            try:
                _page_text_lower = (await page.evaluate(
                    "() => (document.body?.innerText || '').toLowerCase().slice(0, 3000)"
                ))
                if any(s in _page_text_lower for s in _CAPTCHA_SIGNALS):
                    logger.warning(f"[{case_id}] CAPTCHA detected on landing page — will attempt navigation anyway")
                    await notify_live_progress(
                        case_id, "navigation",
                        "CAPTCHA detected on landing page — headed mode or proxy rotation recommended",
                        "warn",
                    )
                    result["player_error"] = "CAPTCHA_DETECTED"
                elif any(s in _page_text_lower for s in _PARKING_SIGNALS):
                    logger.warning(f"[{case_id}] Parking/expired domain detected — aborting collection")
                    await notify_live_progress(
                        case_id, "navigation",
                        "Domain appears parked or expired — no content to collect",
                        "warn",
                    )
                    result["player_error"] = "DOMAIN_PARKED"
                    result["error"] = "Domain parked or expired"
                    return  # Early exit — nothing useful to collect
            except Exception:
                pass

            # ── Phase 0: Source navigator — scan HTML/JS without rendering ────
            from .source_navigator import source_navigate, fetch_source, extract_streams_from_source, extract_nav_links
            from .dom_navigator import dom_code_navigate
            from .llm_navigator import link_sweep_navigate
            from .llm_client import nav_client_from_config
            nav_result = {}
            if target_info:
                _nav_llm = nav_client_from_config(settings)

                # ── Domain-level site structure discovery ─────────────────────
                # Piracy sites: homepage → /live → /cricket/ipl → match page.
                # Rank candidate paths by keyword density before navigating so
                # source_navigator starts from the page most likely to have the stream.
                _candidate_start_url = url
                try:
                    from .source_navigator import get_playwright_cookies as _gpc
                    _cookies_for_crawl = await _gpc(context)
                    _homepage_html = await fetch_source(url, cookies=_cookies_for_crawl, timeout=8)
                    if _homepage_html:
                        _nav_links = extract_nav_links(_homepage_html, url, max_links=50)
                        _sport     = (target_info.get("sport") or "").lower()
                        _event     = (target_info.get("event") or "").lower()
                        _teams     = (target_info.get("teams") or "").lower()
                        _kws = set(re.findall(r'[a-z]{3,}', f"{_sport} {_event} {_teams}"))
                        # Also probe generic piracy path patterns
                        _PROBE_PATHS = [
                            "/live", "/cricket", "/football", "/sports", "/streams",
                            "/matches", "/watch", "/tv", "/channels", "/ipl", "/schedule",
                        ]
                        _probe_candidates: list[tuple[int, str]] = []
                        seen_probe: set[str] = set()
                        for _lnk in _nav_links:
                            _lu = _lnk.get("url", "")
                            _lt = (_lnk.get("text") or "").lower()
                            if not _lu or _lu in seen_probe:
                                continue
                            seen_probe.add(_lu)
                            _score = sum(1 for kw in _kws if kw in _lt or kw in _lu.lower())
                            _score += sum(2 for p in _PROBE_PATHS if _lu.lower().endswith(p) or p + "/" in _lu.lower())
                            if _score > 0:
                                _probe_candidates.append((_score, _lu))
                        _probe_candidates.sort(key=lambda x: x[0], reverse=True)
                        if _probe_candidates:
                            _best_score, _best_url = _probe_candidates[0]
                            # SSRF guard: validate discovered URL before using it
                            from .source_navigator import _is_safe_navigate_url as _safe_url
                            if _best_score >= 2 and _best_url != url and _safe_url(_best_url):
                                logger.info(f"[{case_id}] Site discovery: best candidate page: {_best_url[:70]} (score={_best_score})")
                                await notify_live_progress(
                                    case_id, "navigation",
                                    f"Site discovery: starting from ranked candidate page: {_best_url[:80]} (score={_best_score})",
                                    payload={"candidate_url": _best_url},
                                )
                                _candidate_start_url = _best_url
                except Exception as _disc_e:
                    logger.debug(f"[{case_id}] Site discovery error (non-fatal): {_disc_e}")

                logger.info(f"[{case_id}] Phase 0 — source navigator (httpx + regex/LLM, no browser render)")
                await notify_live_progress(case_id, "navigation", "Source navigator started (scanning HTML/JS for stream URLs)")
                src_result = await source_navigate(
                    start_url=_candidate_start_url,
                    target_info=target_info,
                    llm=_nav_llm,
                    playwright_context=context,
                    case_id=case_id,
                    max_hops=settings.source_nav_max_hops,
                    progress_cb=lambda stage, message, level="info", payload=None: notify_live_progress(case_id, stage, message, level, payload),
                )
                result["source_navigation"] = src_result

                if src_result.get("found"):
                    streams_found = src_result.get("streams", [])
                    method = src_result.get("method", "regex")
                    await notify_live_progress(
                        case_id, "source_nav",
                        f"✅ Source scan found {len(streams_found)} stream URL(s) directly in HTML/JS "
                        f"(method: {method}, hops: {src_result.get('hops', 1)}) — skipping browser navigation",
                        "success",
                        payload={"streams": streams_found[:3]},
                    )
                    from .models import ObservedNetworkRequest
                    from datetime import datetime, timezone
                    from urllib.parse import urlparse as _urlparse
                    for surl in streams_found:
                        if surl not in {r.url for r in _seen.values() if hasattr(r, 'url')}:
                            dom = _urlparse(surl).netloc
                            req = ObservedNetworkRequest(
                                url=surl,
                                domain=dom,
                                method="GET",
                                resource_type="media",
                                observed_at=datetime.now(timezone.utc),
                                source="source_nav",
                            )
                            _seen[surl] = req
                    nav_result = {
                        "found": True,
                        "steps": [],
                        "description": src_result.get("description", ""),
                        "backend": f"source_{method}",
                    }
                    result["navigation"] = nav_result
                    await asyncio.sleep(2)

                else:
                    src_reason = src_result.get("description", "no streams in source")
                    await notify_live_progress(
                        case_id, "source_nav",
                        f"Source scan: no stream URLs found in HTML/JS ({src_reason[:120]}) — switching to browser navigation",
                        "warn",
                    )
                    nav_result = await dom_code_navigate(
                        page=page,
                        target_info=target_info,
                        # Only exit nav when we have a HIGH-confidence stream.
                        # Previously this was `bool(_seen)` which treated weak
                        # URL patterns (/cdn/, /download/, /file/ on asset paths)
                        # as streams — causing the tool to short-circuit nav
                        # on the landing page before clicking into the actual
                        # match page.
                        stream_check_fn=_has_confirmed_stream,
                        stream_count_fn=lambda: sum(
                            1 for r in _seen.values()
                            if _has_strong_url_signal((r.url or "").lower())
                            or _is_stream_content_type((r.content_type or "").lower())
                        ),
                        case_id=case_id,
                        max_steps=settings.navigator_max_steps,
                        llm=_nav_llm,
                        browser_context=context,
                        progress_cb=lambda stage, message, level="info", payload=None: notify_live_progress(case_id, stage, message, level, payload),
                    )
                    # Use the final page (may have switched to a player tab)
                    # pop() removes it so it doesn't end up in result["navigation"] → json.dumps()
                    final_page = nav_result.pop("final_page", None)
                    if final_page is not None and final_page is not page:
                        try:
                            _ = final_page.url  # check page is still alive
                            page = final_page
                            logger.info(f"[{case_id}] Switched to player page: {page.url[:80]}")
                        except Exception:
                            pass  # player page already closed; keep original
                    result["navigation"] = nav_result
                    nav_found = nav_result.get("found", False)
                    nav_steps = len(nav_result.get("steps", []))
                    nav_desc  = nav_result.get("description", "")
                    nav_backend = nav_result.get("backend", "dom_llm")

                    # Surface navigation-specific failure reasons to the user
                    if nav_found:
                        await notify_live_progress(
                            case_id, "navigation",
                            f"✅ Browser navigation found stream — {nav_desc[:100]} ({nav_steps} steps, {nav_backend})",
                            "success",
                        )
                    else:
                        # Check if LLM rate limit was the cause
                        give_up_steps = [s for s in nav_result.get("steps", []) if s.get("action") == "give_up"]
                        rate_limit_cause = any(
                            "rate limit" in (s.get("reason") or "").lower()
                            for s in give_up_steps
                        )
                        if rate_limit_cause:
                            await notify_live_progress(
                                case_id, "navigation",
                                f"⚠ Navigation stopped: LLM API quota exhausted after {nav_steps} steps. "
                                f"Switch model in .env (e.g. LLM_MODEL=groq/llama-3.3-70b-versatile) or wait for quota reset.",
                                "warn",
                            )
                        elif nav_steps == 0:
                            await notify_live_progress(
                                case_id, "navigation",
                                "⚠ Navigation did not start — no LLM configured or page failed to load.",
                                "warn",
                            )
                        else:
                            await notify_live_progress(
                                case_id, "navigation",
                                f"Navigation exhausted {nav_steps} steps without finding a stream ({nav_desc[:100]})",
                                "warn",
                            )
                    await asyncio.sleep(2)

                # ── Phase 2: Broad link sweep if Phase 1 didn't confirm ───
                if not nav_result.get("found"):
                    logger.info(f"[{case_id}] DOM nav didn't confirm — starting link sweep")
                    await notify_live_progress(case_id, "navigation", "DOM navigator did not confirm target; starting broader link sweep", "warn")
                    # Keep Phase 1 streams — only re-dedup iframes for new pages
                    _seen_iframe_urls.clear()
                    sweep_urls = await link_sweep_navigate(
                        page=page,
                        base_domain=url,
                        # Same fix as nav: require strong/confirmed signal, not
                        # just any _seen entry (weak URL patterns cause false exits)
                        seen_stream_callback=_has_confirmed_stream,
                        max_pages=8,
                    )
                    nav_result["sweep_pages"] = sweep_urls
                    nav_result["sweep_count"] = len(sweep_urls)
                    result["navigation"] = nav_result
                    logger.info(f"[{case_id}] Link sweep visited {len(sweep_urls)} pages. Streams: {len(_seen)}")
                    await notify_live_progress(case_id, "navigation", f"Link sweep visited {len(sweep_urls)} pages")
                    await asyncio.sleep(2)

            # ── Phase 2.5: Iframe Engagement Loop ────────────────────────
            # Click each visible iframe element + high-z-index play overlays
            # to trigger lazy-loaded players that only start on user interaction
            eng = await _engage_iframes(page)
            if eng:
                logger.info(f"[{case_id}] Iframe engagement: {eng} interaction(s)")
                await asyncio.sleep(2)

            # ── Phase 3: Finalize + screenshots ──────────────────────────
            if nav_result.get("found") or _seen:
                await _finalize_and_verify(page, context)
            else:
                logger.warning(f"[{case_id}] Target page/player not reached. Skipping screenshots.")

            # Best-effort cleanup of injected browser-side hooks before teardown.
            for _p in context.pages:
                try:
                    await _p.evaluate("""
                        () => {
                            try {
                                (window.__titanCleanupHooks || []).forEach(fn => {
                                    try { if (typeof fn === 'function') fn(); } catch(e) {}
                                });
                                window.__titanCleanupHooks = [];
                                window.__titanMutationWatcher = false;
                            } catch(e) {}
                        }
                    """)
                except Exception:
                    pass

            # Save session cookies so retries/future visits skip popup replay
            await _save_session_cookies(context)
            # Persist ad-block stats into notes_meta for the report
            try:
                nm = result.setdefault("notes_meta", {})
                nm["ad_block"] = dict(_ad_block_stats)
                nm["ad_block"]["enabled"] = settings.easylist_enabled
            except Exception:
                pass
            # Persist CDP initiator chains (forensic evidence of delivery path)
            try:
                if _cdp_chain_collector is not None:
                    notes = result.setdefault("notes", {})
                    notes["cdp_initiator_chains"] = _cdp_chain_collector.summary()
                    await _cdp_chain_collector.detach()
            except Exception:
                pass
            await context.close()
            await browser.close()

    # ── Main execution ────────────────────────────────────────────────────
    try:
        await _run_basic_collection()

    except Exception as e:
        err_str = str(e)
        result["error"] = err_str
        logger.error(f"[{case_id}] Browser error for {url}: {e}")

        # Surface specific, actionable error messages to the user
        if "target page" in err_str.lower() and "closed" in err_str.lower():
            msg = "⚠ Browser page was closed unexpectedly — likely a bot-detection redirect or popup crash. Try enabling a proxy in .env (PROXY_URL=...)."
        elif "net::err_" in err_str.lower() or "err_connection" in err_str.lower():
            msg = f"⚠ Network error loading {url} — site may be down or blocked: {err_str[:150]}"
        elif "timeout" in err_str.lower():
            msg = f"⚠ Page load timed out for {url} — site is very slow or unresponsive: {err_str[:150]}"
        elif "context or browser has been closed" in err_str.lower():
            msg = "⚠ Browser context closed mid-run — site may have triggered a crash or memory issue."
        else:
            msg = f"⚠ Browser error: {err_str[:200]}"

        await notify_live_progress(case_id, "error", msg, level="error")

    return result


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()
