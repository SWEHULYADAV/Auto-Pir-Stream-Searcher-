"""
Browser fingerprint rotation — picks a fresh, self-consistent profile per run.

A "self-consistent" profile means the UA string matches the platform, the
viewport matches a real device class (desktop vs laptop vs tablet), and the
locale/timezone pair is geographically plausible. This matters because modern
anti-bot stacks (Cloudflare Turnstile, Akamai Bot Manager, PerimeterX) flag
inconsistencies (e.g. a Mac UA with `platform: Linux x86_64`) far more
aggressively than an unrecognized UA string on its own.

Profiles here are real Chrome-stable builds on common OS+GPU combinations
seen in the target audience (India + EU + SEA). Easy to extend — just add a
dict with the same keys.
"""

from __future__ import annotations

import random
from typing import Any, TypedDict


class FingerprintProfile(TypedDict):
    user_agent: str
    viewport: dict[str, int]
    locale: str
    timezone_id: str
    platform: str                # navigator.platform value (must match UA)
    hardware_concurrency: int
    device_memory: int
    languages: list[str]
    color_scheme: str            # "light" or "dark"
    reduced_motion: str          # "reduce" or "no-preference"
    accept_language: str         # matches locale + languages


_PROFILES: list[FingerprintProfile] = [
    # Windows 10 + Chrome 124 + NVIDIA — IN locale (primary target audience)
    {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "viewport": {"width": 1536, "height": 864},
        "locale": "en-IN",
        "timezone_id": "Asia/Kolkata",
        "platform": "Win32",
        "hardware_concurrency": 8,
        "device_memory": 8,
        "languages": ["en-IN", "en-GB", "en"],
        "color_scheme": "light",
        "reduced_motion": "no-preference",
        "accept_language": "en-IN,en-GB;q=0.9,en;q=0.8",
    },
    # Windows 11 + Chrome 125 + AMD — US locale
    {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
        "viewport": {"width": 1920, "height": 1080},
        "locale": "en-US",
        "timezone_id": "America/New_York",
        "platform": "Win32",
        "hardware_concurrency": 12,
        "device_memory": 16,
        "languages": ["en-US", "en"],
        "color_scheme": "dark",
        "reduced_motion": "no-preference",
        "accept_language": "en-US,en;q=0.9",
    },
    # Windows 10 laptop + Chrome 123 + Intel iGPU — UK locale
    {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
        "viewport": {"width": 1366, "height": 768},
        "locale": "en-GB",
        "timezone_id": "Europe/London",
        "platform": "Win32",
        "hardware_concurrency": 4,
        "device_memory": 8,
        "languages": ["en-GB", "en"],
        "color_scheme": "light",
        "reduced_motion": "no-preference",
        "accept_language": "en-GB,en;q=0.9",
    },
    # macOS + Chrome 124 + Apple GPU
    {
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "viewport": {"width": 1440, "height": 900},
        "locale": "en-US",
        "timezone_id": "America/Los_Angeles",
        "platform": "MacIntel",
        "hardware_concurrency": 10,
        "device_memory": 16,
        "languages": ["en-US", "en"],
        "color_scheme": "dark",
        "reduced_motion": "no-preference",
        "accept_language": "en-US,en;q=0.9",
    },
    # Linux + Chrome 124 — SG locale (SEA piracy clusters)
    {
        "user_agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "viewport": {"width": 1680, "height": 1050},
        "locale": "en-SG",
        "timezone_id": "Asia/Singapore",
        "platform": "Linux x86_64",
        "hardware_concurrency": 8,
        "device_memory": 16,
        "languages": ["en-SG", "en"],
        "color_scheme": "light",
        "reduced_motion": "no-preference",
        "accept_language": "en-SG,en;q=0.9",
    },
    # Windows 10 + Chrome 124 — DE locale
    {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "viewport": {"width": 1600, "height": 900},
        "locale": "de-DE",
        "timezone_id": "Europe/Berlin",
        "platform": "Win32",
        "hardware_concurrency": 6,
        "device_memory": 8,
        "languages": ["de-DE", "de", "en-US", "en"],
        "color_scheme": "light",
        "reduced_motion": "no-preference",
        "accept_language": "de-DE,de;q=0.9,en-US;q=0.8,en;q=0.7",
    },
]


def pick_profile(seed: str | None = None) -> FingerprintProfile:
    """Pick a profile. If `seed` is provided (e.g. target domain), the choice is
    deterministic per seed so retries reuse the same identity — avoids the
    "one user switched OS mid-session" red flag that CF/Akamai raise."""
    if seed:
        rng = random.Random(seed)
        return rng.choice(_PROFILES)
    return random.choice(_PROFILES)


def build_context_kwargs(profile: FingerprintProfile) -> dict[str, Any]:
    """Return kwargs dict ready to spread into `browser.new_context(**...)`."""
    return {
        "user_agent": profile["user_agent"],
        "viewport": profile["viewport"],
        "locale": profile["locale"],
        "timezone_id": profile["timezone_id"],
        "color_scheme": profile["color_scheme"],
        "reduced_motion": profile["reduced_motion"],
        "extra_http_headers": {"Accept-Language": profile["accept_language"]},
    }


def build_navigator_patch_js(profile: FingerprintProfile) -> str:
    """JS snippet to run in every frame so JS-side fingerprints match the context.
    Playwright sets UA + locale at network/request level but navigator.platform,
    navigator.languages, hardwareConcurrency and deviceMemory still come from the
    real Chromium binary — and anti-bot stacks cross-check them against the UA.
    """
    # JSON-safe serialization to inline into the script (avoids backslash hell).
    import json as _json
    languages_js = _json.dumps(profile["languages"])
    return f"""
(function() {{
    try {{ Object.defineProperty(navigator, 'platform',             {{ get: () => {_json.dumps(profile['platform'])} }}); }} catch(e) {{}}
    try {{ Object.defineProperty(navigator, 'languages',            {{ get: () => {languages_js} }}); }} catch(e) {{}}
    try {{ Object.defineProperty(navigator, 'language',             {{ get: () => {_json.dumps(profile['languages'][0])} }}); }} catch(e) {{}}
    try {{ Object.defineProperty(navigator, 'hardwareConcurrency',  {{ get: () => {profile['hardware_concurrency']} }}); }} catch(e) {{}}
    try {{ Object.defineProperty(navigator, 'deviceMemory',         {{ get: () => {profile['device_memory']} }}); }} catch(e) {{}}
    // Chromium's `userAgentData` is the modern canonical fingerprint source;
    // if the site queries it, keep it consistent with the UA string.
    try {{
        if (navigator.userAgentData) {{
            var _origBrands = navigator.userAgentData.brands;
            var _platform = {_json.dumps(profile['platform'])};
            Object.defineProperty(navigator.userAgentData, 'platform', {{
                get: () => _platform.startsWith('Mac') ? 'macOS' :
                          _platform.startsWith('Linux') ? 'Linux' : 'Windows'
            }});
        }}
    }} catch(e) {{}}
}})();
"""
