import os
from pydantic_settings import BaseSettings
from pydantic import ConfigDict
from typing import Optional

class Settings(BaseSettings):
    model_config = ConfigDict(env_file=".env")
    # Server
    host: str = "0.0.0.0"
    port: int = 8000

    # Browser
    headless: bool = False
    browser_timeout: int = 30000
    stream_wait_seconds: int = 10

    # Proxy (optional)
    proxy_url: Optional[str] = None

    # Results folder — structure: results/{domain}/screenshots/ + results/{domain}/report_{case_id}.json
    results_dir: str = "results"
    screenshot_dir: Optional[str] = None
    reports_dir: Optional[str] = None

    # Navigation
    navigator_max_steps: int = 25
    navigator_countdown_wait_cap: int = 35
    source_nav_max_hops: int = 8    # max httpx hops in source navigator (Phase 0)
    max_verify_streams: int = 8     # max streams to run LLM verification on per domain

    # Stream live-check options
    skip_live_check: bool = False   # Set True for token-rotated CDNs (Akamai/CF tokens expire fast)
    prefer_http: bool = False       # Set True for piracy sites that don't support HTTPS
    stream_live_check_concurrency: int = 6  # parallel HEAD/GETs in _check_stream_live sweeps

    # Multi-server / multi-language / multi-quality sweep caps
    # Previously hardcoded at 6/6. With wider language+quality coverage we need more room.
    sweep_cap: int = 12                    # max server/lang/quality buttons clicked per page
    per_server_live_check_cap: int = 10    # live-check up to N new streams captured per server

    # Adaptive caps: scale verify/sweep caps up on complex pages (many iframes/buttons)
    # and down on simple ones to save LLM budget.
    adaptive_caps: bool = True
    adaptive_verify_max: int = 12          # upper bound when adaptive_caps=True
    adaptive_sweep_max: int = 20           # upper bound when adaptive_caps=True

    # Anti-bot hardening
    fingerprint_rotate: bool = True        # rotate UA/viewport/locale/timezone/hwC per run
    humanize_interaction: bool = True      # random scroll/dwell/click jitter
    challenge_detect: bool = True          # detect CF/hCaptcha/Turnstile and wait/fallback
    challenge_wait_seconds: int = 20       # max time to wait for a challenge to auto-resolve

    # Batch concurrency — max domains processed simultaneously (each needs its own browser)
    batch_concurrency: int = 3      # Lower on machines with <8 GB RAM; raise on servers

    # Security — set API_TOKEN in .env to require X-API-Token header on all endpoints.
    # Leave empty/unset for local-only use (tool bound to 127.0.0.1 is safe without token).
    api_token: Optional[str] = None

    # Organization info for reports
    org_name: str = "Antipiracy Enforcement Unit"
    org_contact: str = "enforcement@example.com"

    # LLM configuration
    # Model examples:
    #   OpenAI:    gpt-4o
    #   Anthropic: claude-sonnet-4-6
    #   Gemini:    gemini/gemini-2.0-flash
    #   Groq:      groq/llama-3.3-70b-versatile
    #   Ollama:    ollama/llama3.2        (no API key needed)
    #   Mistral:   mistral/mistral-large-latest
    # Default: Gemini 2.5 Flash (best grounded-search model — free tier available
    # from https://aistudio.google.com/apikey). Gemini models automatically get
    # live Google Search grounding in web_searcher.py when model name contains
    # "gemini", so facts stay fresh for live/recent sports events.
    # Switch to any model later without code changes:
    #   claude-sonnet-4-6             (Anthropic — best quality, paid)
    #   gpt-4o                        (OpenAI — paid)
    #   groq/llama-3.3-70b-versatile  (Groq — fast, free tier, NO grounding)
    #   ollama/llama3.2               (local — no data leaves your machine)
    # Primary LLM — used for web research and as fallback for all roles if
    # the role-specific models below are not set.
    llm_model: str = "gemini/gemini-2.5-flash"
    llm_api_key: Optional[str] = None
    llm_base_url: Optional[str] = None

    # Navigation LLM — drives DOM navigation. Fast/cheap model preferred
    # (e.g. groq/llama-4-scout-17b-16e-instruct) since it runs many short steps.
    # Falls back to llm_model if not set.
    nav_llm_model: Optional[str] = None
    nav_llm_api_key: Optional[str] = None
    nav_llm_base_url: Optional[str] = None

    # Verification LLM — vision model for screenshot analysis. Must support images.
    # Falls back to llm_model if not set.
    verify_llm_model: Optional[str] = None
    verify_llm_api_key: Optional[str] = None
    verify_llm_base_url: Optional[str] = None

    # Research LLM — for web_searcher grounding (Gemini models get googleSearch tool).
    # Separate from llm_model so you can keep navigation on a cheap model but still
    # run research against a grounded Gemini model. Falls back to llm_model if unset.
    research_llm_model: Optional[str] = None
    research_llm_api_key: Optional[str] = None
    research_llm_base_url: Optional[str] = None

    # ── Stealth backend ──────────────────────────────────────────────────────
    # "playwright" = stock microsoft/playwright (fastest to launch)
    # "patchright" = patchright.async_api (CDP-level leak patches; drop-in;
    #                Chromium only; reduces CreepJS detection from 100%→~67%)
    # "auto"       = try patchright first, fall back to playwright on ImportError
    # Controlled via .env so you can A/B test without code changes.
    stealth_backend: str = "auto"

    # ── EasyList / ad-block network layer ────────────────────────────────────
    # When True, loads EasyList + EasyPrivacy filters at startup and blocks
    # matching requests via page.route(). Popunders, click-hijackers, and
    # trackers die before the JS that spawns them even runs.
    easylist_enabled: bool = True
    # Cache path for compiled filter sets (avoids redownload every run)
    easylist_cache_dir: str = ".easylist_cache"
    # Max age (hours) before EasyList is redownloaded. 24h = daily refresh.
    easylist_refresh_hours: int = 24
    # CRITICAL: domains in this CSV are NEVER blocked even if EasyList would
    # match them. This protects legitimate streaming/embed hosts that sometimes
    # share ad-infra (e.g. vidsrc.to, streamtape, vidcloud). Comma-separated,
    # one domain per entry. Empty = use built-in stream-host allowlist.
    ad_allowlist_extra: Optional[str] = None

    # ── CDP initiator-chain capture (forensic evidence upgrade) ──────────────
    # When True, opens a CDP session and subscribes to Network.requestWillBeSent
    # to record the full initiator chain (iframe → script → xhr → .m3u8).
    # Saved under notes["cdp_initiator_chains"] in the evidence record.
    cdp_initiator_chains: bool = True
    # Max chain depth to store (prevents runaway on heavily-instrumented sites)
    cdp_chain_max_depth: int = 8
    # Cap total chains stored per case (stream URLs only — filtered)
    cdp_chains_max_entries: int = 50

    # ── Planner / Validator loop ─────────────────────────────────────────────
    # When True, on navigation drift (same-DOM twice OR URL regression) a small
    # LLM planner decomposes the goal into subgoals and a validator verifies
    # each step's screenshot matches the intended subgoal. Light-touch — only
    # activates on stuck navigation, not every click.
    planner_validator_enabled: bool = True
    # Minimum drift events (same-DOM/regression) before planner activates
    planner_trigger_drift_count: int = 2
    # Use a cheaper model for planning to keep cost low (falls back to nav model)
    planner_llm_model: Optional[str] = None

    def __init__(self, **values):
        super().__init__(**values)

        # VISION_LLM_* is an alias for VERIFY_LLM_* (user-friendly naming in .env).
        # If VISION_LLM_MODEL is set and VERIFY_LLM_MODEL is not, copy it over
        # so both naming conventions work interchangeably.
        _vision_model = os.getenv("VISION_LLM_MODEL")
        if _vision_model and not self.verify_llm_model:
            self.verify_llm_model = _vision_model
        _vision_key = os.getenv("VISION_LLM_API_KEY")
        if _vision_key and not self.verify_llm_api_key:
            self.verify_llm_api_key = _vision_key
        _vision_base = os.getenv("VISION_LLM_BASE_URL")
        if _vision_base and not self.verify_llm_base_url:
            self.verify_llm_base_url = _vision_base

        # Ensure Gemini-specific env vars are set for underlying SDKs
        key = self.llm_api_key or os.getenv("GEMINI_API_KEY") or os.getenv("GOOGLE_API_KEY")
        if key:
            self.llm_api_key = key
            os.environ["GEMINI_API_KEY"] = key
            os.environ["GOOGLE_API_KEY"] = key


settings = Settings()
