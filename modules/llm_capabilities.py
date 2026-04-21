"""
LLM capability detection (vision + live web-search grounding).

Single source of truth for questions like:
  - "Does `groq/compound-mini` support live web search?"
  - "Does `ollama/llama3.2` support images?"
  - "Which grounding tool should I attach for `gemini/gemini-2.5-flash`?"

The rest of the codebase should NEVER string-match model names directly —
always go through this module so new providers get added in one place.

Design goals:
  1. Pure-data: no imports of heavy libraries; safe to load at startup.
  2. Deterministic: same model string → same capability tuple.
  3. Honest: when capability is not supported, `reason` explains why,
     and the caller logs that plainly to the user.
  4. Extensible: add a model family by editing the rule tables at the top.

Supported grounded-search backends (as of 2026-04):
  - Gemini 1.5+ / 2.x / 3.x         → tools=[{"googleSearch": {}}]
  - Groq Compound / Compound-Mini   → server-side automatic, no tools param
  - Perplexity Sonar family         → server-side automatic, no tools param
  - OpenAI gpt-4o-search-preview    → tools=[{"type": "web_search"}]
  - Anthropic Claude (3.5+/4 with
    web_search tool)                → tools=[{"type": "web_search_20250305",
                                               "name": "web_search"}]

Anything else → returns grounded=False with a clear reason, caller falls
back to DuckDuckGo or logs a warning.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional


# ── Grounded search capability ───────────────────────────────────────────────
# Each rule: (regex matching model name, backend label, tool payload or None)
# A `tool payload of None` means the provider runs search server-side and the
# caller does not need to pass any `tools=[...]` parameter.
_GROUNDING_RULES: list[tuple[re.Pattern, str, Optional[list[dict]]]] = [
    # Gemini — all 1.5+, 2.x, 3.x (flash/pro/exp) have googleSearch grounding.
    # Gemini 1.0 / nano / embedding models do NOT.
    (re.compile(r"(?i)(^|/)gemini[-/]?(1\.5|2(\.\d+)?|3(\.\d+)?|2\.5|flash|pro|exp|lite)"),
     "gemini-googleSearch",
     [{"googleSearch": {}}]),

    # Groq Compound — server-side web search (powered by Tavily).
    # Only `groq/compound` and `groq/compound-mini` have built-in web search.
    (re.compile(r"(?i)(^|/)groq/compound(?:-mini)?$"),
     "groq-compound",
     None),

    # Perplexity Sonar family — all Sonar models auto-search.
    (re.compile(r"(?i)(^|/)(perplexity/)?sonar(-\w+)?"),
     "perplexity-sonar",
     None),

    # OpenAI search-preview — chat-completions model with built-in web tool.
    (re.compile(r"(?i)(^|/)(openai/)?gpt-4o-search-preview"),
     "openai-websearch",
     [{"type": "web_search"}]),

    # OpenAI Responses API search (not chat-completions — flagged but not
    # auto-wired because our stack uses /chat/completions).
    (re.compile(r"(?i)(^|/)(openai/)?gpt-(4o|5)-search"),
     "openai-websearch",
     [{"type": "web_search"}]),

    # Anthropic Claude with web_search tool (3.5 Sonnet+ / 4.x).
    (re.compile(r"(?i)(^|/)(anthropic/)?claude-(sonnet-4|3\.7|3\.5-sonnet|4|opus-4)"),
     "claude-websearch",
     [{"type": "web_search_20250305", "name": "web_search"}]),
]


# ── Vision capability ────────────────────────────────────────────────────────
# Positive rules (match → vision supported). Evaluated in order.
_VISION_POSITIVE: tuple[re.Pattern, ...] = (
    # Llama 4 family is natively multimodal
    re.compile(r"(?i)llama[- ]?4"),
    # Gemini 1.5+ / 2.x / 3.x all accept images
    re.compile(r"(?i)(^|/)gemini[-/]?(1\.5|2(\.\d+)?|3(\.\d+)?|pro|flash|exp)"),
    # OpenAI 4o / 4-turbo / 4-vision / 5
    re.compile(r"(?i)gpt-(4o|4-turbo|4-vision|5)"),
    # Anthropic Claude 3+ / 4
    re.compile(r"(?i)claude-(3|3\.5|3\.7|4|sonnet-4|opus-4|haiku-4)"),
    # Ollama vision tags
    re.compile(r"(?i)(llava|bakllava|moondream|llama3\.2-vision|vision)"),
)

# Negative rules (match → explicitly NO vision, overrides positives).
_VISION_NEGATIVE: tuple[re.Pattern, ...] = (
    # Text-only Groq families
    re.compile(r"(?i)(^|/)llama-3\.(1|3)"),
    re.compile(r"(?i)(^|/)mixtral"),
    re.compile(r"(?i)(^|/)qwen3"),
    re.compile(r"(?i)(^|/)gpt-oss"),
    re.compile(r"(?i)(^|/)whisper"),
    re.compile(r"(?i)(^|/)prompt-guard"),
    # Groq Compound systems are text-only at chat level
    re.compile(r"(?i)(^|/)groq/compound"),
    # Embedding / reranker / TTS — no vision
    re.compile(r"(?i)(embedding|embed-|rerank|tts-)"),
)


@dataclass(frozen=True)
class ModelCapabilities:
    """Resolved capabilities for a given model string."""
    model: str
    grounded_search: bool = False
    grounded_backend: Optional[str] = None
    grounding_tools: Optional[list[dict]] = None
    vision: bool = False
    reasons: dict[str, str] = field(default_factory=dict)

    def summary_line(self) -> str:
        """One-liner for startup logs."""
        gs = f"grounded={self.grounded_backend or 'no'}"
        vs = f"vision={'yes' if self.vision else 'no'}"
        return f"{self.model}: {gs}, {vs}"


def detect(model: str) -> ModelCapabilities:
    """
    Return a `ModelCapabilities` object describing what the given model
    can and cannot do. Safe to call with empty strings (returns
    all-false capabilities).
    """
    name = (model or "").strip()
    reasons: dict[str, str] = {}

    # Grounding
    grounded = False
    backend = None
    tools = None
    for pattern, label, payload in _GROUNDING_RULES:
        if pattern.search(name):
            grounded = True
            backend = label
            tools = payload
            reasons["grounded_search"] = f"matched rule `{label}`"
            break
    if not grounded:
        reasons["grounded_search"] = (
            f"model '{name}' has no known live-web-search backend — "
            "will use training knowledge or DuckDuckGo fallback"
        )

    # Vision — negatives override positives
    vision = False
    for bad in _VISION_NEGATIVE:
        if bad.search(name):
            reasons["vision"] = f"text-only family (matched `{bad.pattern}`)"
            return ModelCapabilities(
                model=name,
                grounded_search=grounded,
                grounded_backend=backend,
                grounding_tools=tools,
                vision=False,
                reasons=reasons,
            )
    for good in _VISION_POSITIVE:
        if good.search(name):
            vision = True
            reasons["vision"] = f"vision-capable (matched `{good.pattern}`)"
            break
    if not vision and "vision" not in reasons:
        reasons["vision"] = (
            f"model '{name}' is not in the vision allowlist — "
            "image inputs will be skipped / text-only fallback used"
        )

    return ModelCapabilities(
        model=name,
        grounded_search=grounded,
        grounded_backend=backend,
        grounding_tools=tools,
        vision=vision,
        reasons=reasons,
    )


# ── Convenience helpers used by web_searcher / llm_client ────────────────────

def apply_grounding(kwargs: dict, caps: ModelCapabilities) -> dict:
    """
    Mutate a litellm.acompletion kwargs dict to enable live web search for
    the model described by `caps`. Returns the same dict for chaining.

    - Gemini:      adds tools=[{"googleSearch": {}}] and temperature=0.0
    - Groq Compound / Perplexity / OpenAI search: no tools needed,
      or adds the provider-specific tool payload.
    - Unsupported: leaves kwargs untouched (caller should log + fall back).
    """
    if not caps.grounded_search:
        return kwargs
    if caps.grounding_tools:
        existing = list(kwargs.get("tools") or [])
        # De-dupe — don't attach the same tool twice on retries
        for t in caps.grounding_tools:
            if t not in existing:
                existing.append(t)
        kwargs["tools"] = existing
    # Force temperature 0 on deterministic grounded lookups — stops the
    # model from creatively paraphrasing cited facts.
    kwargs["temperature"] = 0.0
    return kwargs


def recommended_grounded_models() -> list[str]:
    """User-facing list printed when their chosen model is not capable."""
    return [
        "gemini/gemini-2.5-flash      (free tier, Google Search grounding)",
        "groq/compound-mini           (Groq key you already have)",
        "groq/compound                (Groq key — more comprehensive)",
        "anthropic/claude-sonnet-4    (Anthropic key, web_search tool)",
        "perplexity/sonar             (Perplexity key)",
        "openai/gpt-4o-search-preview (OpenAI key)",
    ]
