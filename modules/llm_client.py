"""
Unified LLM client supporting multiple providers via litellm.
Supports: OpenAI, Anthropic, Google Gemini, Groq, Ollama, Cohere, Mistral, etc.
"""

import base64
import logging
from pathlib import Path

import litellm

logger = logging.getLogger(__name__)
litellm.set_verbose = False

# Track which text-only models we've already warned about, so we log once
# per model per process instead of spamming on every screenshot.
_VISION_WARN_SEEN: set[str] = set()


def _warn_once_vision(model: str) -> None:
    """Log a clear, user-facing warning when the verification model is
    text-only. Fires once per model per process."""
    if model in _VISION_WARN_SEEN:
        return
    _VISION_WARN_SEEN.add(model)
    try:
        from .llm_capabilities import detect
        reason = detect(model).reasons.get("vision", "no vision support detected")
    except Exception:
        reason = "no vision support detected"
    logger.warning(
        f"⚠ Vision verification requested, but model '{model}' cannot "
        f"process images. Reason: {reason}. Falling back to text-only "
        f"(matches_target will be CANNOT_DETERMINE). "
        f"For visual stream verification, set VERIFY_LLM_MODEL to a "
        f"vision-capable model (e.g. gemini/gemini-2.5-flash, "
        f"groq/meta-llama/llama-4-scout-17b-16e-instruct, "
        f"openai/gpt-4o, anthropic/claude-sonnet-4)."
    )


def _safe_temperature(model: str, requested: float) -> float:
    """Gemini 2.0+ / 3.x models require temperature >= 1.0 to avoid infinite-loop warnings."""
    low = (model or "").lower()
    if "gemini" in low and requested < 1.0:
        # Check for any Gemini model version that requires temp >= 1.0
        # gemini-2.0, gemini-3.x, gemini-2.5, etc.
        import re as _re
        m = _re.search(r"gemini-?(\d+)", low)
        if m and int(m.group(1)) >= 2:
            return 1.0
    return requested


class LLMClient:
    def __init__(self, model: str, api_key: str | None = None, base_url: str | None = None):
        self.model = model
        self.api_key = api_key
        self.base_url = base_url

    def _call_kwargs(self, extra: dict | None = None) -> dict:
        kw = {"model": self.model}
        if self.api_key:
            kw["api_key"] = self.api_key
        if self.base_url:
            kw["base_url"] = self.base_url
        if extra:
            kw.update(extra)
        return kw

    async def complete(
        self,
        messages: list[dict],
        image_path: str | None = None,
        temperature: float = 0.2,
    ) -> str:
        """
        Chat completion. If image_path is given, attaches the image to the LAST
        user message so the LLM can see the current screenshot while retaining
        the full conversation history.
        """
        msgs = [m.copy() for m in messages]

        if image_path:
            img_b64 = base64.b64encode(Path(image_path).read_bytes()).decode()
            # Find the last user message and embed the image
            for i in range(len(msgs) - 1, -1, -1):
                if msgs[i]["role"] == "user":
                    text = msgs[i]["content"]
                    msgs[i]["content"] = [
                        {"type": "text", "text": text if isinstance(text, str) else str(text)},
                        {"type": "image_url", "image_url": {"url": f"data:image/png;base64,{img_b64}"}},
                    ]
                    break

        kw = self._call_kwargs({"messages": msgs, "temperature": _safe_temperature(self.model, temperature)})
        resp = await litellm.acompletion(**kw)
        return resp.choices[0].message.content.strip()

    async def chat(self, messages: list[dict], temperature: float = 0.3) -> str:
        """Text-only chat completion."""
        kw = self._call_kwargs({"messages": messages, "temperature": _safe_temperature(self.model, temperature)})
        resp = await litellm.acompletion(**kw)
        return resp.choices[0].message.content.strip()

    async def vision(self, image_path: str, prompt: str, temperature: float = 0.2) -> str:
        """Single-turn vision query (no history)."""
        return await self.complete(
            messages=[{"role": "user", "content": prompt}],
            image_path=image_path,
            temperature=temperature,
        )

    def _supports_vision(self) -> bool:
        """Delegate to capability module (single source of truth)."""
        try:
            from .llm_capabilities import detect
            return detect(self.model).vision
        except Exception:
            # On any import error, fall open (try vision, let provider reject)
            return True

    async def vision_many(self, image_paths: list[str], prompt: str, temperature: float = 0.2) -> str:
        """
        Single-turn multi-image vision query.
        Falls back to text-only (no images) for models that don't support vision.
        """
        if not self._supports_vision():
            _warn_once_vision(self.model)
            # Text-only fallback: send prompt with a note that images are unavailable
            text_prompt = (
                prompt + "\n\n[Note: Image analysis unavailable for this model. "
                "Base your answer on the prompt context only. "
                "Respond with matches_target: CANNOT_DETERMINE and confidence: LOW "
                "since no visual verification is possible.]"
            )
            kw = self._call_kwargs({
                "messages": [{"role": "user", "content": text_prompt}],
                "temperature": _safe_temperature(self.model, temperature),
            })
            resp = await litellm.acompletion(**kw)
            return resp.choices[0].message.content.strip()

        content: list[dict] = [{"type": "text", "text": prompt}]
        for image_path in image_paths:
            img_b64 = base64.b64encode(Path(image_path).read_bytes()).decode()
            content.append({
                "type": "image_url",
                "image_url": {"url": f"data:image/png;base64,{img_b64}"},
            })
        kw = self._call_kwargs({
            "messages": [{"role": "user", "content": content}],
            "temperature": _safe_temperature(self.model, temperature),
        })
        try:
            resp = await litellm.acompletion(**kw)
            return resp.choices[0].message.content.strip()
        except Exception as e:
            # If provider rejects multimodal content, retry as text-only
            if "content must be a string" in str(e).lower() or "invalid_request" in str(e).lower():
                logger.warning(f"vision_many: model {self.model} rejected multimodal, retrying text-only: {e}")
                text_prompt = (
                    prompt + "\n\n[Note: Image analysis unavailable. "
                    "Respond with matches_target: CANNOT_DETERMINE and confidence: LOW.]"
                )
                kw2 = self._call_kwargs({
                    "messages": [{"role": "user", "content": text_prompt}],
                    "temperature": _safe_temperature(self.model, temperature),
                })
                resp2 = await litellm.acompletion(**kw2)
                return resp2.choices[0].message.content.strip()
            raise


def client_from_config(settings) -> LLMClient:
    return LLMClient(
        model=settings.llm_model,
        api_key=settings.llm_api_key or None,
        base_url=settings.llm_base_url or None,
    )


def nav_client_from_config(settings) -> LLMClient:
    """LLM for DOM navigation — fast/cheap model preferred. Falls back to primary."""
    model   = getattr(settings, "nav_llm_model",   None) or settings.llm_model
    api_key = getattr(settings, "nav_llm_api_key", None) or settings.llm_api_key
    base_url = getattr(settings, "nav_llm_base_url", None) or settings.llm_base_url
    return LLMClient(model=model, api_key=api_key or None, base_url=base_url or None)


def verify_client_from_config(settings) -> LLMClient:
    """LLM for stream verification — must support vision. Falls back to primary."""
    model   = getattr(settings, "verify_llm_model",   None) or settings.llm_model
    api_key = getattr(settings, "verify_llm_api_key", None) or settings.llm_api_key
    base_url = getattr(settings, "verify_llm_base_url", None) or settings.llm_base_url
    return LLMClient(model=model, api_key=api_key or None, base_url=base_url or None)


# NOTE: judge LLM removed in Groq-only single-verifier mode.
# `verify_client_from_config` is the sole vision verifier; results are the
# authoritative record for matched_stream_urls / review_required_stream_urls.
