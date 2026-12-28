"""Optional LLM client reading API keys from .env.

Supports GEMINI_API_KEY (defaulting to gemini-3.5-flash-lite) or OPENAI_API_KEY
via plain httpx requests with retry/backoff for transient 429/5xx errors.
Falls back cleanly to None when no key is configured or a request fails,
so TouchStone's core demos and attacks always run with zero API keys.
"""

from __future__ import annotations

import json
import os
import re
import time
from typing import Any

import httpx
from dotenv import load_dotenv

load_dotenv(override=False)

DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"


def llm_provider_name() -> str:
    if os.getenv("GEMINI_API_KEY", "").strip():
        model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
        return f"gemini ({model})"
    if os.getenv("OPENAI_API_KEY", "").strip():
        model = os.getenv("OPENAI_MODEL", DEFAULT_OPENAI_MODEL).strip() or DEFAULT_OPENAI_MODEL
        return f"openai ({model})"
    return "rule-based (no API key)"


def llm_available() -> bool:
    return bool(
        os.getenv("GEMINI_API_KEY", "").strip()
        or os.getenv("OPENAI_API_KEY", "").strip()
    )


def _extract_json(text: str) -> dict[str, Any] | None:
    text = text.strip()
    # Strip optional markdown code fences if a model wraps JSON in ```json ... ```
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        parsed = json.loads(text)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        pass

    match = re.search(r"\{.*\}", text, re.DOTALL)
    if not match:
        return None
    try:
        parsed = json.loads(match.group(0))
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        return None


def _post_with_retry(
    url: str,
    *,
    json_payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    timeout_s: float = 30.0,
    max_attempts: int = 3,
) -> httpx.Response:
    """POST with exponential backoff on HTTP 429 and 5xx transient failures."""
    last_exc: Exception | None = None
    for attempt in range(max_attempts):
        try:
            resp = httpx.post(url, json=json_payload, headers=headers, timeout=timeout_s)
            if resp.status_code == 429 or 500 <= resp.status_code < 600:
                if attempt < max_attempts - 1:
                    retry_after = resp.headers.get("Retry-After")
                    delay = float(retry_after) if retry_after and retry_after.isdigit() else (1.5 * (2 ** attempt))
                    time.sleep(min(delay, 12.0))
                    continue
            resp.raise_for_status()
            return resp
        except httpx.HTTPStatusError as exc:
            last_exc = exc
            if exc.response.status_code == 429 or 500 <= exc.response.status_code < 600:
                if attempt < max_attempts - 1:
                    time.sleep(min(1.5 * (2 ** attempt), 12.0))
                    continue
            raise
        except (httpx.TimeoutException, httpx.TransportError) as exc:
            last_exc = exc
            if attempt < max_attempts - 1:
                time.sleep(min(1.5 * (2 ** attempt), 12.0))
                continue
            raise
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("LLM request failed without exception")


def call_llm_json_with_meta(
    system_prompt: str,
    user_prompt: str,
    *,
    timeout_s: float = 30.0,
    max_attempts: int = 3,
) -> tuple[dict[str, Any] | None, str | None]:
    """Call Gemini or OpenAI and parse a JSON object response.

    Returns (parsed_dict, error_message). On success error_message is None.
    """
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    if gemini_key:
        model = os.getenv("GEMINI_MODEL", DEFAULT_GEMINI_MODEL).strip() or DEFAULT_GEMINI_MODEL
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
            f"?key={gemini_key}"
        )
        payload = {
            "systemInstruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.0,
                "responseMimeType": "application/json",
            },
        }
        try:
            resp = _post_with_retry(
                url,
                json_payload=payload,
                timeout_s=timeout_s,
                max_attempts=max_attempts,
            )
            data = resp.json()
            candidates = data.get("candidates") or []
            if not candidates:
                return None, f"gemini returned no candidates (finish={data.get('promptFeedback')})"
            parts = candidates[0].get("content", {}).get("parts") or []
            text = "".join(p.get("text", "") for p in parts if isinstance(p, dict))
            parsed = _extract_json(text)
            if parsed is None:
                return None, f"invalid JSON from gemini: {text[:180]!r}"
            return parsed, None
        except httpx.HTTPStatusError as exc:
            body = exc.response.text[:240].replace("\n", " ")
            return None, f"HTTP {exc.response.status_code}: {body}"
        except Exception as exc:
            return None, f"{type(exc).__name__}: {exc}"

    openai_key = os.getenv("OPENAI_API_KEY", "").strip()
    if openai_key:
        model = os.getenv("OPENAI_MODEL", DEFAULT_OPENAI_MODEL).strip() or DEFAULT_OPENAI_MODEL
        url = "https://api.openai.com/v1/chat/completions"
        headers = {"Authorization": f"Bearer {openai_key}"}
        payload = {
            "model": model,
            "temperature": 0.0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        try:
            resp = _post_with_retry(
                url,
                json_payload=payload,
                headers=headers,
                timeout_s=timeout_s,
                max_attempts=max_attempts,
            )
            data = resp.json()
            text = data["choices"][0]["message"]["content"]
            parsed = _extract_json(text)
            if parsed is None:
                return None, f"invalid JSON from openai: {text[:180]!r}"
            return parsed, None
        except httpx.HTTPStatusError as exc:
            body = exc.response.text[:240].replace("\n", " ")
            return None, f"HTTP {exc.response.status_code}: {body}"
        except Exception as exc:
            return None, f"{type(exc).__name__}: {exc}"

    return None, "no LLM API key configured"


def call_llm_json(
    system_prompt: str,
    user_prompt: str,
    *,
    timeout_s: float = 30.0,
) -> dict[str, Any] | None:
    """Convenience wrapper returning parsed JSON dict or None."""
    parsed, _ = call_llm_json_with_meta(system_prompt, user_prompt, timeout_s=timeout_s)
    return parsed
