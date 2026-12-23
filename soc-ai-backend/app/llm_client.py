from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx


_usage_listeners: list[Callable[[int, float], None]] = []


def add_usage_listener(listener: Callable[[int, float], None]) -> None:
    """Called with (tokens, cost in USD) after every answered request."""
    _usage_listeners.append(listener)


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class LLMResponse:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    model: str = ""
    usage: dict[str, int] = field(default_factory=dict)


def extract_json_object(text: str) -> dict[str, Any] | None:
    """Strips optional markdown code fences and parses the first valid JSON object."""
    if not text:
        return None
    cleaned = text.strip()
    fence_match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", cleaned, flags=re.DOTALL)
    if fence_match:
        try:
            obj = json.loads(fence_match.group(1))
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    try:
        obj = json.loads(cleaned)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    # Fallback: scan balanced braces for first parseable JSON object
    start = cleaned.find("{")
    while start != -1:
        depth = 0
        in_str = False
        esc = False
        for i in range(start, len(cleaned)):
            ch = cleaned[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    candidate = cleaned[start : i + 1]
                    try:
                        obj = json.loads(candidate)
                        if isinstance(obj, dict):
                            return obj
                    except json.JSONDecodeError:
                        break
        start = cleaned.find("{", start + 1)
    return None


def _parse_tool_args(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, dict):
        return raw_args
    if isinstance(raw_args, str):
        s = raw_args.strip()
        if not s:
            return {}
        try:
            parsed = json.loads(s)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            obj = extract_json_object(s)
            if obj is not None:
                return obj
    return {}


class OpenAICompatibleLLMClient:
    """
    Provider-agnostic OpenAI-compatible /chat/completions client with tool calling.
    Works with DeepInfra, OpenAI, vLLM, and self-hosted Ollama (/v1) via env vars.
    """

    def __init__(
        self,
        base_url: str,
        api_key: str | None,
        model: str,
        timeout_sec: float = 45.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.model = model
        self.timeout_sec = timeout_sec

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        tool_choice: str = "auto",
        temperature: float = 0.1,
        max_tokens: int = 1200,
    ) -> LLMResponse:
        url = f"{self.base_url}/chat/completions"
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = tool_choice

        retry_statuses = {429, 500, 502, 503, 504}
        last_exc: Exception | None = None
        for attempt in range(2):
            try:
                with httpx.Client(timeout=self.timeout_sec) as client:
                    resp = client.post(url, headers=headers, json=payload)
                if resp.status_code in retry_statuses and attempt == 0:
                    time.sleep(1.5)
                    continue
                if resp.status_code >= 400:
                    detail = resp.text[:300]
                    raise RuntimeError(
                        f"LLM HTTP {resp.status_code} ({self.model}): {detail}"
                    )
                data = resp.json()
                choices = data.get("choices") or []
                if not choices:
                    raise RuntimeError("LLM returned empty choices list")
                msg = (choices[0] or {}).get("message") or {}
                content = msg.get("content") or ""
                if not isinstance(content, str):
                    content = json.dumps(content, ensure_ascii=False)
                raw_calls = msg.get("tool_calls") or []
                parsed_calls: list[ToolCall] = []
                for idx, tc in enumerate(raw_calls):
                    fn = (tc or {}).get("function") or {}
                    fn_name = str(fn.get("name") or "").strip()
                    if not fn_name:
                        continue
                    tc_id = str((tc or {}).get("id") or f"call_{idx}")
                    args = _parse_tool_args(fn.get("arguments"))
                    parsed_calls.append(ToolCall(id=tc_id, name=fn_name, arguments=args))
                raw_usage = data.get("usage") or {}
                usage = {
                    k: int(v)
                    for k, v in raw_usage.items()
                    if isinstance(v, (int, float))
                }
                for listener in _usage_listeners:
                    # estimated_cost is only sent by some providers, e.g. DeepInfra
                    listener(usage.get("total_tokens", 0), float(raw_usage.get("estimated_cost") or 0))
                return LLMResponse(
                    content=content,
                    tool_calls=parsed_calls,
                    model=str(data.get("model") or self.model),
                    usage=usage,
                )
            except httpx.TimeoutException as exc:
                last_exc = exc
                if attempt == 0:
                    time.sleep(1.5)
                    continue
                raise RuntimeError(f"LLM timeout after {self.timeout_sec}s") from exc
        raise RuntimeError(f"LLM request failed: {last_exc}")
