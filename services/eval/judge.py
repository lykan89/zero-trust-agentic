"""The judge model for DeepEval (services/eval/quality.py): any OpenAI-compatible chat API, from the EVAL_JUDGE_*
settings, each falling back to OPENAI_* (so by default the DeepSeek model in .env grades the answers).

DeepEval's own model classes each speak to one vendor and read their own settings; this wrapper keeps the project's
rule that code is provider-agnostic (no vendor names in settings) and sends OPENAI_EXTRA_BODY the same way the
agent does (DeepSeek's {"thinking": ...}, Groq's {"reasoning_effort": ...}).

Only `judge()` imports DeepEval, so the rest of this module (and its tests) works in the app's own .venv, where
DeepEval is not installed (it lives in .venv-eval: docs/adr/0020).
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

from services import config

JSON_FENCE = re.compile(r"^\s*```(?:json)?\s*(.*?)\s*```\s*$", re.S | re.I)


@dataclass(frozen=True)
class JudgeSettings:
    model: str
    api_key: str
    base_url: str = ""
    temperature: float | None = 0.0
    extra_body: dict = field(default_factory=dict)
    timeout: float = 120.0
    max_retries: int = 4

    def describe(self) -> str:
        where = self.base_url or "OpenAI's own endpoint"
        return f"{self.model} at {where}"


def settings_from_config() -> JudgeSettings:
    """EVAL_JUDGE_* with OPENAI_* as the fallback for each one. Raises SystemExit naming what is missing."""
    model = config.EVAL_JUDGE_MODEL or config.OPENAI_MODEL
    key = config.EVAL_JUDGE_API_KEY or config.OPENAI_API_KEY
    missing = [name for name, value in (("EVAL_JUDGE_MODEL (or OPENAI_MODEL)", model),
                                        ("EVAL_JUDGE_API_KEY (or OPENAI_API_KEY)", key)) if not value]
    if missing:
        raise SystemExit("The judge needs a real model: set " + " and ".join(missing) + " in .env")
    temperature = config.EVAL_JUDGE_TEMPERATURE
    extra = config.EVAL_JUDGE_EXTRA_BODY or config.OPENAI_EXTRA_BODY
    return JudgeSettings(model=model, api_key=key, base_url=config.EVAL_JUDGE_BASE_URL or config.OPENAI_BASE_URL,
                         temperature=float(temperature) if temperature else None,
                         extra_body=json.loads(extra) if extra else {})


def request_body(s: JudgeSettings, prompt: str, json_mode: bool) -> dict[str, Any]:
    """The keyword arguments for client.chat.completions.create."""
    body: dict[str, Any] = {"model": s.model, "messages": [{"role": "user", "content": prompt}]}
    if s.temperature is not None:
        body["temperature"] = s.temperature
    if json_mode:
        body["response_format"] = {"type": "json_object"}
    if s.extra_body:
        body["extra_body"] = dict(s.extra_body)
    return body


def parse_json(text: str) -> Any:
    """The JSON object in a judge reply: bare, in a ```json fence, or between the first { and the last }."""
    text = (text or "").strip()
    m = JSON_FENCE.match(text)
    if m:
        text = m.group(1)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start == -1 or end <= start:
            raise
        return json.loads(text[start:end + 1])


def _rejects_json_mode(exc: Exception) -> bool:
    """A 400 about response_format: the provider has no JSON mode, so ask again without it."""
    return getattr(exc, "status_code", None) == 400 and "response_format" in str(exc).lower()


class Chat:
    """The two calls DeepEval needs, without DeepEval: plain text, or JSON checked against a Pydantic schema."""

    def __init__(self, s: JudgeSettings):
        import openai

        self.settings = s
        args = {"api_key": s.api_key, "timeout": s.timeout, "max_retries": s.max_retries}  # retries 429s and 5xx
        if s.base_url:
            args["base_url"] = s.base_url
        self.client = openai.OpenAI(**args)
        self.async_client = openai.AsyncOpenAI(**args)
        self.json_mode = True   # turned off for good after one 400 about response_format
        self.calls = 0

    def _finish(self, completion, schema):
        self.calls += 1
        text = completion.choices[0].message.content or ""
        if schema is None:
            return text
        try:
            return schema.model_validate(parse_json(text))
        except Exception:
            return text   # DeepEval parses the raw text itself as a last try, and reports it if that fails too

    def generate(self, prompt: str, schema=None):
        want_json = schema is not None and self.json_mode
        try:
            completion = self.client.chat.completions.create(**request_body(self.settings, prompt, want_json))
        except Exception as exc:
            if not (want_json and _rejects_json_mode(exc)):
                raise
            self.json_mode = False
            completion = self.client.chat.completions.create(**request_body(self.settings, prompt, False))
        return self._finish(completion, schema)

    async def a_generate(self, prompt: str, schema=None):
        want_json = schema is not None and self.json_mode
        try:
            completion = await self.async_client.chat.completions.create(
                **request_body(self.settings, prompt, want_json))
        except Exception as exc:
            if not (want_json and _rejects_json_mode(exc)):
                raise
            self.json_mode = False
            completion = await self.async_client.chat.completions.create(
                **request_body(self.settings, prompt, False))
        return self._finish(completion, schema)


def judge(s: JudgeSettings | None = None):
    """A DeepEval judge model (DeepEvalBaseLLM) for `s` (default: from the settings). Needs .venv-eval."""
    from deepeval.models import DeepEvalBaseLLM

    s = s or settings_from_config()

    class OpenAICompatibleJudge(DeepEvalBaseLLM):
        def __init__(self):
            self.chat = Chat(s)
            super().__init__(s.model)

        def load_model(self, *args, **kwargs):
            return self.chat.client

        def generate(self, prompt: str, schema=None, **kwargs):
            return self.chat.generate(prompt, schema)

        async def a_generate(self, prompt: str, schema=None, **kwargs):
            return await self.chat.a_generate(prompt, schema)

        def get_model_name(self) -> str:
            return s.model

    return OpenAICompatibleJudge()
