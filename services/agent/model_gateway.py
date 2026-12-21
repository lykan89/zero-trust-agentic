"""Routing config for the model gateway (Portkey OSS, cloud only; MODEL_GATEWAY_URL).

The OpenAI client sends every chat request to the gateway, and this module adds the gateway's routing config
to each request as the x-portkey-config header: first the OPENAI_* model (any OpenAI-compatible API, 2 retries,
20 s timeout), then, if that fails, MODEL_FALLBACK_MODEL on Bedrock signed with the pod's own short-lived AWS
credentials. The header is built per request, so rotated credentials are always current, and the provider key
and AWS credentials never sit in the gateway's configuration. The gateway runs inside the cluster and only the
API, researcher and tool pods may reach it (network policy).
"""
from __future__ import annotations

import json
from typing import Any

from services import config

HEADER = "x-portkey-config"
RETRY_ON = [408, 429, 500, 502, 503, 504]


def routing_config() -> dict[str, Any]:
    primary: dict[str, Any] = {
        "provider": "openai",
        "api_key": config.OPENAI_API_KEY,
        "override_params": {"model": config.OPENAI_MODEL},
        "retry": {"attempts": 2, "on_status_codes": RETRY_ON},
        "request_timeout": 20_000,
    }
    if config.OPENAI_BASE_URL:
        primary["custom_host"] = config.OPENAI_BASE_URL.rstrip("/")
    if not config.MODEL_FALLBACK_PROVIDER:
        return primary
    from services import cloud

    fallback = {"provider": config.MODEL_FALLBACK_PROVIDER, "aws_region": config.AWS_REGION,
                "override_params": {"model": config.MODEL_FALLBACK_MODEL}, **cloud.credentials()}
    return {"strategy": {"mode": "fallback", "on_status_codes": RETRY_ON}, "targets": [primary, fallback]}


def _add_header(request: Any) -> None:
    request.headers[HEADER] = json.dumps(routing_config(), separators=(",", ":"))


async def _add_header_async(request: Any) -> None:
    _add_header(request)


def http_clients() -> dict[str, Any]:
    """httpx clients for ChatOpenAI(http_client=..., http_async_client=...) that add the routing header."""
    import httpx

    return {"http_client": httpx.Client(event_hooks={"request": [_add_header]}, timeout=120),
            "http_async_client": httpx.AsyncClient(event_hooks={"request": [_add_header_async]}, timeout=120)}
