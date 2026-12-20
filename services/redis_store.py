"""The one Redis connection (docker compose service "redis"), for the semantic answer cache.

Empty REDIS_URL: enabled() is False and nothing is cached. (Sign-in lockout is Keycloak's, not Redis's.)
"""
from __future__ import annotations

import threading

from services import config


class RedisUnavailable(RuntimeError):
    """Redis is configured but cannot be reached."""


_client = None
_lock = threading.Lock()


def enabled() -> bool:
    return bool(config.REDIS_URL)


def client():
    """A shared redis.Redis (thread-safe connection pool). Raises RedisUnavailable when it cannot connect."""
    global _client
    if not enabled():
        raise RedisUnavailable("REDIS_URL is not set")
    with _lock:
        if _client is None:
            import redis

            _client = redis.Redis.from_url(config.REDIS_URL, socket_connect_timeout=2, socket_timeout=2,
                                           health_check_interval=30)
        return _client


def call(fn):
    """Runs fn(client) and turns any Redis error into RedisUnavailable."""
    import redis

    try:
        return fn(client())
    except redis.RedisError as exc:
        raise RedisUnavailable(f"Redis is unreachable at {config.REDIS_URL} ({type(exc).__name__})") from exc


def status() -> str:
    if not enabled():
        return "off (REDIS_URL empty: no semantic cache)"
    try:
        call(lambda r: r.ping())
        return "ok"
    except RedisUnavailable as exc:
        return str(exc)
