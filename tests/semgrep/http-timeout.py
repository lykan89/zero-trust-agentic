"""Test code for semgrep/http-timeout.yaml. Semgrep reads these files; nothing runs them."""
import httpx


def no_answer_on_how_long(url, options):
    # ruleid: http-timeout
    httpx.get(url)
    # ruleid: http-timeout
    httpx.Client(base_url=url)
    # ruleid: http-timeout
    httpx.post(url, json={}, **options)


def for_ever(url):
    # ruleid: http-timeout
    httpx.get(url, timeout=None)
    # ruleid: http-timeout
    httpx.AsyncClient(timeout=httpx.Timeout(None, connect=5.0))


def fine(url, app):
    # ok: http-timeout
    httpx.get(url, timeout=10)
    # ok: http-timeout
    httpx.Client(timeout=httpx.Timeout(60.0, connect=5.0))
    # ok: http-timeout
    httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://in-process")
    # ok: http-timeout
    httpx.Timeout(5.0)
