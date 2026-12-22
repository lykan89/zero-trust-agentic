"""A fake Firecrawl (POST /v2/search), so no test, and no attack, ever reaches the real service.

It answers every search with `pages` and records each request, so a test can check that a refused question never
left, and exactly what was sent when one did. Set `status` for an error (402: out of credits), `delay` for a slow
answer, `raw` to send bytes of your own. page() builds one entry of data.web the way Firecrawl v2 returns it.
"""
from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


def page(url: str = "https://example.org/refunds", markdown: str = "Refunds usually take 5 to 10 business days.",
         title: str = "How refunds work", *, final_url: str | None = None, status: int = 200, warning: str | None = None,
         **over: Any) -> dict[str, Any]:
    """One search result with its scraped page. final_url: where the page really came from, after redirects."""
    entry: dict[str, Any] = {
        "url": url, "title": title, "description": "SNIPPET from the search engine", "position": 1,
        "markdown": markdown,
        "metadata": {"title": title, "sourceURL": url, "url": final_url or url, "statusCode": status, "error": None}}
    if warning:
        entry["warning"] = warning
    return entry | over


class FakeFirecrawl:
    def __init__(self):
        self.pages: list[dict[str, Any]] = [page()]
        self.status = 200
        self.delay = 0.0
        self.raw: bytes | None = None
        self.answer: dict[str, Any] = {}      # merged into the top level of the answer
        self.requests: list[dict[str, Any]] = []
        self.headers: list[dict[str, str]] = []
        self.paths: list[str] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.url = f"http://127.0.0.1:{self._server.server_address[1]}"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    @property
    def questions(self) -> list[str]:
        return [str(r.get("query")) for r in self.requests]

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()

    def _payload(self) -> bytes:
        if self.raw is not None:
            return self.raw
        if self.status != 200:
            return json.dumps({"success": False, "error": "SECRET detail of the provider"}).encode()
        return json.dumps({"success": True, "data": {"web": self.pages}, "id": "search-1", "creditsUsed": 17}
                          | self.answer).encode()

    def _handler(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                fake.paths.append(self.path)
                fake.headers.append({k.lower(): v for k, v in self.headers.items()})
                fake.requests.append(json.loads(raw or b"{}"))
                if fake.delay:
                    time.sleep(fake.delay)
                data = fake._payload()
                try:
                    self.send_response(fake.status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):  # the caller gave up, as it should
                    pass

            def do_GET(self):   # nothing here is ever fetched directly
                fake.paths.append(self.path)
                self.send_response(404)
                self.end_headers()

            def log_message(self, *args):
                pass

        return Handler
