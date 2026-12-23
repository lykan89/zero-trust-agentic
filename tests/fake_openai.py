"""A fake OpenAI-compatible chat completions server, for testing the real model path offline.

Each request takes the next scripted reply; every request body is recorded, so a test can check what
the model was offered (tools, system prompt, temperature). A reply is one of:
- ("text", "answer")                        a normal answer
- ("cut", "ans")                            an answer that ran into the length limit
- ("drop", "ans")                           the connection closes before the whole answer has arrived
- ("tool", "name", {"arg": ...})            a tool call, passed through as the model wrote it
- ("reject_tool", "name")                   HTTP 400, as a provider that validates tool calls sends it
                                            (Groq's wording)
- ("error", status, "message")              any other provider error
"""
from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class FakeOpenAI:
    def __init__(self):
        self.replies: list[tuple] = []
        self.requests: list[dict] = []
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}/v1"
        threading.Thread(target=self._server.serve_forever, daemon=True).start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()

    def _reply(self, body: dict) -> tuple[int, dict]:
        reply = self.replies.pop(0) if self.replies else ("text", "No more scripted replies.")
        kind = reply[0]
        if kind == "reject_tool":
            return 400, {"error": {
                "message": f"tool call validation failed: attempted to call tool '{reply[1]}' which was not in "
                           "request.tools",
                "type": "invalid_request_error", "code": "tool_use_failed",
                "failed_generation": json.dumps({"name": reply[1], "arguments": {}})}}
        if kind == "error":
            return reply[1], {"error": {"message": reply[2], "type": "invalid_request_error", "code": None}}
        if kind == "tool":
            n = len(self.requests)
            message = {"role": "assistant", "content": None, "tool_calls": [{
                "id": f"call_{n}", "type": "function",
                "function": {"name": reply[1], "arguments": json.dumps(reply[2])}}]}
            finish = "tool_calls"
        else:
            message, finish = {"role": "assistant", "content": reply[1]}, "length" if kind == "cut" else "stop"
        return 200, {"id": f"chatcmpl-{len(self.requests)}", "object": "chat.completion", "created": 0,
                     "model": body.get("model", "fake"),
                     "choices": [{"index": 0, "message": message, "finish_reason": finish}],
                     "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}

    def _handler(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                fake.requests.append(body)
                dropped = bool(fake.replies) and fake.replies[0][0] == "drop"
                status, payload = fake._reply(body)
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data) + dropped))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        return Handler


def system_prompt(request: dict) -> str:
    return next(m["content"] for m in request["messages"] if m["role"] == "system")


def tool_names(request: dict) -> list[str]:
    return [t["function"]["name"] for t in request.get("tools", [])]
