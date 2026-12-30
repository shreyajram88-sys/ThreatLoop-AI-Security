"""Sits between the private Verity and Ollama, and keeps each prompt and raw draft."""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx

OLLAMA = "http://127.0.0.1:11434"


class Recorder:
    def __init__(self, upstream: str = OLLAMA):
        self.calls: list[dict] = []
        recorder = self

        class Handler(BaseHTTPRequestHandler):
            def _forward(self, body: bytes | None) -> None:
                try:
                    reply = httpx.request(self.command, upstream + self.path, content=body,
                                          timeout=200, trust_env=False)
                    status, content = reply.status_code, reply.content
                except httpx.HTTPError as error:
                    status, content = 502, json.dumps({"error": type(error).__name__}).encode()
                if self.path == "/api/chat" and status == 200:
                    asked, answered = json.loads(body), json.loads(content)
                    recorder.calls.append({
                        "messages": asked["messages"], "draft": answered["message"]["content"],
                        "prompt_tokens": answered.get("prompt_eval_count", 0),
                        "draft_tokens": answered.get("eval_count", 0)})
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)

            def do_GET(self):
                self._forward(None)

            def do_POST(self):
                self._forward(self.rfile.read(int(self.headers.get("Content-Length", 0))))

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def __enter__(self) -> "Recorder":
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *_) -> None:
        self.server.shutdown()
        self.server.server_close()
