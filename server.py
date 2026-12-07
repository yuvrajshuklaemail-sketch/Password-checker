"""Local development server mirroring Vercel's static public/ + /api/* layout."""

from __future__ import annotations

import os
from functools import partial
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Final

from src.web_api import (
    EndpointFn,
    handle_analyze,
    handle_generate,
    handle_health,
    handle_passphrase,
    read_json_body,
    send_json,
)

PUBLIC_DIR: Final[Path] = Path(__file__).resolve().parent / "public"

_POST_ROUTES: Final[dict[str, tuple[EndpointFn, bool]]] = {
    "/api/analyze": (handle_analyze, False),
    "/api/generate": (handle_generate, True),
    "/api/passphrase": (handle_passphrase, True),
}


class LocalAppHandler(SimpleHTTPRequestHandler):
    """Serves static files from public/ and dispatches /api/* routes identically to Vercel."""

    def do_GET(self) -> None:
        if self.path == "/api/health":
            status_code, body = handle_health({})
            send_json(self, status_code, body)
            return
        if self.path in _POST_ROUTES:
            send_json(
                self,
                int(HTTPStatus.METHOD_NOT_ALLOWED),
                {"error": "Method not allowed. Use POST."},
            )
            return
        super().do_GET()

    def do_POST(self) -> None:
        route = _POST_ROUTES.get(self.path)
        if route is None:
            send_json(self, int(HTTPStatus.NOT_FOUND), {"error": "Endpoint not found."})
            return
        endpoint, allow_empty = route
        payload, error = read_json_body(self, allow_empty=allow_empty)
        if error is not None:
            send_json(self, error[0], error[1])
            return
        assert payload is not None
        status_code, body = endpoint(payload)
        send_json(self, status_code, body)

    def end_headers(self) -> None:
        if not self.path.startswith("/api/"):
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
        super().end_headers()

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def create_server(host: str = "127.0.0.1", port: int = 8000) -> ThreadingHTTPServer:
    """Create a local ThreadingHTTPServer serving public/ and /api/*."""
    handler_cls = partial(LocalAppHandler, directory=str(PUBLIC_DIR))
    return ThreadingHTTPServer((host, port), handler_cls)


if __name__ == "__main__":
    bind_host = os.environ.get("HOST", "127.0.0.1")
    bind_port = int(os.environ.get("PORT", "8000"))
    httpd = create_server(bind_host, bind_port)
    print(f"Password Checker running locally at http://{bind_host}:{bind_port}")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nServer stopped.")
    finally:
        httpd.server_close()
