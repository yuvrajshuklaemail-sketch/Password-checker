"""Vercel Python WSGI entrypoint and local zero-dependency dev server."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Final
from wsgiref.simple_server import WSGIRequestHandler, WSGIServer, make_server

from src.web_api import create_wsgi_app

PUBLIC_DIR: Final[Path] = Path(__file__).resolve().parent / "public"

# Top-level WSGI entrypoint discovered automatically by Vercel Python Runtime.
app = create_wsgi_app(PUBLIC_DIR)
application = app


class _QuietWSGIHandler(WSGIRequestHandler):
    """Suppress default request logging to avoid leaking paths or secrets."""

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        return


def create_server(host: str = "127.0.0.1", port: int = 8000) -> WSGIServer:
    """Create a local WSGI server running the exact same `app` deployed to Vercel."""
    return make_server(host, port, app, handler_class=_QuietWSGIHandler)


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
