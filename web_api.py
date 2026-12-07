"""Shared, zero-dependency HTTP JSON API layer for Vercel serverless functions and local dev."""

from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable, Final

from src.analyzer import analyze_password
from src.generator import generate_memorable_password, generate_password
from src.models import (
    DEFAULT_PASSPHRASE_SEPARATOR,
    DEFAULT_PASSPHRASE_WORDS,
    DEFAULT_PASSWORD_LENGTH,
)

API_VERSION: Final[str] = "2.0.0"
MAX_REQUEST_BODY_BYTES: Final[int] = 16_384  # 16 KiB DoS protection cap

SECURITY_HEADERS: Final[tuple[tuple[str, str], ...]] = (
    ("Content-Type", "application/json; charset=utf-8"),
    ("Cache-Control", "no-store, max-age=0"),
    ("Pragma", "no-cache"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
)

ApiResponse = tuple[int, dict[str, Any]]
EndpointFn = Callable[[dict[str, Any]], ApiResponse]


def _require_bool(payload: dict[str, Any], key: str, default: bool) -> bool:
    value = payload.get(key, default)
    if not isinstance(value, bool):
        raise TypeError(f"Field '{key}' must be a boolean.")
    return value


def handle_health(_payload: dict[str, Any]) -> ApiResponse:
    """Return service health metadata."""
    return int(HTTPStatus.OK), {"status": "ok", "version": API_VERSION}


def handle_analyze(payload: dict[str, Any]) -> ApiResponse:
    """Validate JSON body and return password strength analysis."""
    if "password" not in payload:
        return int(HTTPStatus.BAD_REQUEST), {"error": "Missing required field: 'password'."}
    try:
        result = analyze_password(payload["password"])
    except (TypeError, ValueError) as exc:
        return int(HTTPStatus.BAD_REQUEST), {"error": str(exc)}
    return int(HTTPStatus.OK), dict(result)


def handle_generate(payload: dict[str, Any]) -> ApiResponse:
    """Validate JSON body and generate a cryptographically secure random password."""
    try:
        length = payload.get("length", DEFAULT_PASSWORD_LENGTH)
        use_uppercase = _require_bool(payload, "use_uppercase", True)
        use_lowercase = _require_bool(payload, "use_lowercase", True)
        use_digits = _require_bool(payload, "use_digits", True)
        use_symbols = _require_bool(payload, "use_symbols", True)
        exclude_ambiguous = _require_bool(payload, "exclude_ambiguous", False)

        password = generate_password(
            length=length,
            use_uppercase=use_uppercase,
            use_lowercase=use_lowercase,
            use_digits=use_digits,
            use_symbols=use_symbols,
            exclude_ambiguous=exclude_ambiguous,
        )
        analysis = analyze_password(password)
    except (TypeError, ValueError) as exc:
        return int(HTTPStatus.BAD_REQUEST), {"error": str(exc)}

    return int(HTTPStatus.OK), {"password": password, "analysis": dict(analysis)}


def handle_passphrase(payload: dict[str, Any]) -> ApiResponse:
    """Validate JSON body and generate an XKCD-style memorable passphrase."""
    try:
        num_words = payload.get("num_words", DEFAULT_PASSPHRASE_WORDS)
        separator = payload.get("separator", DEFAULT_PASSPHRASE_SEPARATOR)
        unique_words = _require_bool(payload, "unique_words", True)

        passphrase = generate_memorable_password(
            num_words=num_words,
            separator=separator,
            unique_words=unique_words,
        )
        analysis = analyze_password(passphrase)
    except (TypeError, ValueError) as exc:
        return int(HTTPStatus.BAD_REQUEST), {"error": str(exc)}

    return int(HTTPStatus.OK), {"passphrase": passphrase, "analysis": dict(analysis)}


def send_json(
    handler: BaseHTTPRequestHandler,
    status_code: int,
    body: dict[str, Any],
) -> None:
    """Write a JSON response with strict no-store and security headers."""
    encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
    handler.send_response(status_code)
    for header_name, header_value in SECURITY_HEADERS:
        handler.send_header(header_name, header_value)
    handler.send_header("Content-Length", str(len(encoded)))
    handler.end_headers()
    handler.wfile.write(encoded)


def read_json_body(
    handler: BaseHTTPRequestHandler,
    *,
    allow_empty: bool = False,
) -> tuple[dict[str, Any] | None, ApiResponse | None]:
    """Read and parse a size-bounded JSON object from an HTTP request."""
    raw_len = handler.headers.get("Content-Length", "0")
    try:
        content_length = int(raw_len)
    except ValueError:
        return None, (int(HTTPStatus.BAD_REQUEST), {"error": "Invalid Content-Length header."})

    if content_length < 0:
        return None, (int(HTTPStatus.BAD_REQUEST), {"error": "Invalid Content-Length header."})
    if content_length > MAX_REQUEST_BODY_BYTES:
        return None, (
            int(HTTPStatus.REQUEST_ENTITY_TOO_LARGE),
            {"error": f"Request body exceeds {MAX_REQUEST_BODY_BYTES} byte limit."},
        )
    if content_length == 0:
        if allow_empty:
            return {}, None
        return None, (int(HTTPStatus.BAD_REQUEST), {"error": "Request body cannot be empty."})

    raw_bytes = handler.rfile.read(content_length)
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, (int(HTTPStatus.BAD_REQUEST), {"error": "Request body must be valid JSON."})

    if not isinstance(parsed, dict):
        return None, (int(HTTPStatus.BAD_REQUEST), {"error": "JSON body must be an object."})

    return parsed, None


def create_post_handler(
    endpoint: EndpointFn,
    *,
    allow_empty_body: bool = False,
) -> type[BaseHTTPRequestHandler]:
    """Build a Vercel-compatible BaseHTTPRequestHandler for a JSON POST endpoint."""

    class JsonPostHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            payload, error = read_json_body(self, allow_empty=allow_empty_body)
            if error is not None:
                send_json(self, error[0], error[1])
                return
            assert payload is not None
            status_code, body = endpoint(payload)
            send_json(self, status_code, body)

        def do_GET(self) -> None:
            send_json(
                self,
                int(HTTPStatus.METHOD_NOT_ALLOWED),
                {"error": "Method not allowed. Use POST."},
            )

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            # Suppress default stderr logging to ensure secrets/paths are never leaked.
            return

    return JsonPostHandler


def create_get_handler(endpoint: EndpointFn) -> type[BaseHTTPRequestHandler]:
    """Build a Vercel-compatible BaseHTTPRequestHandler for a JSON GET endpoint."""

    class JsonGetHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            status_code, body = endpoint({})
            send_json(self, status_code, body)

        def do_POST(self) -> None:
            send_json(
                self,
                int(HTTPStatus.METHOD_NOT_ALLOWED),
                {"error": "Method not allowed. Use GET."},
            )

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

    return JsonGetHandler
