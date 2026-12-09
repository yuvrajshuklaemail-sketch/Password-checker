"""High-efficiency, zero-dependency WSGI JSON API and static asset server."""

from __future__ import annotations

import gzip
import hashlib
import json
import mimetypes
from dataclasses import dataclass
from functools import lru_cache
from http import HTTPStatus
from pathlib import Path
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

API_SECURITY_HEADERS: Final[tuple[tuple[str, str], ...]] = (
    ("Content-Type", "application/json; charset=utf-8"),
    ("Cache-Control", "no-store, max-age=0"),
    ("Pragma", "no-cache"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
)

STATIC_SECURITY_HEADERS: Final[tuple[tuple[str, str], ...]] = (
    (
        "Content-Security-Policy",
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'",
    ),
    ("Cache-Control", "public, max-age=3600, must-revalidate"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
    ("Vary", "Accept-Encoding"),
)

ApiResponse = tuple[int, dict[str, Any]]
EndpointFn = Callable[[dict[str, Any]], ApiResponse]
StartResponse = Callable[[str, list[tuple[str, str]]], Any]
WsgiApp = Callable[[dict[str, Any], StartResponse], list[bytes]]


@dataclass(frozen=True)
class CachedStaticAsset:
    """In-memory static asset with precomputed ETag and gzip-compressed bytes."""

    content_type: str
    etag: str
    raw_bytes: bytes
    gzip_bytes: bytes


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
        password = generate_password(
            length=length,
            use_uppercase=_require_bool(payload, "use_uppercase", True),
            use_lowercase=_require_bool(payload, "use_lowercase", True),
            use_digits=_require_bool(payload, "use_digits", True),
            use_symbols=_require_bool(payload, "use_symbols", True),
            exclude_ambiguous=_require_bool(payload, "exclude_ambiguous", False),
        )
        analysis = analyze_password(password)
    except (TypeError, ValueError) as exc:
        return int(HTTPStatus.BAD_REQUEST), {"error": str(exc)}

    return int(HTTPStatus.OK), {"password": password, "analysis": dict(analysis)}


def handle_passphrase(payload: dict[str, Any]) -> ApiResponse:
    """Validate JSON body and generate an XKCD-style memorable passphrase."""
    try:
        passphrase = generate_memorable_password(
            num_words=payload.get("num_words", DEFAULT_PASSPHRASE_WORDS),
            separator=payload.get("separator", DEFAULT_PASSPHRASE_SEPARATOR),
            unique_words=_require_bool(payload, "unique_words", True),
        )
        analysis = analyze_password(passphrase)
    except (TypeError, ValueError) as exc:
        return int(HTTPStatus.BAD_REQUEST), {"error": str(exc)}

    return int(HTTPStatus.OK), {"passphrase": passphrase, "analysis": dict(analysis)}


POST_ROUTES: Final[dict[str, tuple[EndpointFn, bool]]] = {
    "/api/analyze": (handle_analyze, False),
    "/api/generate": (handle_generate, True),
    "/api/passphrase": (handle_passphrase, True),
}


def _status_line(code: int) -> str:
    try:
        phrase = HTTPStatus(code).phrase
    except ValueError:
        phrase = "Error"
    return f"{code} {phrase}"


def _wsgi_json(
    start_response: StartResponse,
    status_code: int,
    body: dict[str, Any],
) -> list[bytes]:
    encoded = json.dumps(body, ensure_ascii=False).encode("utf-8")
    headers = list(API_SECURITY_HEADERS) + [("Content-Length", str(len(encoded)))]
    start_response(_status_line(status_code), headers)
    return [encoded]


def _read_wsgi_json(
    environ: dict[str, Any],
    *,
    allow_empty: bool,
) -> tuple[dict[str, Any] | None, ApiResponse | None]:
    raw_len = str(environ.get("CONTENT_LENGTH") or "0")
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

    wsgi_input = environ.get("wsgi.input")
    raw_bytes = wsgi_input.read(content_length) if (wsgi_input and content_length > 0) else b""
    if not raw_bytes:
        if allow_empty:
            return {}, None
        return None, (int(HTTPStatus.BAD_REQUEST), {"error": "Request body cannot be empty."})

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, (int(HTTPStatus.BAD_REQUEST), {"error": "Request body must be valid JSON."})

    if not isinstance(parsed, dict):
        return None, (int(HTTPStatus.BAD_REQUEST), {"error": "JSON body must be an object."})

    return parsed, None


@lru_cache(maxsize=32)
def _load_static_asset(public_dir_str: str, request_path: str) -> CachedStaticAsset | None:
    """Resolve and cache a static asset in memory with ETag and gzip bytes."""
    relative = "index.html" if request_path in ("", "/") else request_path.lstrip("/")
    base = Path(public_dir_str).resolve()
    candidate = (base / relative).resolve()
    try:
        candidate.relative_to(base)
    except ValueError:
        return None
    if not candidate.is_file():
        return None

    raw_bytes = candidate.read_bytes()
    content_type, _ = mimetypes.guess_type(str(candidate))
    if content_type is None:
        content_type = "application/octet-stream"
    if content_type.startswith(("text/", "application/javascript")):
        content_type = f"{content_type}; charset=utf-8"

    digest = hashlib.sha256(raw_bytes).hexdigest()[:16]
    etag = f'"{digest}"'
    gzip_bytes = gzip.compress(raw_bytes, compresslevel=6)
    return CachedStaticAsset(
        content_type=content_type,
        etag=etag,
        raw_bytes=raw_bytes,
        gzip_bytes=gzip_bytes,
    )


def _handle_post_route(
    path: str,
    method: str,
    environ: dict[str, Any],
    start_response: StartResponse,
) -> list[bytes]:
    if method != "POST":
        return _wsgi_json(
            start_response,
            int(HTTPStatus.METHOD_NOT_ALLOWED),
            {"error": "Method not allowed. Use POST."},
        )
    endpoint, allow_empty = POST_ROUTES[path]
    payload, error = _read_wsgi_json(environ, allow_empty=allow_empty)
    if error is not None or payload is None:
        code, err_body = error if error is not None else (int(HTTPStatus.BAD_REQUEST), {"error": "Invalid request."})
        return _wsgi_json(start_response, code, err_body)
    code, body = endpoint(payload)
    return _wsgi_json(start_response, code, body)


def _handle_static_route(
    public_dir_str: str,
    path: str,
    method: str,
    environ: dict[str, Any],
    start_response: StartResponse,
) -> list[bytes]:
    if method not in ("GET", "HEAD"):
        return _wsgi_json(
            start_response,
            int(HTTPStatus.METHOD_NOT_ALLOWED),
            {"error": "Method not allowed."},
        )

    asset = _load_static_asset(public_dir_str, path)
    if asset is None:
        return _wsgi_json(
            start_response,
            int(HTTPStatus.NOT_FOUND),
            {"error": "Not found."},
        )

    if_none_match = str(environ.get("HTTP_IF_NONE_MATCH", "")).strip()
    if if_none_match == asset.etag:
        headers = [("ETag", asset.etag), *STATIC_SECURITY_HEADERS]
        start_response(_status_line(int(HTTPStatus.NOT_MODIFIED)), headers)
        return [b""]

    accept_encoding = str(environ.get("HTTP_ACCEPT_ENCODING", "")).lower()
    use_gzip = "gzip" in accept_encoding and len(asset.gzip_bytes) < len(asset.raw_bytes)
    payload = asset.gzip_bytes if use_gzip else asset.raw_bytes

    headers = [
        ("Content-Type", asset.content_type),
        ("Content-Length", str(len(payload))),
        ("ETag", asset.etag),
        *STATIC_SECURITY_HEADERS,
    ]
    if use_gzip:
        headers.append(("Content-Encoding", "gzip"))

    start_response(_status_line(int(HTTPStatus.OK)), headers)
    return [b""] if method == "HEAD" else [payload]


def create_wsgi_app(public_dir: Path) -> WsgiApp:
    """Create a zero-dependency WSGI application for Vercel Python Runtime and local dev."""
    public_dir_str = str(public_dir.resolve())

    def wsgi_app(environ: dict[str, Any], start_response: StartResponse) -> list[bytes]:
        method = str(environ.get("REQUEST_METHOD", "GET")).upper()
        path = str(environ.get("PATH_INFO", "/"))

        if path == "/api/health":
            if method != "GET":
                return _wsgi_json(
                    start_response,
                    int(HTTPStatus.METHOD_NOT_ALLOWED),
                    {"error": "Method not allowed. Use GET."},
                )
            code, body = handle_health({})
            return _wsgi_json(start_response, code, body)

        if path in POST_ROUTES:
            return _handle_post_route(path, method, environ, start_response)

        if path.startswith("/api/"):
            return _wsgi_json(
                start_response,
                int(HTTPStatus.NOT_FOUND),
                {"error": "Endpoint not found."},
            )

        return _handle_static_route(public_dir_str, path, method, environ, start_response)

    return wsgi_app
