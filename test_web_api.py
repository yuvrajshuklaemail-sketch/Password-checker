"""Integration tests for Vercel Python WSGI entrypoint, static caching, gzip, and JSON API."""

from __future__ import annotations

import gzip
import json
import threading
import unittest
from http.client import HTTPConnection
from typing import Any
from wsgiref.simple_server import WSGIServer

import server as server_module
from server import create_server
from src.models import AMBIGUOUS_CHARS
from src.web_api import MAX_REQUEST_BODY_BYTES


class TestLocalServerAndWebAPI(unittest.TestCase):
    server: WSGIServer
    thread: threading.Thread
    port: int

    @classmethod
    def setUpClass(cls) -> None:
        cls.server = create_server("127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def _request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            req_headers = dict(headers or {})
            if body is not None and "Content-Type" not in req_headers:
                req_headers["Content-Type"] = "application/json"
            conn.request(method, path, body=body, headers=req_headers)
            resp = conn.getresponse()
            data = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, data
        finally:
            conn.close()

    def _post_json(
        self, path: str, payload: dict[str, Any]
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        raw = json.dumps(payload).encode("utf-8")
        status, headers, data = self._request("POST", path, body=raw)
        return status, headers, json.loads(data.decode("utf-8"))

    def test_vercel_wsgi_entrypoint_exported(self) -> None:
        """server.py exports top-level WSGI `app` and `application` callables for Vercel."""
        self.assertTrue(callable(server_module.app))
        self.assertIs(server_module.application, server_module.app)

    def test_static_frontend_caching_etag_and_gzip(self) -> None:
        """Static assets support ETag/304 Not Modified, gzip compression, HEAD, and security headers."""
        status, headers, data = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"Password Strength Checker", data)
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("x-frame-options"), "DENY")
        self.assertIn("default-src 'self'", headers.get("content-security-policy", ""))
        etag = headers.get("etag")
        self.assertIsNotNone(etag)

        # Conditional GET with matching ETag returns 304 Not Modified.
        status_304, _, body_304 = self._request("GET", "/", headers={"If-None-Match": etag or ""})
        self.assertEqual(status_304, 304)
        self.assertEqual(body_304, b"")

        # Gzip compression reduces payload size and decompresses cleanly.
        status_gz, headers_gz, body_gz = self._request(
            "GET", "/styles.css", headers={"Accept-Encoding": "gzip"}
        )
        self.assertEqual(status_gz, 200)
        self.assertEqual(headers_gz.get("content-encoding"), "gzip")
        self.assertEqual(headers_gz.get("vary"), "Accept-Encoding")
        decompressed = gzip.decompress(body_gz)
        self.assertIn(b"--bg:", decompressed)
        self.assertLess(len(body_gz), len(decompressed))

        # HEAD returns headers with empty body.
        status_head, _, body_head = self._request("HEAD", "/app.js")
        self.assertEqual(status_head, 200)
        self.assertEqual(body_head, b"")

    def test_static_path_traversal_and_not_found(self) -> None:
        """Attempts to read files outside public/ or unknown endpoints return 404/405."""
        for bad_path in ("/../server.py", "/..%2Fserver.py", "/../../etc/passwd", "/missing.js"):
            status, _, _ = self._request("GET", bad_path)
            self.assertEqual(status, 404)

        status, _, _ = self._request("GET", "/api/does-not-exist")
        self.assertEqual(status, 404)

        status, _, _ = self._request("DELETE", "/")
        self.assertEqual(status, 405)

    def test_health_endpoint(self) -> None:
        """GET /api/health returns 200 OK with no-store header; POST returns 405."""
        status, headers, data = self._request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("cache-control"), "no-store, max-age=0")
        payload = json.loads(data.decode("utf-8"))
        self.assertEqual(payload["status"], "ok")

        status_post, _, _ = self._request("POST", "/api/health", body=b"{}")
        self.assertEqual(status_post, 405)

    def test_analyze_endpoint_strong_and_weak(self) -> None:
        """POST /api/analyze accurately scores strong and common passwords."""
        status, headers, weak = self._post_json("/api/analyze", {"password": "password123"})
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("cache-control"), "no-store, max-age=0")
        self.assertEqual(weak["strength"], "Very Weak")
        self.assertLessEqual(weak["score"], 10)

        status, _, strong = self._post_json("/api/analyze", {"password": "Xk9$mPq2#vL5nR8!"})
        self.assertEqual(status, 200)
        self.assertGreaterEqual(strong["score"], 80)
        self.assertIn("shannon_entropy", strong)
        self.assertIn("crack_time_estimate", strong)

    def test_analyze_endpoint_validation_and_dos_guards(self) -> None:
        """Rejects missing field, invalid JSON, oversized payload, and GET method."""
        status, _, err = self._post_json("/api/analyze", {})
        self.assertEqual(status, 400)
        self.assertIn("error", err)

        status, _, raw = self._request("POST", "/api/analyze", body=b"{not-json")
        self.assertEqual(status, 400)
        self.assertIn("valid JSON", json.loads(raw.decode("utf-8"))["error"])

        oversized = b'{"password":"' + (b"a" * (MAX_REQUEST_BODY_BYTES + 100)) + b'"}'
        status, _, raw = self._request("POST", "/api/analyze", body=oversized)
        self.assertEqual(status, 413)
        self.assertIn("limit", json.loads(raw.decode("utf-8"))["error"])

        status, _, _ = self._request("GET", "/api/analyze")
        self.assertEqual(status, 405)

    def test_generate_endpoint(self) -> None:
        """POST /api/generate returns requested length, honors exclude_ambiguous, rejects bad types."""
        status, headers, body = self._post_json(
            "/api/generate",
            {"length": 24, "exclude_ambiguous": True},
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("cache-control"), "no-store, max-age=0")
        self.assertEqual(len(body["password"]), 24)
        self.assertTrue(AMBIGUOUS_CHARS.isdisjoint(body["password"]))

        status, _, err = self._post_json("/api/generate", {"length": True})
        self.assertEqual(status, 400)
        self.assertIn("error", err)

    def test_passphrase_endpoint(self) -> None:
        """POST /api/passphrase supports custom word count and space separator, rejects control chars."""
        status, _, body = self._post_json(
            "/api/passphrase",
            {"num_words": 5, "separator": " ", "unique_words": True},
        )
        self.assertEqual(status, 200)
        words = body["passphrase"].rstrip("0123456789").split(" ")
        self.assertEqual(len(words), 5)
        self.assertEqual(len(set(words)), 5)

        status, _, err = self._post_json(
            "/api/passphrase",
            {"num_words": 4, "separator": "\x1b[31m"},
        )
        self.assertEqual(status, 400)
        self.assertIn("control", err["error"])


if __name__ == "__main__":
    unittest.main()
