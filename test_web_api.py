"""Integration tests for Vercel serverless API handlers and local HTTP server."""

from __future__ import annotations

import json
import threading
import unittest
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from typing import Any

import api.analyze as api_analyze
import api.generate as api_generate
import api.health as api_health
import api.passphrase as api_passphrase
from server import create_server
from src.models import AMBIGUOUS_CHARS
from src.web_api import MAX_REQUEST_BODY_BYTES


class TestLocalServerAndWebAPI(unittest.TestCase):
    server: ThreadingHTTPServer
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

    def _post_json(self, path: str, payload: dict[str, Any]) -> tuple[int, dict[str, str], dict[str, Any]]:
        raw = json.dumps(payload).encode("utf-8")
        status, headers, data = self._request("POST", path, body=raw)
        return status, headers, json.loads(data.decode("utf-8"))

    def test_static_frontend_served_at_root(self) -> None:
        """GET / returns the accessible HTML frontend with security headers."""
        status, headers, data = self._request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"Password Strength Checker", data)
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")
        self.assertEqual(headers.get("x-frame-options"), "DENY")

    def test_health_endpoint(self) -> None:
        """GET /api/health returns 200 OK with no-store header."""
        status, headers, data = self._request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("cache-control"), "no-store, max-age=0")
        payload = json.loads(data.decode("utf-8"))
        self.assertEqual(payload["status"], "ok")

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

    def test_vercel_handler_modules_expose_base_http_handler(self) -> None:
        """Each Vercel api/*.py module exports a valid BaseHTTPRequestHandler subclass named `handler`."""
        from http.server import BaseHTTPRequestHandler

        for mod in (api_analyze, api_generate, api_passphrase, api_health):
            self.assertTrue(issubclass(mod.handler, BaseHTTPRequestHandler))


if __name__ == "__main__":
    unittest.main()
