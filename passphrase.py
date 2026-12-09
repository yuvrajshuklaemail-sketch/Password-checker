"""Vercel Python serverless function: POST /api/passphrase."""

from __future__ import annotations

from src.web_api import create_post_handler, handle_passphrase

handler = create_post_handler(handle_passphrase, allow_empty_body=True)
