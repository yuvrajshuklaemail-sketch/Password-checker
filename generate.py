"""Vercel Python serverless function: POST /api/generate."""

from __future__ import annotations

from src.web_api import create_post_handler, handle_generate

handler = create_post_handler(handle_generate, allow_empty_body=True)
