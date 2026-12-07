"""Vercel Python serverless function: POST /api/analyze."""

from __future__ import annotations

from src.web_api import create_post_handler, handle_analyze

handler = create_post_handler(handle_analyze, allow_empty_body=False)
