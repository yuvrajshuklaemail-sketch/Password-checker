"""Vercel Python serverless function: GET /api/health."""

from __future__ import annotations

from src.web_api import create_get_handler, handle_health

handler = create_get_handler(handle_health)
