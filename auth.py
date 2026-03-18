"""API key authentication — SQLite-backed, inline (no vendor dir)."""
from __future__ import annotations

import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from typing import Generator, Optional

from fastapi import Request
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.responses import JSONResponse

DB_PATH = os.environ.get("AUTH_DB_PATH", "/data/auth.db")
ADMIN_KEY = os.environ.get("ADMIN_KEY", "")
FREE_TIER_LIMIT = 100  # requests/day
FREE_TIER_PROXY_LIMIT = 50  # proxy calls/day


@contextmanager
def _db() -> Generator[sqlite3.Connection, None, None]:
    os.makedirs(os.path.dirname(DB_PATH) if "/" in DB_PATH else ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_auth_store() -> None:
    with _db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS api_keys (
                id TEXT PRIMARY KEY,
                key TEXT UNIQUE NOT NULL,
                label TEXT DEFAULT '',
                tier TEXT DEFAULT 'free',
                calls_today INTEGER DEFAULT 0,
                proxy_calls_today INTEGER DEFAULT 0,
                calls_limit INTEGER DEFAULT 0,
                last_reset TEXT DEFAULT '',
                created_at TEXT DEFAULT (datetime('now')),
                revoked INTEGER DEFAULT 0
            )
        """)


def _today() -> str:
    return time.strftime("%Y-%m-%d", time.gmtime())


def _maybe_reset(conn: sqlite3.Connection, row: sqlite3.Row) -> sqlite3.Row:
    today = _today()
    if row["last_reset"] != today:
        conn.execute(
            "UPDATE api_keys SET calls_today=0, proxy_calls_today=0, last_reset=? WHERE id=?",
            (today, row["id"]),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM api_keys WHERE id=?", (row["id"],)).fetchone()
    return row


def create_key(label: str = "", tier: str = "free", calls_limit: int = 0) -> dict:
    kid = secrets.token_hex(8)
    key = "apx-" + secrets.token_hex(24)
    with _db() as conn:
        conn.execute(
            "INSERT INTO api_keys (id, key, label, tier, calls_limit, last_reset) VALUES (?,?,?,?,?,?)",
            (kid, key, label, tier, calls_limit, _today()),
        )
    return {"id": kid, "key": key, "label": label, "tier": tier}


def get_key_info(key: str) -> Optional[dict]:
    with _db() as conn:
        row = conn.execute(
            "SELECT * FROM api_keys WHERE key=? AND revoked=0", (key,)
        ).fetchone()
        if not row:
            return None
        row = _maybe_reset(conn, row)
        return dict(row)


def get_key_by_id(kid: str) -> Optional[dict]:
    with _db() as conn:
        row = conn.execute("SELECT * FROM api_keys WHERE id=?", (kid,)).fetchone()
        return dict(row) if row else None


def increment_calls(key_id: str, proxy: bool = False) -> None:
    col = "proxy_calls_today" if proxy else "calls_today"
    with _db() as conn:
        conn.execute(f"UPDATE api_keys SET {col}={col}+1 WHERE id=?", (key_id,))


def list_keys() -> list[dict]:
    with _db() as conn:
        rows = conn.execute("SELECT * FROM api_keys WHERE revoked=0").fetchall()
        return [dict(r) for r in rows]


def revoke_key(kid: str) -> None:
    with _db() as conn:
        conn.execute("UPDATE api_keys SET revoked=1 WHERE id=?", (kid,))


class ApiKeyMiddleware(BaseHTTPMiddleware):
    SKIP_PATHS = {"/", "/health", "/docs", "/openapi.json", "/redoc"}
    PUBLIC_PATHS = {"/api/keys"}  # POST only (key creation)

    async def dispatch(self, request: Request, call_next):
        path = request.url.path

        if path in self.SKIP_PATHS:
            return await call_next(request)

        if path == "/api/keys" and request.method == "POST":
            return await call_next(request)

        # Check for admin key first
        auth_header = request.headers.get("Authorization", "")
        api_key = ""
        if auth_header.startswith("Bearer "):
            api_key = auth_header[7:]
        elif auth_header.startswith("x-api-key "):
            api_key = auth_header[10:]
        else:
            api_key = request.headers.get("x-api-key", "")

        if not api_key:
            api_key = request.query_params.get("api_key", "")

        if ADMIN_KEY and api_key == ADMIN_KEY:
            request.state.tier = "admin"
            request.state.key_id = "__admin__"
            return await call_next(request)

        if not api_key:
            return JSONResponse(
                status_code=401,
                content={"error": "API key required. Include as Authorization: Bearer <key> or x-api-key header."},
            )

        info = get_key_info(api_key)
        if not info:
            return JSONResponse(status_code=401, content={"error": "Invalid or revoked API key."})

        # Rate limit checks
        tier = info["tier"]
        if tier == "free":
            if info["calls_today"] >= FREE_TIER_LIMIT:
                return JSONResponse(
                    status_code=429,
                    content={"error": f"Free tier daily limit ({FREE_TIER_LIMIT} calls) reached. Upgrade at rebasekit.com."},
                )

        limit = info.get("calls_limit", 0)
        if limit and info["calls_today"] >= limit:
            return JSONResponse(
                status_code=429,
                content={"error": f"Call limit ({limit}) reached for this key."},
            )

        request.state.tier = tier
        request.state.key_id = info["id"]
        increment_calls(info["id"])

        return await call_next(request)
