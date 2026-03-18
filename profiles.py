"""Fingerprint profile storage — SQLite-backed."""
from __future__ import annotations

import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Generator, Optional

PROFILES_DB = os.environ.get("PROFILES_DB_PATH", "/data/profiles.db")


@contextmanager
def _db() -> Generator[sqlite3.Connection, None, None]:
    os.makedirs(os.path.dirname(PROFILES_DB) if "/" in PROFILES_DB else ".", exist_ok=True)
    conn = sqlite3.connect(PROFILES_DB)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_profiles_store() -> None:
    with _db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS profiles (
                id TEXT PRIMARY KEY,
                owner_key_id TEXT NOT NULL,
                name TEXT NOT NULL,
                user_agent TEXT DEFAULT '',
                accept TEXT DEFAULT 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
                accept_language TEXT DEFAULT 'en-US,en;q=0.9',
                accept_encoding TEXT DEFAULT 'gzip, deflate, br',
                sec_ch_ua TEXT DEFAULT '',
                sec_ch_ua_mobile TEXT DEFAULT '?0',
                sec_ch_ua_platform TEXT DEFAULT '',
                referer TEXT DEFAULT '',
                cookies_json TEXT DEFAULT '{}',
                extra_headers_json TEXT DEFAULT '{}',
                created_at TEXT DEFAULT (datetime('now')),
                updated_at TEXT DEFAULT (datetime('now'))
            )
        """)


# ---------------------------------------------------------------------------
# Pre-built browser fingerprint presets
# ---------------------------------------------------------------------------

PRESETS: dict[str, dict] = {
    "chrome_windows": {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        "accept_language": "en-US,en;q=0.9",
        "accept_encoding": "gzip, deflate, br",
        "sec_ch_ua": '"Google Chrome";v="123", "Not:A-Brand";v="8", "Chromium";v="123"',
        "sec_ch_ua_mobile": "?0",
        "sec_ch_ua_platform": '"Windows"',
        "extra_headers": {
            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-user": "?1",
            "upgrade-insecure-requests": "1",
        },
    },
    "chrome_mac": {
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        "accept_language": "en-US,en;q=0.9",
        "accept_encoding": "gzip, deflate, br",
        "sec_ch_ua": '"Google Chrome";v="123", "Not:A-Brand";v="8", "Chromium";v="123"',
        "sec_ch_ua_mobile": "?0",
        "sec_ch_ua_platform": '"macOS"',
        "extra_headers": {
            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-user": "?1",
            "upgrade-insecure-requests": "1",
        },
    },
    "firefox_windows": {
        "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:124.0) Gecko/20100101 Firefox/124.0",
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "accept_language": "en-US,en;q=0.5",
        "accept_encoding": "gzip, deflate, br",
        "sec_ch_ua": "",
        "sec_ch_ua_mobile": "",
        "sec_ch_ua_platform": "",
        "extra_headers": {
            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-user": "?1",
            "upgrade-insecure-requests": "1",
            "te": "trailers",
        },
    },
    "safari_mac": {
        "user_agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "accept_language": "en-US,en;q=0.9",
        "accept_encoding": "gzip, deflate, br",
        "sec_ch_ua": "",
        "sec_ch_ua_mobile": "",
        "sec_ch_ua_platform": "",
        "extra_headers": {},
    },
    "mobile_chrome": {
        "user_agent": "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.6312.99 Mobile Safari/537.36",
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        "accept_language": "en-US,en;q=0.9",
        "accept_encoding": "gzip, deflate, br",
        "sec_ch_ua": '"Google Chrome";v="123", "Not:A-Brand";v="8", "Chromium";v="123"',
        "sec_ch_ua_mobile": "?1",
        "sec_ch_ua_platform": '"Android"',
        "extra_headers": {
            "sec-fetch-dest": "document",
            "sec-fetch-mode": "navigate",
            "sec-fetch-site": "none",
            "sec-fetch-user": "?1",
            "upgrade-insecure-requests": "1",
        },
    },
}


def _row_to_dict(row: sqlite3.Row) -> dict:
    d = dict(row)
    try:
        d["cookies"] = json.loads(d.pop("cookies_json", "{}") or "{}")
    except Exception:
        d["cookies"] = {}
    try:
        d["extra_headers"] = json.loads(d.pop("extra_headers_json", "{}") or "{}")
    except Exception:
        d["extra_headers"] = {}
    return d


def create_profile(
    owner_key_id: str,
    name: str,
    preset: Optional[str] = None,
    user_agent: str = "",
    accept: str = "",
    accept_language: str = "en-US,en;q=0.9",
    accept_encoding: str = "gzip, deflate, br",
    sec_ch_ua: str = "",
    sec_ch_ua_mobile: str = "?0",
    sec_ch_ua_platform: str = "",
    referer: str = "",
    cookies: Optional[dict] = None,
    extra_headers: Optional[dict] = None,
) -> dict:
    pid = secrets.token_hex(8)

    # Apply preset if specified
    if preset and preset in PRESETS:
        p = PRESETS[preset]
        user_agent = user_agent or p.get("user_agent", "")
        accept = accept or p.get("accept", "")
        accept_language = accept_language if accept_language != "en-US,en;q=0.9" else p.get("accept_language", accept_language)
        accept_encoding = accept_encoding if accept_encoding != "gzip, deflate, br" else p.get("accept_encoding", accept_encoding)
        sec_ch_ua = sec_ch_ua or p.get("sec_ch_ua", "")
        sec_ch_ua_mobile = sec_ch_ua_mobile if sec_ch_ua_mobile != "?0" else p.get("sec_ch_ua_mobile", sec_ch_ua_mobile)
        sec_ch_ua_platform = sec_ch_ua_platform or p.get("sec_ch_ua_platform", "")
        if extra_headers is None:
            extra_headers = p.get("extra_headers", {})

    with _db() as conn:
        conn.execute(
            """INSERT INTO profiles
               (id, owner_key_id, name, user_agent, accept, accept_language, accept_encoding,
                sec_ch_ua, sec_ch_ua_mobile, sec_ch_ua_platform, referer,
                cookies_json, extra_headers_json)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                pid, owner_key_id, name, user_agent, accept, accept_language,
                accept_encoding, sec_ch_ua, sec_ch_ua_mobile, sec_ch_ua_platform, referer,
                json.dumps(cookies or {}), json.dumps(extra_headers or {}),
            ),
        )
    return get_profile(pid, owner_key_id)  # type: ignore[return-value]


def get_profile(profile_id: str, owner_key_id: str) -> Optional[dict]:
    with _db() as conn:
        row = conn.execute(
            "SELECT * FROM profiles WHERE id=? AND owner_key_id=?",
            (profile_id, owner_key_id),
        ).fetchone()
        return _row_to_dict(row) if row else None


def get_profile_by_id(profile_id: str) -> Optional[dict]:
    """Get profile without ownership check (for proxy use)."""
    with _db() as conn:
        row = conn.execute("SELECT * FROM profiles WHERE id=?", (profile_id,)).fetchone()
        return _row_to_dict(row) if row else None


def list_profiles(owner_key_id: str) -> list[dict]:
    with _db() as conn:
        rows = conn.execute(
            "SELECT * FROM profiles WHERE owner_key_id=? ORDER BY created_at DESC",
            (owner_key_id,),
        ).fetchall()
        return [_row_to_dict(r) for r in rows]


def update_profile(profile_id: str, owner_key_id: str, updates: dict) -> Optional[dict]:
    allowed = {
        "name", "user_agent", "accept", "accept_language", "accept_encoding",
        "sec_ch_ua", "sec_ch_ua_mobile", "sec_ch_ua_platform", "referer",
    }
    fields = []
    values = []
    for k, v in updates.items():
        if k == "cookies":
            fields.append("cookies_json=?")
            values.append(json.dumps(v))
        elif k == "extra_headers":
            fields.append("extra_headers_json=?")
            values.append(json.dumps(v))
        elif k in allowed:
            fields.append(f"{k}=?")
            values.append(v)
    if not fields:
        return get_profile(profile_id, owner_key_id)
    fields.append("updated_at=datetime('now')")
    values.extend([profile_id, owner_key_id])
    with _db() as conn:
        conn.execute(
            f"UPDATE profiles SET {', '.join(fields)} WHERE id=? AND owner_key_id=?",
            values,
        )
    return get_profile(profile_id, owner_key_id)


def delete_profile(profile_id: str, owner_key_id: str) -> bool:
    with _db() as conn:
        cur = conn.execute(
            "DELETE FROM profiles WHERE id=? AND owner_key_id=?",
            (profile_id, owner_key_id),
        )
        return cur.rowcount > 0


def build_headers_from_profile(profile: dict, extra: Optional[dict] = None) -> dict:
    """Convert a profile dict into HTTP headers to inject."""
    headers: dict[str, str] = {}

    if profile.get("user_agent"):
        headers["user-agent"] = profile["user_agent"]

    if profile.get("accept"):
        headers["accept"] = profile["accept"]

    if profile.get("accept_language"):
        headers["accept-language"] = profile["accept_language"]

    if profile.get("accept_encoding"):
        headers["accept-encoding"] = profile["accept_encoding"]

    if profile.get("sec_ch_ua"):
        headers["sec-ch-ua"] = profile["sec_ch_ua"]

    if profile.get("sec_ch_ua_mobile"):
        headers["sec-ch-ua-mobile"] = profile["sec_ch_ua_mobile"]

    if profile.get("sec_ch_ua_platform"):
        headers["sec-ch-ua-platform"] = profile["sec_ch_ua_platform"]

    if profile.get("referer"):
        headers["referer"] = profile["referer"]

    # Extra headers from profile (e.g. sec-fetch-*)
    for k, v in (profile.get("extra_headers") or {}).items():
        headers[k.lower()] = str(v)

    # Cookie header
    cookies = profile.get("cookies") or {}
    if cookies:
        headers["cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())

    # Request-level overrides
    for k, v in (extra or {}).items():
        headers[k.lower()] = str(v)

    return headers
