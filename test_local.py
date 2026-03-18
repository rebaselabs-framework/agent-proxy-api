"""Local tests for AgentProxy — no live network needed for profile tests."""
from __future__ import annotations

import json
import os
import tempfile

import pytest
from fastapi.testclient import TestClient

# Use temp DB for tests
os.environ["AUTH_DB_PATH"] = "/tmp/test_auth.db"
os.environ["PROFILES_DB_PATH"] = "/tmp/test_profiles.db"
os.environ["ADMIN_KEY"] = "test-admin-key"

from app import app  # noqa: E402

client = TestClient(app)
ADMIN_HEADERS = {"x-api-key": "test-admin-key"}


@pytest.fixture(autouse=True)
def clean_dbs():
    """Clean up test DBs before each test."""
    for path in ["/tmp/test_auth.db", "/tmp/test_profiles.db"]:
        if os.path.exists(path):
            os.remove(path)
    from auth import init_auth_store
    from profiles import init_profiles_store
    init_auth_store()
    init_profiles_store()
    yield


def _make_key() -> str:
    resp = client.post("/api/keys", json={"label": "test"})
    assert resp.status_code == 201
    return resp.json()["key"]


# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------


def test_health():
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


def test_root():
    resp = client.get("/", headers=ADMIN_HEADERS)
    assert resp.status_code == 200
    data = resp.json()
    assert "endpoints" in data
    assert "presets" in data


def test_root_help():
    resp = client.get("/?_help=true", headers=ADMIN_HEADERS)
    assert resp.status_code == 200
    assert resp.json().get("_help") is True


# ---------------------------------------------------------------------------
# Key management
# ---------------------------------------------------------------------------


def test_create_key():
    resp = client.post("/api/keys", json={"label": "mykey"})
    assert resp.status_code == 201
    data = resp.json()
    assert data["key"].startswith("apx-")
    assert data["label"] == "mykey"


def test_list_keys_admin():
    _make_key()
    resp = client.get("/api/keys", headers=ADMIN_HEADERS)
    assert resp.status_code == 200
    assert len(resp.json()["keys"]) >= 1


def test_list_keys_non_admin():
    key = _make_key()
    resp = client.get("/api/keys", headers={"x-api-key": key})
    assert resp.status_code == 403


# ---------------------------------------------------------------------------
# Presets
# ---------------------------------------------------------------------------


def test_list_presets():
    key = _make_key()
    resp = client.get("/api/presets", headers={"x-api-key": key})
    assert resp.status_code == 200
    data = resp.json()
    preset_names = [p["name"] for p in data["presets"]]
    assert "chrome_windows" in preset_names
    assert "safari_mac" in preset_names
    assert "mobile_chrome" in preset_names


# ---------------------------------------------------------------------------
# Profile CRUD
# ---------------------------------------------------------------------------


def test_create_profile_with_preset():
    key = _make_key()
    resp = client.post(
        "/api/profiles",
        json={"name": "my-chrome", "preset": "chrome_windows"},
        headers={"x-api-key": key},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["ok"] is True
    profile = data["profile"]
    assert profile["name"] == "my-chrome"
    assert "Chrome" in profile["user_agent"]
    assert "Windows" in profile["sec_ch_ua_platform"]


def test_create_profile_custom():
    key = _make_key()
    resp = client.post(
        "/api/profiles",
        json={
            "name": "custom-bot",
            "user_agent": "MyBot/1.0",
            "accept_language": "fr-FR,fr;q=0.9",
            "cookies": {"session": "abc123"},
        },
        headers={"x-api-key": key},
    )
    assert resp.status_code == 201
    profile = resp.json()["profile"]
    assert profile["user_agent"] == "MyBot/1.0"
    assert profile["accept_language"] == "fr-FR,fr;q=0.9"
    assert profile["cookies"]["session"] == "abc123"


def test_create_profile_invalid_preset():
    key = _make_key()
    resp = client.post(
        "/api/profiles",
        json={"name": "bad", "preset": "nonexistent"},
        headers={"x-api-key": key},
    )
    assert resp.status_code == 422


def test_list_profiles():
    key = _make_key()
    client.post("/api/profiles", json={"name": "p1", "preset": "chrome_windows"}, headers={"x-api-key": key})
    client.post("/api/profiles", json={"name": "p2", "preset": "safari_mac"}, headers={"x-api-key": key})
    resp = client.get("/api/profiles", headers={"x-api-key": key})
    assert resp.status_code == 200
    data = resp.json()
    assert data["count"] == 2
    names = [p["name"] for p in data["profiles"]]
    assert "p1" in names
    assert "p2" in names


def test_get_profile():
    key = _make_key()
    create_resp = client.post(
        "/api/profiles", json={"name": "test", "preset": "firefox_windows"},
        headers={"x-api-key": key},
    )
    pid = create_resp.json()["profile"]["id"]
    resp = client.get(f"/api/profiles/{pid}", headers={"x-api-key": key})
    assert resp.status_code == 200
    assert resp.json()["profile"]["id"] == pid


def test_get_profile_not_found():
    key = _make_key()
    resp = client.get("/api/profiles/doesnotexist", headers={"x-api-key": key})
    assert resp.status_code == 404


def test_update_profile():
    key = _make_key()
    create_resp = client.post(
        "/api/profiles", json={"name": "old-name"}, headers={"x-api-key": key}
    )
    pid = create_resp.json()["profile"]["id"]
    resp = client.put(
        f"/api/profiles/{pid}",
        json={"name": "new-name", "user_agent": "UpdatedAgent/2.0"},
        headers={"x-api-key": key},
    )
    assert resp.status_code == 200
    profile = resp.json()["profile"]
    assert profile["name"] == "new-name"
    assert profile["user_agent"] == "UpdatedAgent/2.0"


def test_delete_profile():
    key = _make_key()
    create_resp = client.post(
        "/api/profiles", json={"name": "to-delete"}, headers={"x-api-key": key}
    )
    pid = create_resp.json()["profile"]["id"]
    resp = client.delete(f"/api/profiles/{pid}", headers={"x-api-key": key})
    assert resp.status_code == 200
    assert resp.json()["ok"] is True
    # Verify deleted
    get_resp = client.get(f"/api/profiles/{pid}", headers={"x-api-key": key})
    assert get_resp.status_code == 404


def test_profile_isolation():
    """Profiles are isolated between keys."""
    key1 = _make_key()
    key2 = _make_key()
    create_resp = client.post(
        "/api/profiles", json={"name": "private"}, headers={"x-api-key": key1}
    )
    pid = create_resp.json()["profile"]["id"]
    # key2 cannot access key1's profile
    resp = client.get(f"/api/profiles/{pid}", headers={"x-api-key": key2})
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# Build headers from profile
# ---------------------------------------------------------------------------


def test_build_headers_from_profile():
    from profiles import build_headers_from_profile

    profile = {
        "user_agent": "TestBot/1.0",
        "accept": "text/html",
        "accept_language": "en-US",
        "accept_encoding": "gzip",
        "sec_ch_ua": '"Chrome";v="123"',
        "sec_ch_ua_mobile": "?0",
        "sec_ch_ua_platform": '"Windows"',
        "referer": "https://google.com",
        "cookies": {"token": "xyz"},
        "extra_headers": {"x-custom": "value"},
    }

    headers = build_headers_from_profile(profile)
    assert headers["user-agent"] == "TestBot/1.0"
    assert headers["accept"] == "text/html"
    assert headers["accept-language"] == "en-US"
    assert headers["sec-ch-ua"] == '"Chrome";v="123"'
    assert headers["cookie"] == "token=xyz"
    assert headers["x-custom"] == "value"


def test_build_headers_empty_profile():
    from profiles import build_headers_from_profile

    profile = {
        "user_agent": "",
        "accept": "",
        "accept_language": "",
        "accept_encoding": "",
        "sec_ch_ua": "",
        "sec_ch_ua_mobile": "",
        "sec_ch_ua_platform": "",
        "referer": "",
        "cookies": {},
        "extra_headers": {},
    }
    headers = build_headers_from_profile(profile)
    assert "user-agent" not in headers
    assert "cookie" not in headers


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------


def test_no_key_rejected():
    resp = client.get("/api/profiles")
    assert resp.status_code == 401


def test_invalid_key_rejected():
    resp = client.get("/api/profiles", headers={"x-api-key": "invalid-key"})
    assert resp.status_code == 401


def test_bearer_auth():
    key = _make_key()
    resp = client.get("/api/profiles", headers={"Authorization": f"Bearer {key}"})
    assert resp.status_code == 200
