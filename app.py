"""
AgentProxy — Browser Fingerprint Proxy for AI Agents.

Make HTTP requests that look like they come from a real human browser.
Stamp your agent's requests with consistent browser fingerprinting metadata
(user-agent, accept headers, sec-ch-ua, cookies) so target sites see a
consistent human identity — even across multiple agents.

Use cases:
  - AI agents scraping sites with anti-bot detection
  - Multi-agent systems appearing as a single user to external services
  - CI/CD pipelines needing browser-like HTTP requests
  - Testing sites that block non-browser traffic

API:
  POST /api/profiles          — Create a fingerprint profile
  GET  /api/profiles          — List your profiles
  GET  /api/profiles/{id}     — Get a specific profile
  PUT  /api/profiles/{id}     — Update a profile
  DELETE /api/profiles/{id}   — Delete a profile
  POST /api/proxy             — Make a proxied request (with fingerprint)
  POST /api/proxy/batch       — Make multiple proxied requests
  GET  /api/presets           — List built-in browser presets

Version: 1.0.0
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
from contextlib import asynccontextmanager
from typing import Any, Optional

import httpx
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from auth import (
    ADMIN_KEY,
    ApiKeyMiddleware,
    create_key,
    get_key_by_id,
    init_auth_store,
    list_keys,
    revoke_key,
)
from profiles import (
    PRESETS,
    build_headers_from_profile,
    create_profile,
    delete_profile,
    get_profile,
    get_profile_by_id,
    init_profiles_store,
    list_profiles,
    update_profile,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

VERSION = "1.0.0"

# Max response body size to relay (10 MB)
MAX_RESPONSE_BYTES = 10 * 1024 * 1024
# Proxy timeout
PROXY_TIMEOUT = 30.0
# Max batch size
MAX_BATCH = 20


# ---------------------------------------------------------------------------
# App lifecycle
# ---------------------------------------------------------------------------


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_auth_store()
    init_profiles_store()
    logger.info("agent-proxy-api v%s started", VERSION)
    yield
    logger.info("agent-proxy-api shutting down")


app = FastAPI(
    title="AgentProxy",
    description=(
        "Browser fingerprint proxy for AI agents. "
        "Stamp your agent's HTTP requests with a consistent browser identity "
        "(user-agent, accept headers, cookies) to bypass anti-bot detection "
        "and maintain a consistent human-like presence across multi-agent systems."
    ),
    version=VERSION,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(ApiKeyMiddleware)


# ---------------------------------------------------------------------------
# Health + root
# ---------------------------------------------------------------------------


@app.get("/health")
async def health():
    return {"status": "ok", "version": VERSION}


@app.get("/")
async def root(request: Request):
    if request.query_params.get("_help") == "true" or request.headers.get("x-help") == "true":
        return _help_response()
    return {
        "name": "AgentProxy",
        "version": VERSION,
        "tagline": "Browser fingerprint proxy for AI agents",
        "description": (
            "Make HTTP requests that look like they come from a real human browser. "
            "Create fingerprint profiles (user-agent, headers, cookies) and proxy "
            "your requests through them. Perfect for agents that need to bypass "
            "anti-bot detection or maintain consistent identity across a multi-agent system."
        ),
        "endpoints": {
            "profiles": {
                "POST /api/profiles": "Create fingerprint profile",
                "GET /api/profiles": "List your profiles",
                "GET /api/profiles/{id}": "Get a profile",
                "PUT /api/profiles/{id}": "Update a profile",
                "DELETE /api/profiles/{id}": "Delete a profile",
            },
            "proxy": {
                "POST /api/proxy": "Make a proxied HTTP request",
                "POST /api/proxy/batch": "Make multiple proxied requests (max 20)",
            },
            "presets": {
                "GET /api/presets": "List built-in browser fingerprint presets",
            },
        },
        "quick_start": {
            "1_get_key": "POST /api/keys with {} — get your free API key",
            "2_create_profile": 'POST /api/profiles with {"name": "my-browser", "preset": "chrome_windows"}',
            "3_proxy_request": 'POST /api/proxy with {"url": "https://example.com", "profile_id": "<id>"}',
        },
        "presets": list(PRESETS.keys()),
        "docs": "/docs",
        "_help": "Add ?_help=true to any endpoint for usage details",
    }


def _help_response() -> dict:
    return {
        "_help": True,
        "name": "AgentProxy v1.0.0",
        "description": "Browser fingerprint proxy for AI agents",
        "authentication": {
            "methods": ["Authorization: Bearer <key>", "x-api-key: <key>"],
            "get_key": "POST /api/keys with {} to get a free key",
        },
        "profiles": {
            "what": "A fingerprint profile stores browser identity metadata (user-agent, headers, cookies)",
            "create": {
                "method": "POST /api/profiles",
                "body": {
                    "name": "string (required)",
                    "preset": "chrome_windows | chrome_mac | firefox_windows | safari_mac | mobile_chrome (optional)",
                    "user_agent": "string (overrides preset)",
                    "accept_language": "string",
                    "accept_encoding": "string",
                    "sec_ch_ua": "string (client hints)",
                    "referer": "string",
                    "cookies": {"key": "value"},
                    "extra_headers": {"header-name": "value"},
                },
            },
        },
        "proxy": {
            "what": "Makes HTTP request with your fingerprint headers injected",
            "body": {
                "url": "string (required) — target URL",
                "profile_id": "string — fingerprint profile to use",
                "method": "GET | POST | PUT | DELETE | PATCH | HEAD (default: GET)",
                "headers": {"additional": "headers (merged with fingerprint)"},
                "body": "string or object — request body",
                "json": {"key": "value — JSON body (sets content-type)"},
                "params": {"key": "value — query parameters"},
                "follow_redirects": "bool (default: true)",
                "timeout": "seconds (default: 30, max: 60)",
                "return_headers": "bool — include response headers (default: false)",
                "return_body_as": "text | base64 | json (default: text)",
            },
            "response": {
                "url": "final URL after redirects",
                "status": "HTTP status code",
                "ok": "bool — true if 2xx",
                "headers": "response headers (if return_headers=true)",
                "body": "response body",
                "elapsed_ms": "request time in milliseconds",
            },
        },
    }


# ---------------------------------------------------------------------------
# Presets
# ---------------------------------------------------------------------------


@app.get("/api/presets")
async def list_presets(request: Request):
    if request.query_params.get("_help") == "true":
        return {
            "_help": True,
            "description": "Built-in browser fingerprint presets",
            "presets": {name: {k: v for k, v in p.items() if k != "extra_headers"} for name, p in PRESETS.items()},
        }
    return {
        "presets": [
            {
                "name": name,
                "user_agent": p["user_agent"],
                "platform": p.get("sec_ch_ua_platform", ""),
                "mobile": p.get("sec_ch_ua_mobile", "?0") == "?1",
            }
            for name, p in PRESETS.items()
        ]
    }


# ---------------------------------------------------------------------------
# Profile CRUD
# ---------------------------------------------------------------------------


class CreateProfileRequest(BaseModel):
    name: str
    preset: Optional[str] = None
    user_agent: str = ""
    accept: str = ""
    accept_language: str = "en-US,en;q=0.9"
    accept_encoding: str = "gzip, deflate, br"
    sec_ch_ua: str = ""
    sec_ch_ua_mobile: str = "?0"
    sec_ch_ua_platform: str = ""
    referer: str = ""
    cookies: Optional[dict] = None
    extra_headers: Optional[dict] = None


class UpdateProfileRequest(BaseModel):
    name: Optional[str] = None
    user_agent: Optional[str] = None
    accept: Optional[str] = None
    accept_language: Optional[str] = None
    accept_encoding: Optional[str] = None
    sec_ch_ua: Optional[str] = None
    sec_ch_ua_mobile: Optional[str] = None
    sec_ch_ua_platform: Optional[str] = None
    referer: Optional[str] = None
    cookies: Optional[dict] = None
    extra_headers: Optional[dict] = None


@app.post("/api/profiles", status_code=201)
async def create_profile_endpoint(body: CreateProfileRequest, request: Request):
    """Create a fingerprint profile. Use a preset or define custom headers."""
    if request.query_params.get("_help") == "true":
        return {
            "_help": True,
            "description": "Create a browser fingerprint profile",
            "body_schema": CreateProfileRequest.model_json_schema(),
            "presets": list(PRESETS.keys()),
        }

    key_id = request.state.key_id
    if body.preset and body.preset not in PRESETS:
        raise HTTPException(
            status_code=422,
            detail=f"Unknown preset '{body.preset}'. Valid: {list(PRESETS.keys())}",
        )

    profile = create_profile(
        owner_key_id=key_id,
        name=body.name,
        preset=body.preset,
        user_agent=body.user_agent,
        accept=body.accept,
        accept_language=body.accept_language,
        accept_encoding=body.accept_encoding,
        sec_ch_ua=body.sec_ch_ua,
        sec_ch_ua_mobile=body.sec_ch_ua_mobile,
        sec_ch_ua_platform=body.sec_ch_ua_platform,
        referer=body.referer,
        cookies=body.cookies,
        extra_headers=body.extra_headers,
    )
    return {"ok": True, "profile": profile}


@app.get("/api/profiles")
async def list_profiles_endpoint(request: Request):
    """List your fingerprint profiles."""
    key_id = request.state.key_id
    profiles = list_profiles(key_id)
    return {"ok": True, "profiles": profiles, "count": len(profiles)}


@app.get("/api/profiles/{profile_id}")
async def get_profile_endpoint(profile_id: str, request: Request):
    """Get a specific fingerprint profile."""
    key_id = request.state.key_id
    profile = get_profile(profile_id, key_id)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found.")
    return {"ok": True, "profile": profile}


@app.put("/api/profiles/{profile_id}")
async def update_profile_endpoint(
    profile_id: str, body: UpdateProfileRequest, request: Request
):
    """Update a fingerprint profile."""
    key_id = request.state.key_id
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    profile = update_profile(profile_id, key_id, updates)
    if not profile:
        raise HTTPException(status_code=404, detail="Profile not found.")
    return {"ok": True, "profile": profile}


@app.delete("/api/profiles/{profile_id}")
async def delete_profile_endpoint(profile_id: str, request: Request):
    """Delete a fingerprint profile."""
    key_id = request.state.key_id
    deleted = delete_profile(profile_id, key_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Profile not found.")
    return {"ok": True, "deleted": profile_id}


# ---------------------------------------------------------------------------
# Proxy
# ---------------------------------------------------------------------------


class ProxyRequest(BaseModel):
    model_config = {"populate_by_name": True}

    url: str = Field(..., description="Target URL to fetch")
    profile_id: Optional[str] = Field(None, description="Fingerprint profile ID to use")
    method: str = Field("GET", description="HTTP method")
    headers: Optional[dict] = Field(None, description="Additional headers (merged with profile)")
    body: Optional[Any] = Field(None, description="Request body (string or object)")
    json_body: Optional[Any] = Field(None, alias="json", description="JSON body (sets Content-Type: application/json)")
    params: Optional[dict] = Field(None, description="Query parameters to append")
    follow_redirects: bool = Field(True, description="Follow HTTP redirects")
    timeout: float = Field(30.0, description="Request timeout in seconds (max 60)")
    return_headers: bool = Field(False, description="Include response headers in result")
    return_body_as: str = Field("text", description="text | base64 | json — how to return body")


class BatchProxyRequest(BaseModel):
    requests: list[ProxyRequest] = Field(..., description="List of proxy requests (max 20)")
    concurrency: int = Field(5, ge=1, le=10, description="Max concurrent requests")


async def _execute_proxy(
    req: ProxyRequest,
    key_id: str,
) -> dict:
    """Execute a single proxied HTTP request."""
    t_start = time.monotonic()

    # Resolve profile
    profile_headers: dict = {}
    if req.profile_id:
        # Only fetch profile owned by this key
        from profiles import get_profile as _gp

        profile = _gp(req.profile_id, key_id)
        if not profile:
            return {
                "ok": False,
                "error": f"Profile '{req.profile_id}' not found.",
                "url": req.url,
                "status": None,
            }
        profile_headers = build_headers_from_profile(profile, req.headers)
    else:
        profile_headers = dict(req.headers or {})

    method = req.method.upper()
    timeout = min(max(1.0, req.timeout), 60.0)

    # Build request kwargs
    kwargs: dict[str, Any] = {
        "method": method,
        "url": req.url,
        "headers": profile_headers,
        "follow_redirects": req.follow_redirects,
        "timeout": timeout,
    }

    if req.params:
        kwargs["params"] = req.params

    if req.json_body is not None:
        kwargs["json"] = req.json_body
    elif req.body is not None:
        if isinstance(req.body, (dict, list)):
            kwargs["json"] = req.body
        else:
            kwargs["content"] = str(req.body).encode()

    try:
        async with httpx.AsyncClient() as client:
            resp = await client.request(**kwargs)

        elapsed_ms = int((time.monotonic() - t_start) * 1000)

        # Limit body size
        content = resp.content[:MAX_RESPONSE_BYTES]

        # Build body representation
        if req.return_body_as == "base64":
            import base64

            body_repr: Any = base64.b64encode(content).decode()
        elif req.return_body_as == "json":
            try:
                body_repr = resp.json()
            except Exception:
                body_repr = content.decode("utf-8", errors="replace")
        else:
            body_repr = content.decode("utf-8", errors="replace")

        result: dict = {
            "ok": resp.is_success,
            "url": str(resp.url),
            "status": resp.status_code,
            "body": body_repr,
            "elapsed_ms": elapsed_ms,
            "truncated": len(resp.content) > MAX_RESPONSE_BYTES,
        }

        if req.return_headers:
            result["headers"] = dict(resp.headers)

        return result

    except httpx.TimeoutException:
        return {
            "ok": False,
            "error": f"Request timed out after {timeout}s",
            "url": req.url,
            "status": None,
            "elapsed_ms": int((time.monotonic() - t_start) * 1000),
        }
    except httpx.RequestError as exc:
        return {
            "ok": False,
            "error": str(exc),
            "url": req.url,
            "status": None,
            "elapsed_ms": int((time.monotonic() - t_start) * 1000),
        }


@app.post("/api/proxy")
async def proxy_endpoint(body: ProxyRequest, request: Request):
    """
    Make an HTTP request with your browser fingerprint applied.

    Provide a profile_id to inject fingerprint headers (user-agent, accept,
    sec-ch-ua, cookies, etc.) into the request. Without a profile_id, the
    request is proxied as-is with any extra headers you specify.
    """
    if request.query_params.get("_help") == "true":
        return {
            "_help": True,
            "description": "Proxy an HTTP request with fingerprint headers injected",
            "body_schema": ProxyRequest.model_json_schema(),
        }

    key_id = request.state.key_id
    result = await _execute_proxy(body, key_id)
    return result


@app.post("/api/proxy/batch")
async def proxy_batch_endpoint(body: BatchProxyRequest, request: Request):
    """
    Make multiple proxied requests concurrently.

    Up to 20 requests per batch, with configurable concurrency (max 10).
    Each result corresponds to the request at the same index.
    """
    if request.query_params.get("_help") == "true":
        return {
            "_help": True,
            "description": "Proxy multiple HTTP requests concurrently",
            "body_schema": BatchProxyRequest.model_json_schema(),
            "limits": {"max_requests": MAX_BATCH, "max_concurrency": 10},
        }

    if len(body.requests) > MAX_BATCH:
        raise HTTPException(
            status_code=422,
            detail=f"Batch limit is {MAX_BATCH} requests. Got {len(body.requests)}.",
        )

    key_id = request.state.key_id
    semaphore = asyncio.Semaphore(body.concurrency)

    async def _run(req: ProxyRequest) -> dict:
        async with semaphore:
            return await _execute_proxy(req, key_id)

    results = await asyncio.gather(*[_run(r) for r in body.requests])
    ok_count = sum(1 for r in results if r.get("ok"))
    return {
        "ok": True,
        "results": list(results),
        "count": len(results),
        "succeeded": ok_count,
        "failed": len(results) - ok_count,
    }


# ---------------------------------------------------------------------------
# Key management
# ---------------------------------------------------------------------------


class CreateKeyRequest(BaseModel):
    label: str = ""
    tier: str = "free"
    calls_limit: int = 0


@app.post("/api/keys", status_code=201)
async def api_create_key(body: CreateKeyRequest):
    """Create a new API key (open endpoint — free tier by default)."""
    return create_key(label=body.label, tier=body.tier, calls_limit=body.calls_limit)


@app.get("/api/keys")
async def api_list_keys(request: Request):
    """List all API keys (admin only)."""
    if getattr(request.state, "tier", None) != "admin":
        raise HTTPException(status_code=403, detail="Admin access required.")
    return {"keys": list_keys()}


@app.delete("/api/keys/{kid}")
async def api_revoke_key(kid: str, request: Request):
    """Revoke an API key (admin only)."""
    if getattr(request.state, "tier", None) != "admin":
        raise HTTPException(status_code=403, detail="Admin access required.")
    info = get_key_by_id(kid)
    if not info:
        raise HTTPException(status_code=404, detail="Key not found.")
    revoke_key(kid)
    return {"revoked": True, "id": kid}
