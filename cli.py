"""AgentProxy CLI — browser fingerprint proxy for AI agents."""
from __future__ import annotations

import json
import os
import sys
from typing import Optional

import httpx
import typer

app = typer.Typer(
    name="aproxy",
    help="AgentProxy — browser fingerprint proxy for AI agents",
    no_args_is_help=True,
)

profiles_app = typer.Typer(help="Manage fingerprint profiles")
app.add_typer(profiles_app, name="profile")

DEFAULT_API = os.environ.get("APROXY_API_URL", "https://agent-proxy-api.rebasekit.com")
DEFAULT_KEY = os.environ.get("APROXY_API_KEY", "")


def _client(key: str) -> httpx.Client:
    return httpx.Client(
        base_url=DEFAULT_API,
        headers={"x-api-key": key} if key else {},
        timeout=60.0,
    )


def _print_json(data: dict) -> None:
    typer.echo(json.dumps(data, indent=2))


def _get_key(key: Optional[str]) -> str:
    k = key or DEFAULT_KEY
    if not k:
        typer.echo("Error: API key required. Set APROXY_API_KEY or pass --key", err=True)
        raise typer.Exit(1)
    return k


# ---------------------------------------------------------------------------
# Key management
# ---------------------------------------------------------------------------


@app.command()
def keys(
    key: Optional[str] = typer.Option(None, "--key", "-k", help="Admin API key"),
    action: str = typer.Argument("list", help="list | create | revoke"),
    label: str = typer.Option("", "--label", "-l", help="Key label (for create)"),
    key_id: Optional[str] = typer.Option(None, "--id", help="Key ID (for revoke)"),
):
    """Manage API keys."""
    k = _get_key(key)
    with _client(k) as client:
        if action == "create":
            resp = client.post("/api/keys", json={"label": label})
            _print_json(resp.json())
        elif action == "revoke":
            if not key_id:
                typer.echo("Error: --id required for revoke", err=True)
                raise typer.Exit(1)
            resp = client.delete(f"/api/keys/{key_id}")
            _print_json(resp.json())
        else:
            resp = client.get("/api/keys")
            data = resp.json()
            keys_list = data.get("keys", [])
            if not keys_list:
                typer.echo("No keys found.")
                return
            typer.echo(f"{'ID':<20} {'Tier':<10} {'Calls':<8} {'Label'}")
            typer.echo("-" * 55)
            for k_info in keys_list:
                typer.echo(
                    f"{k_info.get('id',''):<20} {k_info.get('tier',''):<10} "
                    f"{k_info.get('calls_today',0):<8} {k_info.get('label','')}"
                )


# ---------------------------------------------------------------------------
# Presets
# ---------------------------------------------------------------------------


@app.command()
def presets(
    key: Optional[str] = typer.Option(None, "--key", "-k", help="API key"),
):
    """List available browser fingerprint presets."""
    k = _get_key(key)
    with _client(k) as client:
        resp = client.get("/api/presets")
        data = resp.json()
        presets_list = data.get("presets", [])
        typer.echo(f"{'Preset':<20} {'Mobile':<8} {'Platform':<12} User Agent")
        typer.echo("-" * 90)
        for p in presets_list:
            ua = p.get("user_agent", "")[:50]
            typer.echo(
                f"{p.get('name',''):<20} {'yes' if p.get('mobile') else 'no':<8} "
                f"{p.get('platform','').strip('\"'):<12} {ua}"
            )


# ---------------------------------------------------------------------------
# Profile management
# ---------------------------------------------------------------------------


@profiles_app.command("create")
def profile_create(
    name: str = typer.Argument(..., help="Profile name"),
    preset: Optional[str] = typer.Option(None, "--preset", "-p", help="Base preset"),
    user_agent: str = typer.Option("", "--ua", help="Custom user agent"),
    lang: str = typer.Option("en-US,en;q=0.9", "--lang", help="Accept-Language"),
    cookies: str = typer.Option("{}", "--cookies", help="JSON cookies dict"),
    extra: str = typer.Option("{}", "--extra", help="JSON extra headers dict"),
    key: Optional[str] = typer.Option(None, "--key", "-k", help="API key"),
):
    """Create a fingerprint profile."""
    k = _get_key(key)
    payload: dict = {"name": name, "accept_language": lang}
    if preset:
        payload["preset"] = preset
    if user_agent:
        payload["user_agent"] = user_agent
    try:
        payload["cookies"] = json.loads(cookies)
        payload["extra_headers"] = json.loads(extra)
    except json.JSONDecodeError as e:
        typer.echo(f"Error parsing JSON: {e}", err=True)
        raise typer.Exit(1)

    with _client(k) as client:
        resp = client.post("/api/profiles", json=payload)
        data = resp.json()
        if resp.status_code == 201 and data.get("ok"):
            profile = data["profile"]
            typer.echo(f"Profile created: {profile['id']}")
            typer.echo(f"  Name: {profile['name']}")
            typer.echo(f"  User-Agent: {profile.get('user_agent','(none)')[:70]}")
        else:
            _print_json(data)
            raise typer.Exit(1)


@profiles_app.command("list")
def profile_list(
    key: Optional[str] = typer.Option(None, "--key", "-k", help="API key"),
    json_output: bool = typer.Option(False, "--json", help="JSON output"),
):
    """List your fingerprint profiles."""
    k = _get_key(key)
    with _client(k) as client:
        resp = client.get("/api/profiles")
        data = resp.json()
        if json_output:
            _print_json(data)
            return
        profiles = data.get("profiles", [])
        if not profiles:
            typer.echo("No profiles found. Create one with: aproxy profile create <name>")
            return
        typer.echo(f"{'ID':<18} {'Name':<20} {'User-Agent (truncated)'}")
        typer.echo("-" * 75)
        for p in profiles:
            ua = (p.get("user_agent") or "(none)")[:35]
            typer.echo(f"{p['id']:<18} {p['name']:<20} {ua}")


@profiles_app.command("get")
def profile_get(
    profile_id: str = typer.Argument(..., help="Profile ID"),
    key: Optional[str] = typer.Option(None, "--key", "-k", help="API key"),
):
    """Get a specific profile."""
    k = _get_key(key)
    with _client(k) as client:
        resp = client.get(f"/api/profiles/{profile_id}")
        _print_json(resp.json())


@profiles_app.command("delete")
def profile_delete(
    profile_id: str = typer.Argument(..., help="Profile ID"),
    key: Optional[str] = typer.Option(None, "--key", "-k", help="API key"),
    confirm: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation"),
):
    """Delete a profile."""
    k = _get_key(key)
    if not confirm:
        typer.confirm(f"Delete profile {profile_id}?", abort=True)
    with _client(k) as client:
        resp = client.delete(f"/api/profiles/{profile_id}")
        data = resp.json()
        if data.get("ok"):
            typer.echo(f"Deleted: {profile_id}")
        else:
            _print_json(data)
            raise typer.Exit(1)


# ---------------------------------------------------------------------------
# Proxy
# ---------------------------------------------------------------------------


@app.command()
def fetch(
    url: str = typer.Argument(..., help="URL to fetch"),
    profile: Optional[str] = typer.Option(None, "--profile", "-p", help="Profile ID"),
    method: str = typer.Option("GET", "--method", "-X", help="HTTP method"),
    header: list[str] = typer.Option([], "--header", "-H", help="Extra headers (Key: Value)"),
    data: Optional[str] = typer.Option(None, "--data", "-d", help="Request body"),
    json_body: Optional[str] = typer.Option(None, "--json", "-j", help="JSON body"),
    params: Optional[str] = typer.Option(None, "--params", help="Query params as JSON"),
    follow: bool = typer.Option(True, "--follow/--no-follow", help="Follow redirects"),
    timeout: float = typer.Option(30.0, "--timeout", help="Timeout in seconds"),
    include_headers: bool = typer.Option(False, "--include-headers", "-i", help="Show response headers"),
    as_json: bool = typer.Option(False, "--as-json", help="Parse response body as JSON"),
    raw: bool = typer.Option(False, "--raw", "-r", help="Print raw response body only"),
    key: Optional[str] = typer.Option(None, "--key", "-k", help="API key"),
):
    """Fetch a URL with browser fingerprint applied."""
    k = _get_key(key)

    # Parse headers
    extra_headers: dict = {}
    for h in header:
        if ": " in h:
            name, value = h.split(": ", 1)
            extra_headers[name] = value

    payload: dict = {
        "url": url,
        "method": method,
        "follow_redirects": follow,
        "timeout": timeout,
        "return_headers": include_headers,
        "return_body_as": "json" if as_json else "text",
    }
    if profile:
        payload["profile_id"] = profile
    if extra_headers:
        payload["headers"] = extra_headers
    if json_body:
        try:
            payload["json"] = json.loads(json_body)
        except json.JSONDecodeError as e:
            typer.echo(f"Error parsing JSON body: {e}", err=True)
            raise typer.Exit(1)
    elif data:
        payload["body"] = data
    if params:
        try:
            payload["params"] = json.loads(params)
        except json.JSONDecodeError as e:
            typer.echo(f"Error parsing params: {e}", err=True)
            raise typer.Exit(1)

    with _client(k) as client:
        resp = client.post("/api/proxy", json=payload)
        data_resp = resp.json()

        if raw:
            typer.echo(data_resp.get("body", ""))
            return

        if include_headers or not data_resp.get("ok"):
            _print_json(data_resp)
        else:
            status = data_resp.get("status", "?")
            elapsed = data_resp.get("elapsed_ms", "?")
            typer.echo(f"HTTP {status} — {elapsed}ms — {data_resp.get('url','')}")
            body = data_resp.get("body", "")
            if isinstance(body, dict):
                _print_json(body)
            else:
                typer.echo(body)


@app.command()
def batch(
    input_file: str = typer.Argument(..., help="JSON file with list of requests"),
    profile: Optional[str] = typer.Option(None, "--profile", "-p", help="Default profile ID"),
    concurrency: int = typer.Option(5, "--concurrency", "-c", help="Max concurrent requests"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output file"),
    key: Optional[str] = typer.Option(None, "--key", "-k", help="API key"),
):
    """Batch fetch multiple URLs from a JSON file."""
    k = _get_key(key)

    try:
        with open(input_file) as f:
            requests_data = json.load(f)
    except Exception as e:
        typer.echo(f"Error reading {input_file}: {e}", err=True)
        raise typer.Exit(1)

    if not isinstance(requests_data, list):
        # Support {requests: [...]} format
        requests_data = requests_data.get("requests", [])

    # Inject default profile if needed
    if profile:
        for r in requests_data:
            r.setdefault("profile_id", profile)

    payload = {"requests": requests_data, "concurrency": concurrency}

    with _client(k) as client:
        resp = client.post("/api/proxy/batch", json=payload, timeout=120.0)
        data_resp = resp.json()

        if output:
            with open(output, "w") as f:
                json.dump(data_resp, f, indent=2)
            typer.echo(
                f"Results saved to {output} — "
                f"{data_resp.get('succeeded',0)}/{data_resp.get('count',0)} succeeded"
            )
        else:
            _print_json(data_resp)


@app.command()
def api(
    key: Optional[str] = typer.Option(None, "--key", "-k", help="API key"),
):
    """Show API info and current key status."""
    k = _get_key(key)
    with _client(k) as client:
        resp = client.get("/")
        _print_json(resp.json())


if __name__ == "__main__":
    app()
