# VeilBrowser

[![CI](https://github.com/lux0730s/veilbrowser/actions/workflows/ci.yml/badge.svg)](https://github.com/lux0730s/veilbrowser/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

A local-first browser runtime built around two practical constraints:

1. **Fresh-visitor isolation without broken browser APIs** — each session runs in a disposable temporary profile (wiped on exit) with optional C++-level fingerprint consistency via [Camoufox](https://github.com/daijro/camoufox) and per-session proxy routing.
2. **Low-token automation for LLM agents** — pages are compressed from Playwright's native ARIA tree into short element refs (`@e1`, `@e2`, ...) without injecting markers into the DOM, exposed over a lightweight stdio MCP server.

## Why this exists

Most browser automation tools fall into one of two camps:
- Agent harnesses (Playwright MCP, browser-use, etc.) optimize for LLM ergonomics but run stock Playwright contexts that expose `navigator.webdriver` and lack per-session proxy/IP deduplication.
- Anti-detect browsers focus on fingerprint spoofing for manual multi-accounting, usually closed-source and without token-efficient page snapshots.

VeilBrowser sits between them as a small, swappable Python package you run locally with no hosted backend.

## Install

Requires Python 3.10+.

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate

# Quick start (~100 MB, works out of the box with backend: auto -> Firefox)
pip install -e ".[dev]"
playwright install firefox
```

`config/default.yaml` uses `backend: "auto"`, so this quick install works immediately with Playwright Firefox (ephemeral profiles, ARIA `@e1` snapshots, MCP server, per-session proxy routing) and zero extra setup.

### Optional: C++-level anti-detect engine (Camoufox)

If you need C++-level fingerprint hardening against strict device-risk checks, install the optional Camoufox backend. Once its browser binary is fetched, `backend: "auto"` automatically upgrades to Camoufox on the next run with no config changes needed:

```bash
pip install -e ".[camoufox]"
python -m camoufox fetch
```

> **Camoufox / Camoucat download notes**: `camoufox fetch` downloads a ~1.3 GB upstream browser archive from GitHub into the system temp directory before unpacking (on Linux VMs with a small `/tmp`, set `TMPDIR=/path/with/space` first; if you hit GitHub API 403 rate limits, set `GITHUB_TOKEN`). Newer upstream releases (`0.5.11+`) are transitioning to the `camoucat` package name; VeilBrowser's adapter supports both `camoucat` (preferred when installed) and legacy `camoufox`. If only the Python package is installed without the binary yet, `backend: "auto"` (and `fallback_to_standard: true`) continues using Playwright Firefox cleanly — run `veilbrowser doctor` to see `effective_backend`, `camoufox_package_installed`, and `camoufox_binary_ready`.

> **Corporate MITM proxies / custom CAs**: TLS errors are enforced by default. In networks with a corporate SSL-inspection proxy or local self-signed certs, pass `--ignore-https-errors` (or set `engine.ignore_https_errors: true` in `config/default.yaml`).

## Quick usage

### Interactive browsing (ephemeral)

```bash
veilbrowser launch
# or jump directly to a URL
veilbrowser launch https://example.com
```

Closes cleanly and deletes the temporary profile directory on window exit (with short backoff retries; if OS file locks or context shutdown errors prevent full cleanup, the CLI prints a warning with the remaining path and exits non-zero, and `veil_close_session` reports `closed: false` / `cleanup_failed: true` so callers can retry). While open, HTTP 4xx/5xx, HTTP 200 JSON business errors (`ok: false`, `error`, etc.), failed requests, and console errors stream to stderr/stdout; press Enter in the terminal at any time to snapshot the current page alerts and recent XHR/Fetch calls to `logs/feedback_latest.json` (pass `--no-feedback-log` to avoid writing any diagnostic file).

### Persistent workspaces (optional)

If you want a separate persistent browser profile (bookmarks, logins) isolated from your main browser and stored outside the repo (`%LOCALAPPDATA%/VeilBrowser/profiles` on Windows, `~/.local/share/veilbrowser/profiles` on Linux/macOS):

```bash
veilbrowser launch --profile daily
veilbrowser launch --profile work
veilbrowser profiles list
```

Persistent profiles default to launching your locally installed native Chrome/Firefox/Edge (Windows verified on real hardware; macOS and Linux paths/PATH lookup are unit-tested with mocks — real-machine feedback welcome) with an isolated `--user-data-dir` (no `webdriver` / automation flags), so OAuth/Google logins work normally.

### Proxy routing & IP deduplication

Copy `.env.example` to `.env` and set `VEIL_PROXY_MODE`:

- `direct` — no proxy (default)
- `gateway` — rotating residential/ISP proxy template using `{session_id}`
- `pool` — comma-separated list of HTTP/SOCKS5 endpoints with TCP health checks, round-robin rotation, and bad-node cooldowns
- `warp` — local Cloudflare WARP proxy (`127.0.0.1:40000`)
- `tor` — local Tor SOCKS5 (`9050` or Tor Browser `9150`) with `SIGNAL NEWNYM`

Common `.env` recipes:

```dotenv
# Option 1: Free local Cloudflare WARP proxy (run `warp-cli mode proxy && warp-cli connect` first)
VEIL_PROXY_MODE=warp
VEIL_WARP_PORT=40000

# Option 2: Rotating residential/ISP gateway (each fresh session gets a unique {session_id})
VEIL_PROXY_MODE=gateway
VEIL_PROXY_GATEWAY=http://user-session-{session_id}:pass@proxy.example.com:8000

# Option 3: Multi-endpoint pool with automatic rotation and failover
VEIL_PROXY_MODE=pool
VEIL_PROXY_POOL=socks5h://203.0.113.10:1080,socks5h://198.51.100.20:1080
```

Verify direct vs. exit IP isolation before launching:

```bash
veilbrowser proxy check --json
```

Example output (RFC 5737 documentation IPs):

```json
{
  "mode": "gateway",
  "ok": true,
  "endpoint": "http://***:***@proxy.example.com:8000",
  "direct_ip": { "ip": "192.0.2.5", "country": "TW", "city": "Taipei", "latency_ms": 48.2 },
  "exit_ip": { "ip": "203.0.113.42", "country": "JP", "city": "Tokyo", "timezone": "Asia/Tokyo", "latency_ms": 132.5 },
  "ip_changed": true,
  "recently_used": false,
  "history_count": 3
}
```

When using a metered proxy, pass `--proxy-saver` to drop images/media while keeping JS, CSS, and fonts intact.

> **Proxy probing & strict mode**: When `proxy.dedup_recent_ips` is enabled (default for non-direct modes), VeilBrowser probes the proxy exit IP via `https://ipwho.is/` (fallback `https://api.ipify.org?format=json`) over the configured proxy. Set `dedup_recent_ips: false` to disable third-party IP probes altogether, or set `strict_ip_dedup: true` to fail closed if probing fails or all retries return a recently used IP.

### Python SDK

```python
import asyncio
from veilbrowser import VeilBrowserClient

async def main():
    async with VeilBrowserClient.from_yaml("config/default.yaml") as client:
        async with client.new_fresh_session() as session:
            snap = await session.goto("https://news.ycombinator.com")
            print(snap.to_prompt_text())
            print(f"Compression: {snap.compression_ratio * 100:.1f}%")

asyncio.run(main())
```

### MCP server

Start the stdio JSON-RPC 2.0 server:

```bash
veilbrowser mcp --max-sessions 5 --idle-timeout 300
```

See [docs/mcp.md](docs/mcp.md) for client configuration examples (Claude Desktop, Cursor, generic stdio clients) and the 10 exposed tools (including `diff=true` incremental snapshots, `list_tabs`/`tab_index`, native `<select>` via `select=true`, isolated downloads, secure file upload, on-demand JPEG screenshot fallback, `wait_for_response_url`, background JSON API capture, HTTP 429 rate-limit banners, and `veil_handoff_human` for interactive human handoff).

## Snapshot compression benchmark

Measured with generic heuristics (no site-specific rules) across 4 distinct layouts: `<article>` / `<main>` priority extraction with safe `<body>` fallback for legacy table layouts, plus same-page `diff=true` re-observation:

| Site archetype | Extracted container | Raw HTML | Full snapshot (saved) | Same-page `diff=true` |
| :--- | :--- | ---: | ---: | ---: |
| Legacy table forum (Hacker News) | `body` (fallback) | 32,453 chars | 7,599 chars (**76.6%**) | 118 chars (`NO_CHANGE`) |
| Encyclopedia (Wikipedia) | `main` | 861,008 chars | 8,972 chars (**99.0%**) | 153 chars (`NO_CHANGE`) |
| Package index (PyPI) | `main` | 384,571 chars | 6,330 chars (**98.4%**) | 130 chars (`NO_CHANGE`) |
| Modern SPA repo (GitHub) | `article` | 309,881 chars | 9,141 chars (**97.0%**) | 312 chars (`NO_CHANGE`) |

## Project layout

```text
src/veilbrowser/
  config/       # Pydantic v2 models + .env placeholder loader
  core/         # Typed exceptions + EphemeralSession lifecycle
  engines/      # BrowserEngineAdapter (Camoufox + Playwright fallback)
  privacy/      # Tracker matcher, bandwidth saver, consistent host-aligned profiles
  proxy/        # ProxyManager (direct/pool/tor/warp/gateway) + SHA-256 IP dedup
  semantic/     # Native ARIA snapshot parser (@e1 refs, zero DOM injection)
  diagnostics/  # Network/console/HTTP-200 business error feedback collector
  profiles/     # Persistent profile storage + native browser launcher
  mcp/          # Stdio JSON-RPC 2.0 server + idle-reaping session pool
  ui/           # Offline startpage renderer
```

## Limitations & tradeoffs

- **Cold start latency**: each fresh Camoufox session takes ~5–7s and ~300 MB RAM because it launches an isolated browser instance rather than reusing shared state. If you need 100+ concurrent scrapers on unprotected pages, use a lightweight headless engine instead.
- **No CAPTCHA solving**: VeilBrowser does not bypass CAPTCHAs or proof-of-work challenges. When a site prompts for human verification, automation should stop and hand off to a user.
- **Canvas-only UIs**: semantic compression relies on the browser's accessibility tree. Sites that render buttons exclusively inside `<canvas>` with no ARIA roles will not appear in `@e1` snapshots.
- **IP reputation still matters**: clean browser isolation alone will not prevent rate-limiting or IP-velocity checks if the same IP hits the same endpoint repeatedly.
- **Browser ephemerality vs. local logs**: each ephemeral session deletes its temporary browser profile (cookies, cache, storage) on exit, but optional diagnostic snapshots (`logs/feedback_*.json`) and hashed IP history (`logs/ip_history.json`) are stored locally unless disabled (`--no-feedback-log`, `dedup_recent_ips: false`). See [docs/security.md](docs/security.md) for details.

## Development

```bash
# Fast offline unit + MCP protocol tests
pytest tests/test_unit_modules.py tests/test_mcp_server.py -k "not subprocess" -v

# Full end-to-end suite (requires downloaded Firefox / Camoufox binaries)
pytest -v
```

## License

MIT. Note that optional third-party browser cores (such as Camoufox, MPL-2.0) retain their own licenses and are isolated behind `engines/`. See [docs/security.md](docs/security.md).
