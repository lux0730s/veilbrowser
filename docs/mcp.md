# MCP Server

VeilBrowser ships a zero-dependency stdio JSON-RPC 2.0 MCP server (`veilbrowser mcp`). All diagnostic logging goes to `stderr`; `stdout` carries only newline-delimited JSON-RPC messages.

## Client configuration

Example for Claude Desktop, Cursor, or any stdio MCP client:

```json
{
  "mcpServers": {
    "veilbrowser": {
      "command": "/path/to/veilbrowser/.venv/bin/python",
      "args": [
        "-m",
        "veilbrowser.cli",
        "--config",
        "/path/to/veilbrowser/config/default.yaml",
        "mcp",
        "--max-sessions",
        "5",
        "--idle-timeout",
        "300"
      ],
      "env": {
        "PYTHONUTF8": "1"
      }
    }
  }
}
```

On Windows, point `command` to `.venv\Scripts\python.exe`.

## Exposed tools

| Tool | Purpose |
| :--- | :--- |
| `veil_new_session` | Launch a fresh isolated session (applies configured proxy + IP dedup; optional `allow_downloads: true` saves files inside the session's ephemeral `temp_dir/downloads/`) |
| `veil_goto` | Navigate to a URL and return the compressed `@e1` semantic snapshot (with `[ALERT: RATE_LIMITED]` banner if HTTP 429 occurred) |
| `veil_observe` | Re-capture the active tab snapshot; supports `diff: true` (`NO_CHANGE` / incremental diff), `list_tabs: true`, `tab_index`, and on-demand visual fallback (`screenshot: true`, optional `screenshot_as_image: true`) |
| `veil_click` | Click a ref (e.g. `@e2`), auto-following `target="_blank"` new tabs and reporting newly completed isolated downloads; supports `observe_after: true` and `diff: true` |
| `veil_fill` | Fill a text input by ref, pick a native `<select>` option (`select: true`), or upload a file via `file_path` (blocks `.env`/`.pem`/`.key`/`id_rsa` secrets) |
| `veil_press_or_scroll` | Press a key, scroll `up`/`down`, go `back`, `wait_for_text`, or `wait_for_response_url` |
| `veil_get_feedback` | Inspect HTTP 4xx/5xx, HTTP 429 rate-limit hits, HTTP 200 JSON business errors, console errors, plus optional `include_json` / `json_filter` and `include_downloads` |
| `veil_handoff_human` | Suspend automation on a visible (`headless: false`) session so a human can complete login, 2FA, CAPTCHA, or checkout, resuming automatically once `wait_for_url_contains` or `wait_for_text` is met (protected from idle reaping while waiting) |
| `veil_close_session` | Destroy the session and return honest fail-closed cleanup status (`closed`, `cleanup_failed`, `context_close_failed`, `remaining_temp_dir`) |
| `veil_proxy_check` | Compare direct vs. proxy exit IP and latency |

## Session pool guardrails

- Concurrent sessions are capped by `--max-sessions` (default `5`).
- Idle sessions are automatically reaped after `--idle-timeout` seconds (default `300`) and all remaining sessions are closed on `EOF` or `SIGINT`.
