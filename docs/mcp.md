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
| `veil_new_session` | Launch a fresh isolated session (applies configured proxy + IP dedup) |
| `veil_goto` | Navigate to a URL and return the compressed `@e1` semantic snapshot (with `[ALERT: RATE_LIMITED]` banner if HTTP 429 occurred) |
| `veil_observe` | Re-capture the active tab snapshot; supports `diff: true` (`NO_CHANGE` / incremental diff), `list_tabs: true`, and `tab_index` switching |
| `veil_click` | Click a ref (e.g. `@e2`), auto-following `target="_blank"` new tabs; supports `observe_after: true` and `diff: true` |
| `veil_fill` | Fill a text input by ref, or pass `select: true` to pick an option on a native `<select>` dropdown |
| `veil_press_or_scroll` | Press a key, scroll `up`/`down`, go `back`, `wait_for_text`, or `wait_for_response_url` |
| `veil_get_feedback` | Inspect HTTP 4xx/5xx, HTTP 429 rate-limit hits, HTTP 200 JSON business errors, console errors, and optional `include_json` / `json_filter` background JSON responses |
| `veil_close_session` | Destroy the session and return honest fail-closed cleanup status (`closed`, `cleanup_failed`, `context_close_failed`, `remaining_temp_dir`) |
| `veil_proxy_check` | Compare direct vs. proxy exit IP and latency |

## Session pool guardrails

- Concurrent sessions are capped by `--max-sessions` (default `5`).
- Idle sessions are automatically reaped after `--idle-timeout` seconds (default `300`) and all remaining sessions are closed on `EOF` or `SIGINT`.
