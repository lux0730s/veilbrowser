# Security & Dependency Notes

## Dependency isolation

| Component | Role | License | Isolation boundary |
| :--- | :--- | :--- | :--- |
| Playwright (Python) | Standard browser engine & ARIA snapshot API | Apache-2.0 | Wrapped in `engines/playwright_engine.py` |
| Camoufox (optional) | C++-level Firefox fingerprint engine | MPL-2.0 / MIT wrapper | Lazy-imported in `engines/camoufox_engine.py`; built-in uBlock addon excluded in favor of explicit interceptor rules; supports fallback to standard Firefox |
| Pydantic / PyYAML / httpx[socks] | Config validation, YAML parsing (`safe_load`), HTTP & SOCKS5 proxy probing | MIT / BSD | Core dependencies pinned to major ranges (`camoufox[geoip]>=0.4.0,<1.0`) |
| Tracker domain list | Static hostname blocklist | Plain text data | Loaded as data only; no third-party code execution |

## Deliberate exclusions

- **Public scraped free proxy lists**: Excluded by design due to MITM interception risk and poor IP reputation.
- **DOM injection overlays**: Avoided to prevent mutating target pages or leaving automation traces.

## Data handling & threat-model boundaries

- **Ephemeral session storage vs. local logs**: Ephemeral browser sessions run in isolated temporary directories that are deleted on exit (and also cleaned up if browser startup fails mid-way). If deletion is blocked by OS file locks, `EphemeralHandle.close()` marks `cleanup_failed=True` and leaves `closed=False` so callers can detect and retry cleanup. Local diagnostic snapshots (`logs/feedback_*.json`) and IP dedup state (`logs/ip_history.json`) are separate from browser storage and can be turned off via `--no-feedback-log` and `proxy.dedup_recent_ips: false`.
- **External IP probe disclosure**: `veilbrowser proxy check` and `proxy.dedup_recent_ips: true` query `https://ipwho.is/` (with `https://api.ipify.org?format=json` as fallback) routed through the configured proxy to verify exit IP uniqueness. If your threat model forbids contacting third-party IP echo services, set `proxy.dedup_recent_ips: false`. If you require strict fail-closed dedup (refusing to launch when a probe fails or repeats a recent IP), set `proxy.strict_ip_dedup: true`.
- **Credential and secret masking**: Proxy credentials in logs and error messages are masked (`ProxyEndpoint.masked_url()`). Diagnostic feedback reports mask common secret query parameters (`token`, `key`, `password`, `auth`, `secret`, `cookie`) and rotate old files (keeping the latest 10 by default); custom non-standard secret parameter names are not heuristically guessed, so disable feedback logging when handling sensitive URLs.
- **Hashed IP history**: `logs/ip_history.json` stores truncated SHA-256 hashes (24 hex chars) with timestamps rather than plaintext IP addresses.
