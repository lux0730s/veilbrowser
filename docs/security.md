# Security & Dependency Notes

## Dependency isolation

| Component | Role | License | Isolation boundary |
| :--- | :--- | :--- | :--- |
| Playwright (Python) | Standard browser engine & ARIA snapshot API | Apache-2.0 | Wrapped in `engines/playwright_engine.py` |
| Camoufox (optional) | C++-level Firefox fingerprint engine | MPL-2.0 / MIT wrapper | Lazy-imported in `engines/camoufox_engine.py`; built-in uBlock addon excluded in favor of explicit interceptor rules; supports fallback to standard Firefox |
| Pydantic / PyYAML / httpx | Config validation, YAML parsing (`safe_load`), proxy probing | MIT / BSD | Core dependencies pinned to major ranges |
| Tracker domain list | Static hostname blocklist | Plain text data | Loaded as data only; no third-party code execution |

## Deliberate exclusions

- **Public scraped free proxy lists**: Excluded by design due to MITM interception risk and poor IP reputation.
- **DOM injection overlays**: Avoided to prevent mutating target pages or leaving automation traces.

## Data handling

- Proxy credentials in logs and error messages are masked (`ProxyEndpoint.masked_url()`).
- Diagnostic feedback reports mask common secret query parameters (`token`, `key`, `password`, `auth`, `secret`, `cookie`) and rotate old files (keeping the latest 10 by default).
- IP deduplication (`logs/ip_history.json`) stores truncated SHA-256 hashes rather than plaintext IP addresses.
