# Architecture

VeilBrowser separates browser control into narrow layers so the underlying browser core, proxy provider, and agent transport can be swapped independently.

```text
CLI / Python SDK / MCP Server
 ├── ProxyManager         (direct | pool | tor | warp | gateway + SHA-256 IP dedup)
 ├── PrivacyInterceptor   (domain rule matcher + bandwidth saver + traffic stats)
 ├── BrowserEngineAdapter (Camoufox primary, Playwright Firefox/Chromium fallback)
 ├── SemanticSnapshotter  (Playwright aria_snapshot -> @e1 refs, zero DOM writes)
 └── FeedbackCollector    (4xx/5xx, HTTP 200 business JSON errors, console/request errors)
```

## Design notes

- **Balanced vs. strict privacy modes**: In `balanced` mode, Camoufox launches a fresh temporary non-private profile directory (`persistent_context=True`, `enable_cache=True`) and deletes the directory on session close. This avoids Firefox Private Browsing artifacts while still leaving zero state across sessions. `strict` mode disables WebRTC, Service Workers, and prefetching.
- **Zero DOM pollution**: `@e1` refs are resolved at action time using `page.get_by_role(role, name=name, exact=True).nth(occurrence)`. No `data-*` attributes or overlays are written to the page.
- **Native launcher for personal workspaces**: Named persistent profiles (`--profile daily`) launch the locally installed Chrome/Firefox/Edge binary directly with an isolated `--user-data-dir` and no automation flags, keeping personal logins separate from automation runs.
