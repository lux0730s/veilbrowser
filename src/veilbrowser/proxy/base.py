"""Proxy 端點模型、安全遮罩與健康狀態定義。"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, Optional
from urllib.parse import urlparse, urlunparse

from veilbrowser.core.exceptions import SecurityViolationError

ALLOWED_PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})


@dataclass
class ProxyEndpoint:
    """標準化 Proxy 出口描述（支援安全遮罩與強制遠端 DNS 解析）。"""

    raw_url: str
    scheme: str = field(init=False)
    host: str = field(init=False)
    port: int = field(init=False)
    username: Optional[str] = field(init=False, default=None)
    password: Optional[str] = field(init=False, default=None)
    source: str = "pool"

    def __post_init__(self) -> None:
        parsed = urlparse(self.raw_url.strip())
        scheme = (parsed.scheme or "").lower()
        if scheme not in ALLOWED_PROXY_SCHEMES:
            raise SecurityViolationError(
                f"不支援或不安全的 Proxy 協定：{scheme!r}",
                module="proxy.base",
                stage="parse",
                context={"allowed": sorted(ALLOWED_PROXY_SCHEMES)},
            )
        if not parsed.hostname or parsed.port is None:
            raise SecurityViolationError(
                "Proxy URL 必須包含有效主機名稱與連接埠",
                module="proxy.base",
                stage="parse",
            )
        self.scheme = scheme
        self.host = parsed.hostname
        self.port = int(parsed.port)
        self.username = parsed.username
        self.password = parsed.password

    def effective_scheme(self, enforce_remote_dns: bool = True) -> str:
        """若啟用防 DNS 洩漏，將 socks5 升級為 socks5h。"""
        if enforce_remote_dns and self.scheme == "socks5":
            return "socks5h"
        return self.scheme

    def masked_url(self) -> str:
        """供日誌與錯誤訊息使用，絕不洩漏帳號與密碼。"""
        auth_hint = "***:***@" if self.username else ""
        return f"{self.scheme}://{auth_hint}{self.host}:{self.port}"

    def to_playwright_proxy(self, enforce_remote_dns: bool = True) -> Dict[str, str]:
        """轉換為 Playwright BrowserContext 接受的 proxy 設定字典。

        Playwright 原生要求 `server` 使用 `http://`, `https://` 或 `socks5://`
        （Firefox/Chromium 在 SOCKS5 代理下可透過瀏覽器偏好設定強制遠端 DNS）。
        """
        pw_scheme = "socks5" if self.scheme == "socks5h" else self.scheme
        server = f"{pw_scheme}://{self.host}:{self.port}"
        result: Dict[str, str] = {"server": server}
        if self.username is not None:
            result["username"] = self.username
        if self.password is not None:
            result["password"] = self.password
        return result

    def to_httpx_url(self, enforce_remote_dns: bool = True) -> str:
        """轉換為供 httpx 健檢使用的完整代理字串。"""
        scheme = self.effective_scheme(enforce_remote_dns=enforce_remote_dns)
        netloc = f"{self.host}:{self.port}"
        if self.username is not None:
            creds = self.username if self.password is None else f"{self.username}:{self.password}"
            netloc = f"{creds}@{netloc}"
        return urlunparse((scheme, netloc, "", "", "", ""))


@dataclass
class ProxyHealth:
    """紀錄單一 Proxy 節點的健康狀態與冷卻時間。"""

    consecutive_failures: int = 0
    last_latency_ms: Optional[float] = None
    cooldown_until: float = 0.0

    def is_in_cooldown(self, now: Optional[float] = None) -> bool:
        current = time.monotonic() if now is None else now
        return current < self.cooldown_until

    def record_success(self, latency_ms: float) -> None:
        self.consecutive_failures = 0
        self.last_latency_ms = latency_ms
        self.cooldown_until = 0.0

    def record_failure(self, cooldown_sec: float) -> None:
        self.consecutive_failures += 1
        # 指數退避上限為 5 倍冷卻時間，避免壞節點反覆拖慢啟動
        multiplier = min(self.consecutive_failures, 5)
        self.cooldown_until = time.monotonic() + (cooldown_sec * multiplier)
