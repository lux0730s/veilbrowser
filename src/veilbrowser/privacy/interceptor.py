"""網路層追蹤器攔截與 Agent 省流過濾器。"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import FrozenSet, Iterable, List, Optional, Tuple
from urllib.parse import urlparse

from veilbrowser.config.models import PrivacyConfig

logger = logging.getLogger(__name__)


class TrackerRuleMatcher:
    """純資料網域規則比對器（零第三方執行期依賴）。

    支援：
    - 網域與子網域精準比對（如 `doubleclick.net` 同時匹配 `stats.g.doubleclick.net`）
    - 路徑前綴比對（如 `facebook.com/tr`）
    """

    def __init__(self, rules: Iterable[str]) -> None:
        domains = set()
        host_paths: List[Tuple[str, str]] = []
        for raw in rules:
            line = raw.strip().lower()
            if not line or line.startswith("#"):
                continue
            if "/" in line:
                host_part, path_part = line.split("/", 1)
                domains_host = host_part.strip()
                if domains_host:
                    host_paths.append((domains_host, "/" + path_part.lstrip("/")))
            else:
                domains.add(line)
        self._domains: FrozenSet[str] = frozenset(domains)
        self._host_paths: Tuple[Tuple[str, str], ...] = tuple(host_paths)

    @classmethod
    def from_file(cls, path: str | Path) -> "TrackerRuleMatcher":
        file_path = Path(path)
        if not file_path.exists():
            logger.warning("追蹤器規則檔不存在，將以空規則啟動：%s", file_path)
            return cls([])
        lines = file_path.read_text(encoding="utf-8").splitlines()
        return cls(lines)

    @property
    def rule_count(self) -> int:
        return len(self._domains) + len(self._host_paths)

    def is_tracker(self, url: str) -> bool:
        """判斷請求 URL 是否命中追蹤器規則。"""
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            return False

        # 由完整網域往父網域比對，O(標籤段數) 高效率檢查
        parts = host.split(".")
        for idx in range(len(parts) - 1):
            candidate = ".".join(parts[idx:])
            if candidate in self._domains:
                return True

        path = (parsed.path or "").lower()
        for rule_host, rule_path in self._host_paths:
            if (host == rule_host or host.endswith("." + rule_host)) and path.startswith(
                rule_path
            ):
                return True

        return False


@dataclass
class TrafficStats:
    """單一 Session 的網路請求攔截與流量統計。"""

    total_requests: int = 0
    allowed_requests: int = 0
    blocked_trackers: int = 0
    blocked_bandwidth_saver: int = 0
    blocked_samples: List[str] = field(default_factory=list)

    @property
    def blocked_total(self) -> int:
        return self.blocked_trackers + self.blocked_bandwidth_saver

    @property
    def reduction_ratio(self) -> float:
        if self.total_requests == 0:
            return 0.0
        return round(self.blocked_total / self.total_requests, 4)

    def record_blocked(self, reason: str, url: str) -> None:
        self.total_requests += 1
        if reason == "tracker":
            self.blocked_trackers += 1
        else:
            self.blocked_bandwidth_saver += 1
        if len(self.blocked_samples) < 25:
            self.blocked_samples.append(f"[{reason}] {url[:140]}")

    def record_allowed(self) -> None:
        self.total_requests += 1
        self.allowed_requests += 1

    def to_dict(self) -> dict:
        return {
            "total_requests": self.total_requests,
            "allowed_requests": self.allowed_requests,
            "blocked_trackers": self.blocked_trackers,
            "blocked_bandwidth_saver": self.blocked_bandwidth_saver,
            "blocked_total": self.blocked_total,
            "reduction_ratio": self.reduction_ratio,
        }


class PrivacyInterceptor:
    """決定每個網路請求要放行或攔截（同時服務隱私防追蹤與 Agent 省流）。"""

    def __init__(
        self,
        config: PrivacyConfig,
        *,
        matcher: Optional[TrackerRuleMatcher] = None,
    ) -> None:
        self._config = config
        if matcher is not None:
            self._matcher = matcher
        elif config.block_trackers and config.tracker_rules_path:
            self._matcher = TrackerRuleMatcher.from_file(config.tracker_rules_path)
        else:
            self._matcher = TrackerRuleMatcher([])
        self._blocked_types = frozenset(config.blocked_resource_types)
        self._allowlist = frozenset(config.allowlist_domains)
        self._log_blocked = config.log_blocked
        self._blocked_urls: set[str] = set()
        self.stats = TrafficStats()

    def was_blocked_by_us(self, raw_url: str) -> bool:
        """檢查該請求是否由本攔截器主動擋下（避免在 Firefox 下被誤計為網站失敗）。"""
        return raw_url in self._blocked_urls

    def _is_allowlisted(self, url: str) -> bool:
        if not self._allowlist:
            return False
        host = (urlparse(url).hostname or "").lower()
        if not host:
            return False
        parts = host.split(".")
        for idx in range(len(parts) - 1):
            if ".".join(parts[idx:]) in self._allowlist:
                return True
        return host in self._allowlist

    @property
    def is_noop(self) -> bool:
        """若追蹤攔截與省流模式皆未啟用，可完全不掛載 route 攔截器。"""
        return (not self._config.block_trackers) and (not self._config.bandwidth_saver)

    def should_block(self, url: str, resource_type: str) -> Tuple[bool, Optional[str]]:
        """評估請求是否應攔截，回傳 (是否攔截, 攔截原因)。"""
        # 永遠放行非網路內建資源（data:, blob:, about:）以免破壞頁面渲染
        scheme = urlparse(url).scheme.lower()
        if scheme not in ("http", "https"):
            return False, None

        if self._is_allowlisted(url):
            return False, None

        if self._config.block_trackers and self._matcher.is_tracker(url):
            return True, "tracker"

        if (
            self._config.bandwidth_saver
            and resource_type.lower() in self._blocked_types
        ):
            return True, f"bandwidth:{resource_type.lower()}"

        return False, None

    async def handle_playwright_route(self, route: object) -> None:
        """掛載於 Playwright context.route('**/*', ...) 的攔截處理器。"""
        request = getattr(route, "request")
        url: str = request.url
        resource_type: str = request.resource_type
        blocked, reason = self.should_block(url, resource_type)
        if blocked and reason is not None:
            self.stats.record_blocked(reason, url)
            if len(self._blocked_urls) < 1000:
                self._blocked_urls.add(url)
            if self._log_blocked:
                print(f"  [已攔截:{reason}] {url[:120]}")
            await getattr(route, "abort")("blockedbyclient")
            return
        self.stats.record_allowed()
        await getattr(route, "continue_")()
