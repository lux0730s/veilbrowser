"""EphemeralSession：管理單次無痕訪客會話的生命週期、導覽超時、觀測與強制清理。"""

from __future__ import annotations

import asyncio
import logging
import secrets
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, Optional
from urllib.parse import urlparse

from veilbrowser.config.models import VeilConfig
from veilbrowser.core.exceptions import (
    NavigationTimeoutError,
    SecurityViolationError,
)
from veilbrowser.diagnostics.collector import FeedbackCollector
from veilbrowser.semantic.models import ActionResult, PageSnapshot

if TYPE_CHECKING:
    from veilbrowser.engines.base import EphemeralHandle

logger = logging.getLogger(__name__)

ALLOWED_NAVIGATION_SCHEMES = frozenset({"http", "https", "about"})


class EphemeralSession:
    """單一全新訪客會話：支援 async with 語法，離開作用域即強制銷毀所有痕跡。"""

    def __init__(
        self,
        *,
        handle: EphemeralHandle,
        config: VeilConfig,
        snapshotter: Any,
        action_executor: Any,
    ) -> None:
        self._handle = handle
        self._config = config
        self._snapshotter = snapshotter
        self._action_executor = action_executor
        self._last_snapshot: Optional[PageSnapshot] = None
        self._feedback = FeedbackCollector(
            session_id=handle.session_id,
            backend=handle.backend_used.value,
            is_self_blocked=handle.interceptor.was_blocked_by_us,
        )
        if handle.context is not None:
            self._feedback.attach_to_context(handle.context)

    @property
    def session_id(self) -> str:
        return self._handle.session_id

    @property
    def backend_used(self) -> str:
        return self._handle.backend_used.value

    @property
    def profile(self) -> Any:
        return self._handle.profile

    @property
    def proxy(self) -> Any:
        return self._handle.proxy

    @property
    def exit_ip_info(self) -> Any:
        """若經由代理且完成出口探測，回傳本次 ExitIpInfo。"""
        return self._handle.exit_ip_info

    @property
    def page(self) -> Any:
        """提供給進階測試或自檢腳本的底層 Page 參考。"""
        return self._handle.page

    @property
    def last_snapshot(self) -> Optional[PageSnapshot]:
        return self._last_snapshot

    @property
    def traffic_stats(self) -> Dict[str, Any]:
        return self._handle.interceptor.stats.to_dict()

    @property
    def closed(self) -> bool:
        return self._handle.closed

    @property
    def cleanup_failed(self) -> bool:
        """暫存目錄是否因檔案鎖等原因刪除失敗。"""
        return self._handle.cleanup_failed

    @property
    def context_close_failed(self) -> bool:
        """瀏覽器上下文或背景行程關閉是否回報失敗。"""
        return self._handle.context_close_failed

    @property
    def cleanup_ok(self) -> bool:
        """會話是否已徹底關閉且暫存資源已全數清空。"""
        return (
            self._handle.closed
            and not self._handle.cleanup_failed
            and not self._handle.context_close_failed
        )

    @property
    def temp_dir(self) -> Any:
        """回傳此會話使用的獨立暫存目錄路徑（關閉後會被自動刪除；持久空間為 None）。"""
        return self._handle.temp_dir

    @property
    def profile_name(self) -> Optional[str]:
        """若為具名持久空間回傳空間名稱；一次性訪客回傳 None。"""
        return self._handle.profile_name

    @property
    def feedback(self) -> FeedbackCollector:
        """取得此會話的網站錯誤與反饋收集器。"""
        return self._feedback

    def set_live_feedback(self, enabled: bool = True) -> None:
        """開啟或關閉終端機即時反饋輸出。"""
        self._feedback.set_live_print(enabled)

    def _get_active_page(self) -> Any:
        """取得目前最新且尚未關閉的分頁（支援使用者多開分頁場景）。"""
        context = self._handle.context
        if context is not None:
            for p in reversed(list(context.pages)):
                try:
                    if not p.is_closed():
                        return p
                except Exception:  # noqa: BLE001
                    continue
        return self._handle.page

    async def record_feedback(self, note: str = "") -> Dict[str, Any]:
        """主動回報當下遇到的問題（如網站跳出「發生錯誤」），即時封存現場畫面與最近 API 軌跡。"""
        active_page = self._get_active_page()
        return await self._feedback.capture_manual_feedback(active_page, note=note)

    async def get_feedback_report(self) -> Dict[str, Any]:
        """彙整目前會話收到的所有網站反饋與攔截紀錄（同時供人工與 AI Agent 讀取）。"""
        await self._feedback.flush()
        return self._feedback.build_report(
            traffic_stats=self.traffic_stats,
            blocked_samples=self._handle.interceptor.stats.blocked_samples,
            profile_summary={
                "viewport": f"{self.profile.viewport_width}x{self.profile.viewport_height}",
                "locale": self.profile.locale,
                "timezone": self.profile.timezone_id,
            },
        )

    async def save_feedback_report(self, output_dir: str | Path = "logs") -> Path:
        """將本會話反饋報告寫入本機目錄（同時更新 feedback_latest.json）。"""
        await self._feedback.flush()
        return self._feedback.save_report(
            output_dir,
            traffic_stats=self.traffic_stats,
            blocked_samples=self._handle.interceptor.stats.blocked_samples,
            profile_summary={
                "viewport": f"{self.profile.viewport_width}x{self.profile.viewport_height}",
                "locale": self.profile.locale,
                "timezone": self.profile.timezone_id,
            },
        )

    async def __aenter__(self) -> "EphemeralSession":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.close()

    async def goto(
        self,
        url: str,
        *,
        wait_until: str = "domcontentloaded",
        timeout_ms: Optional[int] = None,
    ) -> PageSnapshot:
        """安全導覽至目標網址，並立即回傳低 Token 語意快照。"""
        parsed = urlparse(url.strip())
        scheme = (parsed.scheme or "").lower()
        if scheme not in ALLOWED_NAVIGATION_SCHEMES:
            raise SecurityViolationError(
                f"拒絕導覽不安全的網址協定：{scheme!r}",
                module="core.session",
                stage="goto",
                context={"allowed": sorted(ALLOWED_NAVIGATION_SCHEMES)},
            )

        effective_timeout = timeout_ms or self._config.engine.navigation_timeout_ms
        try:
            await self._handle.page.goto(
                url,
                wait_until=wait_until,
                timeout=effective_timeout,
            )
        except Exception as exc:
            if "timeout" in str(exc).lower():
                raise NavigationTimeoutError(
                    f"網頁載入逾時（{effective_timeout}ms）",
                    module="core.session",
                    stage="goto",
                    context={"url": url, "session_id": self.session_id},
                    cause=exc,
                ) from exc
            raise

        return await self.observe()

    async def observe(self) -> PageSnapshot:
        """擷取目前頁面的低 Token 語意快照（零 DOM 污染優先）。"""
        snapshot = await self._snapshotter.capture(self._handle.page)
        self._last_snapshot = snapshot
        return snapshot

    async def click(self, ref: str) -> ActionResult:
        """點擊語意編號對應元素（如 '@e1'）。"""
        snapshot = await self._ensure_snapshot()
        return await self._action_executor.click(
            self._handle.page,
            snapshot,
            ref,
            timeout_ms=self._config.engine.action_timeout_ms,
        )

    async def fill(self, ref: str, text: str) -> ActionResult:
        """於語意編號對應輸入框填入文字（如 '@e2'）。"""
        snapshot = await self._ensure_snapshot()
        return await self._action_executor.fill(
            self._handle.page,
            snapshot,
            ref,
            text,
            timeout_ms=self._config.engine.action_timeout_ms,
        )

    async def press(self, key: str) -> ActionResult:
        """送出鍵盤按鍵（例如 'Enter', 'Escape'）。"""
        return await self._action_executor.press(self._handle.page, key)

    async def scroll(self, direction: str = "down", pixels: int = 600) -> ActionResult:
        """捲動頁面視窗。"""
        return await self._action_executor.scroll(
            self._handle.page, direction=direction, pixels=pixels
        )

    async def go_back(self, *, timeout_ms: Optional[int] = None) -> PageSnapshot:
        """返回瀏覽器上一頁，並立即回傳最新語意快照。"""
        effective_timeout = timeout_ms or self._config.engine.navigation_timeout_ms
        try:
            await self._handle.page.go_back(
                wait_until="domcontentloaded",
                timeout=effective_timeout,
            )
        except Exception as exc:
            if "timeout" in str(exc).lower():
                raise NavigationTimeoutError(
                    f"返回上一頁逾時（{effective_timeout}ms）",
                    module="core.session",
                    stage="go_back",
                    context={"session_id": self.session_id},
                    cause=exc,
                ) from exc
            raise
        return await self.observe()

    async def wait_for_text(
        self,
        text: str,
        *,
        timeout_ms: Optional[int] = None,
    ) -> ActionResult:
        """等待頁面上出現指定可見文字（適用慢載入 SPA）。"""
        effective_timeout = timeout_ms or self._config.engine.action_timeout_ms
        try:
            await self._handle.page.get_by_text(text).first.wait_for(
                state="visible",
                timeout=effective_timeout,
            )
        except Exception as exc:
            if "timeout" in str(exc).lower():
                raise NavigationTimeoutError(
                    f"等待文字出現逾時（{effective_timeout}ms）：{text!r}",
                    module="core.session",
                    stage="wait_for_text",
                    context={"session_id": self.session_id, "text": text[:60]},
                    cause=exc,
                ) from exc
            raise
        return ActionResult(
            ok=True,
            action="wait_for_text",
            url=self._handle.page.url,
            message=f"目標文字已出現：{text[:60]}",
        )

    async def inspect_storage_state(self) -> Dict[str, Any]:
        """檢查目前頁面是否留有任何 Cookie / LocalStorage / SessionStorage（供驗收自檢用）。"""
        cookies = await self._handle.context.cookies()
        storage = await self._handle.page.evaluate(
            """() => {
                const safeKeys = (store) => {
                    try { return Object.keys(store); } catch (e) { return []; }
                };
                return {
                    localStorageKeys: safeKeys(window.localStorage),
                    sessionStorageKeys: safeKeys(window.sessionStorage),
                };
            }"""
        )
        return {
            "cookie_count": len(cookies),
            "cookie_names": [c.get("name", "") for c in cookies],
            "local_storage_keys": storage.get("localStorageKeys", []),
            "session_storage_keys": storage.get("sessionStorageKeys", []),
        }

    async def close(self) -> bool:
        """銷毀會話並徹底清除所有暫存痕跡（冪等）；回傳是否完整清理成功。"""
        return await self._handle.close()

    async def load_html(self, html: str) -> None:
        """直接將離線 HTML 載入目前頁面（零外部連線）。"""
        await self._handle.page.set_content(html, wait_until="domcontentloaded")

    async def wait_until_closed(self) -> None:
        """阻塞等待使用者手動關閉所有瀏覽器視窗／分頁。"""
        done = asyncio.Event()
        context = self._handle.context

        def _mark_done(*_args: Any) -> None:
            done.set()

        def _on_page_close(*_args: Any) -> None:
            try:
                if len(context.pages) == 0:
                    done.set()
            except Exception:  # noqa: BLE001
                done.set()

        def _attach_page(page_obj: Any) -> None:
            page_obj.on("close", _on_page_close)

        context.on("close", _mark_done)
        context.on("page", _attach_page)
        for existing_page in list(context.pages):
            _attach_page(existing_page)

        if len(context.pages) == 0:
            return
        await done.wait()

    async def _ensure_snapshot(self) -> PageSnapshot:
        if self._last_snapshot is None:
            return await self.observe()
        return self._last_snapshot

    @staticmethod
    def new_session_id() -> str:
        return f"sess_{secrets.token_hex(6)}"
