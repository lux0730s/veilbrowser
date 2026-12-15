"""EphemeralSession：管理單次無痕訪客會話的生命週期、導覽超時、觀測與強制清理。"""

from __future__ import annotations

import asyncio
import base64
import logging
import re
import secrets
import sys
import tempfile
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, Dict, List, Optional
from urllib.parse import urlparse

from veilbrowser.config.models import VeilConfig
from veilbrowser.core.exceptions import (
    FatalError,
    NavigationTimeoutError,
    SecurityViolationError,
)
from veilbrowser.diagnostics.collector import (
    FeedbackCollector,
    sanitize_snippet,
    sanitize_url,
)
from veilbrowser.semantic.models import ActionResult, PageSnapshot

if TYPE_CHECKING:
    from veilbrowser.engines.base import EphemeralHandle

logger = logging.getLogger(__name__)

ALLOWED_NAVIGATION_SCHEMES = frozenset({"http", "https", "about"})
_UNSAFE_FILENAME_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]+')


def sanitize_download_filename(suggested: str) -> str:
    """剝離路徑穿越與非法字元，確保下載檔名只能落在 session 隔離暫存資料夾內。"""
    base = Path(str(suggested or "").replace("\\", "/")).name
    cleaned = _UNSAFE_FILENAME_RE.sub("_", base).strip()
    cleaned = re.sub(r"^(?:[._\s]+)", "", cleaned)
    if not cleaned or cleaned in (".", ".."):
        return f"download_{secrets.token_hex(4)}.bin"
    return cleaned[:120]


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
        self._active_page: Any = handle.page
        self._prev_snapshot: Optional[PageSnapshot] = None
        self._last_snapshot: Optional[PageSnapshot] = None
        self._downloads: List[Dict[str, Any]] = []
        self._download_tasks: List[asyncio.Task[Any]] = []
        self._download_waiters: List[asyncio.Future[Dict[str, Any]]] = []
        self._attached_download_pages: set[int] = set()
        self._screenshot_counter: int = 0
        self._in_handoff: bool = False
        self._feedback = FeedbackCollector(
            session_id=handle.session_id,
            backend=handle.backend_used.value,
            is_self_blocked=handle.interceptor.was_blocked_by_us,
        )
        if handle.context is not None:
            self._feedback.attach_to_context(handle.context)
            if hasattr(handle.context, "on"):
                handle.context.on("page", self._on_new_page)
            if self._config.privacy.allow_downloads:
                for p in self._get_open_pages():
                    self._attach_download_listener(p)

    def _attach_download_listener(self, page: Any) -> None:
        if page is None or not hasattr(page, "on"):
            return
        pid = id(page)
        if pid in self._attached_download_pages:
            return
        self._attached_download_pages.add(pid)
        page.on("download", self._on_download)

    def _on_download(self, download: Any) -> None:
        task = asyncio.create_task(self._save_download(download))
        self._download_tasks.append(task)
        task.add_done_callback(
            lambda t: self._download_tasks.remove(t)
            if t in self._download_tasks
            else None
        )

    async def _save_download(self, download: Any) -> None:
        """將瀏覽器下載隔離存至該 session 暫存目錄，超限即刪並通知等待者。"""
        base_root = self._handle.temp_dir or (
            Path(tempfile.gettempdir()) / f"veil_dl_{self.session_id}"
        )
        dl_dir = base_root / "downloads"
        dl_dir.mkdir(parents=True, exist_ok=True)

        safe_name = sanitize_download_filename(
            str(getattr(download, "suggested_filename", "") or "")
        )
        target = dl_dir / safe_name
        if target.exists():
            stem, suf = target.stem, target.suffix
            target = dl_dir / f"{stem}_{secrets.token_hex(3)}{suf}"

        max_bytes = self._config.privacy.max_download_mb * 1024 * 1024
        url = sanitize_url(str(getattr(download, "url", "") or ""))
        try:
            await download.save_as(str(target))
            size = target.stat().st_size if target.exists() else 0
            if size > max_bytes:
                try:
                    target.unlink()
                except OSError:
                    pass
                record: Dict[str, Any] = {
                    "ok": False,
                    "filename": safe_name,
                    "path": None,
                    "bytes": size,
                    "url": url,
                    "error": f"下載檔案超過大小上限（{self._config.privacy.max_download_mb} MB），已安全刪除",
                }
            else:
                record = {
                    "ok": True,
                    "filename": target.name,
                    "path": str(target),
                    "bytes": size,
                    "url": url,
                }
        except Exception as exc:  # noqa: BLE001
            record = {
                "ok": False,
                "filename": safe_name,
                "path": None,
                "bytes": 0,
                "url": url,
                "error": str(exc),
            }

        self._downloads.append(record)
        for fut in list(self._download_waiters):
            if not fut.done():
                fut.set_result(record)
        self._download_waiters.clear()

    def _on_new_page(self, new_page: Any) -> None:
        """當點擊 target=_blank 或彈出新分頁時，自動切換活躍分頁並套用逾時與下載監聽。"""
        self._active_page = new_page
        if self._config.privacy.allow_downloads:
            self._attach_download_listener(new_page)
        try:
            if hasattr(new_page, "set_default_navigation_timeout"):
                new_page.set_default_navigation_timeout(
                    self._config.engine.navigation_timeout_ms
                )
            if hasattr(new_page, "set_default_timeout"):
                new_page.set_default_timeout(self._config.engine.action_timeout_ms)
        except Exception:  # noqa: BLE001
            pass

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
        """提供給進階測試或自檢腳本的目前活躍 Page 參考（自動跟隨新分頁）。"""
        return self._get_active_page()

    @property
    def prev_snapshot(self) -> Optional[PageSnapshot]:
        return self._prev_snapshot

    @property
    def last_snapshot(self) -> Optional[PageSnapshot]:
        return self._last_snapshot

    @property
    def in_handoff(self) -> bool:
        """目前是否正掛起等待真人接手操作（避免 MCP 閒置回收誤殺進行中的接手視窗）。"""
        return self._in_handoff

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

    def _get_open_pages(self) -> List[Any]:
        context = self._handle.context
        if context is None or not hasattr(context, "pages"):
            return [self._active_page] if self._active_page is not None else []
        open_pages: List[Any] = []
        for p in list(context.pages):
            try:
                if not hasattr(p, "is_closed") or not p.is_closed():
                    open_pages.append(p)
            except Exception:  # noqa: BLE001
                continue
        return open_pages

    def _get_active_page(self) -> Any:
        """取得目前活躍且尚未關閉的分頁（自動跟隨新開分頁，若舊分頁已關則切回最新分頁）。"""
        if self._active_page is not None:
            try:
                if not hasattr(self._active_page, "is_closed") or not self._active_page.is_closed():
                    return self._active_page
            except Exception:  # noqa: BLE001
                pass
        open_pages = self._get_open_pages()
        if open_pages:
            self._active_page = open_pages[-1]
            return self._active_page
        return self._handle.page

    def list_tabs(self) -> List[Dict[str, Any]]:
        """列出此會話所有尚未關閉的分頁清單與目前作用中分頁索引。"""
        active = self._get_active_page()
        tabs: List[Dict[str, Any]] = []
        for idx, p in enumerate(self._get_open_pages()):
            tabs.append(
                {
                    "index": idx,
                    "url": getattr(p, "url", ""),
                    "active": p is active,
                }
            )
        return tabs

    async def switch_tab(self, index: int) -> PageSnapshot:
        """切換至指定索引分頁並立即回傳該分頁語意快照。"""
        open_pages = self._get_open_pages()
        if index < 0 or index >= len(open_pages):
            raise ValueError(
                f"分頁索引超出範圍：{index}（目前開啟 {len(open_pages)} 個分頁）"
            )
        target = open_pages[index]
        self._active_page = target
        try:
            if hasattr(target, "bring_to_front"):
                await target.bring_to_front()
        except Exception:  # noqa: BLE001
            pass
        return await self.observe()

    def format_snapshot(self, snapshot: PageSnapshot, *, diff: bool = False) -> str:
        """依 diff 旗標輸出完整語意快照，或相對於前一次快照的極簡 Diff（含 429 限流紅燈）。"""
        body = (
            snapshot.to_diff_prompt_text(self._prev_snapshot)
            if diff
            else snapshot.to_prompt_text()
        )
        banner = self.rate_limit_banner()
        return f"{banner}\n\n{body}" if banner else body

    def rate_limit_banner(self) -> Optional[str]:
        """若本會話曾收到 HTTP 429 限流回應，回傳醒目警告橫幅提醒駕駛降速或換代理。"""
        count = self._feedback.rate_limit_count
        if count <= 0:
            return None
        url = self._feedback.last_rate_limit_url or ""
        suffix = f" ({url[:80]})" if url else ""
        return f"[ALERT: RATE_LIMITED HTTP 429 x{count}{suffix}]"

    async def get_captured_json(
        self,
        *,
        url_contains: Optional[str] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """取得目前頁面背景收到的去敏 JSON API 回應（不額外發送請求）。"""
        await self._feedback.flush()
        return self._feedback.get_captured_json(
            url_contains=url_contains,
            limit=limit,
        )

    async def wait_for_response(
        self,
        url_contains: str,
        *,
        timeout_ms: Optional[int] = None,
    ) -> Dict[str, Any]:
        """等待符合網址關鍵字的背景回應抵達（毫秒級出手，不必死等整頁圖片）。"""
        needle = url_contains.strip().lower()
        effective_timeout = timeout_ms or self._config.engine.navigation_timeout_ms
        active_page = self._get_active_page()
        loop = asyncio.get_running_loop()
        matched: asyncio.Future[Any] = loop.create_future()

        def _on_resp(response: Any) -> None:
            if matched.done():
                return
            try:
                if needle in str(getattr(response, "url", "")).lower():
                    matched.set_result(response)
            except Exception:  # noqa: BLE001
                pass

        active_page.on("response", _on_resp)
        try:
            resp = await asyncio.wait_for(matched, timeout=effective_timeout / 1000.0)
        except asyncio.TimeoutError as exc:
            raise NavigationTimeoutError(
                f"等待目標 API 回應逾時（{effective_timeout}ms）：{url_contains!r}",
                module="core.session",
                stage="wait_for_response",
                context={"session_id": self.session_id, "url_contains": url_contains[:80]},
                cause=exc,
            ) from exc
        finally:
            if hasattr(active_page, "remove_listener"):
                try:
                    active_page.remove_listener("response", _on_resp)
                except Exception:  # noqa: BLE001
                    pass

        excerpt = ""
        try:
            raw_text = await asyncio.wait_for(resp.text(), timeout=2.0)
            excerpt = sanitize_snippet(raw_text, max_chars=2000)
        except Exception:  # noqa: BLE001
            excerpt = ""

        return {
            "ok": True,
            "url": sanitize_url(str(getattr(resp, "url", ""))),
            "status": int(getattr(resp, "status", 0)),
            "body_excerpt": excerpt,
        }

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
        active_page = self._get_active_page()
        try:
            await active_page.goto(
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
        """擷取目前活躍分頁的低 Token 語意快照（零 DOM 污染優先）。"""
        self._prev_snapshot = self._last_snapshot
        snapshot = await self._snapshotter.capture(self._get_active_page())
        self._last_snapshot = snapshot
        return snapshot

    async def click(self, ref: str) -> ActionResult:
        """點擊語意編號對應元素（如 '@e1'）；若觸發 target=_blank 新分頁會自動跟隨切換。"""
        snapshot = await self._ensure_snapshot()
        prev_pages = self._get_open_pages()
        active_page = self._get_active_page()
        context = self._handle.context
        loop = asyncio.get_running_loop()
        popup_fut: asyncio.Future[Any] = loop.create_future()

        def _on_popup(p: Any) -> None:
            if not popup_fut.done():
                popup_fut.set_result(p)

        can_listen = context is not None and hasattr(context, "on")
        if can_listen:
            context.on("page", _on_popup)

        try:
            res = await self._action_executor.click(
                active_page,
                snapshot,
                ref,
                timeout_ms=self._config.engine.action_timeout_ms,
            )
            new_page: Any = None
            if popup_fut.done():
                new_page = popup_fut.result()
            else:
                # 針對連結／按鈕點擊給予極短彈窗同步窗（若有新分頁立即喚醒，無則快速返回）
                try:
                    new_page = await asyncio.wait_for(popup_fut, timeout=0.25)
                except asyncio.TimeoutError:
                    new_page = None
        finally:
            if can_listen and hasattr(context, "remove_listener"):
                try:
                    context.remove_listener("page", _on_popup)
                except Exception:  # noqa: BLE001
                    pass

        if new_page is None:
            curr_pages = self._get_open_pages()
            diff_pages = [p for p in curr_pages if p not in prev_pages]
            if diff_pages:
                new_page = diff_pages[-1]

        if new_page is not None:
            self._active_page = new_page
            try:
                await self._active_page.wait_for_load_state("domcontentloaded", timeout=5000)
            except Exception:  # noqa: BLE001
                pass
            res = ActionResult(
                ok=res.ok,
                action=res.action,
                target_ref=res.target_ref,
                url=getattr(self._active_page, "url", res.url),
                message=f"{res.message}（已自動切換至新分頁）",
            )
        return res

    async def fill(self, ref: str, text: str) -> ActionResult:
        """於語意編號對應輸入框填入文字（如 '@e2'）。"""
        snapshot = await self._ensure_snapshot()
        return await self._action_executor.fill(
            self._get_active_page(),
            snapshot,
            ref,
            text,
            timeout_ms=self._config.engine.action_timeout_ms,
        )

    async def select(self, ref: str, option: str) -> ActionResult:
        """於語意編號對應之原生 <select> 下拉選單選取目標選項（支援顯示文字或 value）。"""
        snapshot = await self._ensure_snapshot()
        return await self._action_executor.select(
            self._get_active_page(),
            snapshot,
            ref,
            option,
            timeout_ms=self._config.engine.action_timeout_ms,
        )

    async def upload_file(self, ref: str, file_path: str | Path) -> ActionResult:
        """安全驗證後上傳檔案至語意編號對應之 <input type=file> 元件。"""
        snapshot = await self._ensure_snapshot()
        return await self._action_executor.upload_file(
            self._get_active_page(),
            snapshot,
            ref,
            file_path,
            allowed_dirs=self._config.privacy.allowed_upload_dirs,
            timeout_ms=self._config.engine.action_timeout_ms,
        )

    async def list_downloads(self) -> List[Dict[str, Any]]:
        """列出本次會話於隔離暫存目錄收到的所有下載檔案（關窗即一併銷毀）。"""
        if self._download_tasks:
            await asyncio.wait(list(self._download_tasks), timeout=5.0)
        return list(self._downloads)

    async def wait_for_download(self, *, timeout_ms: int = 15000) -> Dict[str, Any]:
        """等待下一個瀏覽器下載完成並回傳隔離暫存檔案路徑。"""
        if not self._config.privacy.allow_downloads:
            raise FatalError(
                "此會話未啟用下載（請在 veil_new_session 設 allow_downloads=true 或設定 privacy.allow_downloads=true）",
                module="core.session",
                stage="wait_for_download",
            )
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Dict[str, Any]] = loop.create_future()
        self._download_waiters.append(fut)
        try:
            return await asyncio.wait_for(fut, timeout=max(1.0, timeout_ms / 1000.0))
        except asyncio.TimeoutError as exc:
            raise NavigationTimeoutError(
                f"等待下載完成逾時（{timeout_ms}ms）",
                module="core.session",
                stage="wait_for_download",
                context={"session_id": self.session_id},
                cause=exc,
            ) from exc
        finally:
            if fut in self._download_waiters:
                self._download_waiters.remove(fut)

    async def screenshot(
        self,
        *,
        full_page: bool = False,
        image_type: str = "jpeg",
        quality: int = 75,
        include_base64: bool = False,
    ) -> Dict[str, Any]:
        """按需截圖視覺備援（存於 session 隔離暫存夾，關窗自動刪除；預設 JPEG 省流量）。"""
        active_page = self._get_active_page()
        base_root = self._handle.temp_dir or (
            Path(tempfile.gettempdir()) / f"veil_shots_{self.session_id}"
        )
        shots_dir = base_root / "screenshots"
        shots_dir.mkdir(parents=True, exist_ok=True)

        fmt = "png" if image_type.lower() == "png" else "jpeg"
        ext = "png" if fmt == "png" else "jpg"
        self._screenshot_counter += 1
        out_path = shots_dir / f"shot_{self._screenshot_counter:03d}.{ext}"

        shot_kwargs: Dict[str, Any] = {
            "path": str(out_path),
            "type": fmt,
            "full_page": bool(full_page),
        }
        if fmt == "jpeg":
            shot_kwargs["quality"] = max(20, min(95, int(quality)))

        raw_bytes = await active_page.screenshot(**shot_kwargs)
        result: Dict[str, Any] = {
            "ok": True,
            "path": str(out_path),
            "mime_type": f"image/{fmt}",
            "bytes": len(raw_bytes),
            "url": sanitize_url(str(getattr(active_page, "url", ""))),
        }
        if include_base64:
            result["base64"] = base64.b64encode(raw_bytes).decode("ascii")
        return result

    async def handoff_to_human(
        self,
        *,
        reason: str,
        wait_for_url_contains: Optional[str] = None,
        wait_for_text: Optional[str] = None,
        timeout_sec: float = 180.0,
    ) -> PageSnapshot:
        """暫停自動化並將可見視窗交給真人接手（如登入／2FA／驗證碼／付款），完成後自動交回最新快照。"""
        if self._config.engine.headless:
            raise FatalError(
                "目前為無頭模式（headless=true），真人無法看到或操作瀏覽器視窗；請以 headless=false 開啟會話再呼叫真人接手",
                module="core.session",
                stage="handoff_to_human",
            )
        url_needle = (wait_for_url_contains or "").strip().lower()
        text_needle = (wait_for_text or "").strip()
        if not url_needle and not text_needle:
            raise FatalError(
                "請至少提供一個接手完成條件：wait_for_url_contains 或 wait_for_text",
                module="core.session",
                stage="handoff_to_human",
            )

        clamped_timeout = max(5.0, min(600.0, float(timeout_sec)))
        active_page = self._get_active_page()
        try:
            if hasattr(active_page, "bring_to_front"):
                await active_page.bring_to_front()
        except Exception:  # noqa: BLE001
            pass

        print(
            f"[VeilBrowser 真人接手] {reason}（最長等待 {int(clamped_timeout)} 秒，"
            f"完成條件：url={url_needle or '-'} / text={text_needle or '-'}）",
            file=sys.stderr,
            flush=True,
        )

        deadline = time.monotonic() + clamped_timeout
        self._in_handoff = True
        try:
            while time.monotonic() < deadline:
                open_pages = self._get_open_pages()
                if not open_pages:
                    raise FatalError(
                        "真人接手期間瀏覽器視窗已全部關閉，無法繼續自動化",
                        module="core.session",
                        stage="handoff_to_human",
                    )
                active_page = self._get_active_page()
                url_ok = (not url_needle) or (
                    url_needle in str(getattr(active_page, "url", "")).lower()
                )
                text_ok = not text_needle
                if text_needle and url_ok:
                    try:
                        text_ok = await active_page.get_by_text(text_needle).first.is_visible()
                    except Exception:  # noqa: BLE001
                        text_ok = False
                if url_ok and text_ok:
                    return await self.observe()
                await asyncio.sleep(0.35)
        finally:
            self._in_handoff = False

        raise NavigationTimeoutError(
            f"等待真人接手逾時（{int(clamped_timeout)} 秒）：{reason}",
            module="core.session",
            stage="handoff_to_human",
            context={
                "session_id": self.session_id,
                "wait_for_url_contains": url_needle,
                "wait_for_text": text_needle[:60],
            },
        )

    async def press(self, key: str) -> ActionResult:
        """送出鍵盤按鍵（例如 'Enter', 'Escape'）。"""
        return await self._action_executor.press(self._get_active_page(), key)

    async def scroll(self, direction: str = "down", pixels: int = 600) -> ActionResult:
        """捲動頁面視窗。"""
        return await self._action_executor.scroll(
            self._get_active_page(), direction=direction, pixels=pixels
        )

    async def go_back(self, *, timeout_ms: Optional[int] = None) -> PageSnapshot:
        """返回瀏覽器上一頁，並立即回傳最新語意快照。"""
        effective_timeout = timeout_ms or self._config.engine.navigation_timeout_ms
        active_page = self._get_active_page()
        try:
            await active_page.go_back(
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
        active_page = self._get_active_page()
        try:
            await active_page.get_by_text(text).first.wait_for(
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
            url=active_page.url,
            message=f"目標文字已出現：{text[:60]}",
        )

    async def inspect_storage_state(self) -> Dict[str, Any]:
        """檢查目前頁面是否留有任何 Cookie / LocalStorage / SessionStorage（供驗收自檢用）。"""
        cookies = await self._handle.context.cookies()
        storage = await self._get_active_page().evaluate(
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
        await self._get_active_page().set_content(html, wait_until="domcontentloaded")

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
