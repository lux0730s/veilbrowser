"""全維度診斷與錯誤反饋收集器。

涵蓋五種反饋來源（不限於網站不回應或 HTTP 4xx/5xx）：
1. HTTP 4xx/5xx 錯誤回應（含去敏內文摘要）
2. HTTP 200 但 JSON 內含業務錯誤訊號（如 ok=false / success=false / error / errors）
3. 網路請求失敗（requestfailed）與前端 JS / Console 錯誤
4. 異常頁面導向訊號（URL 跳轉至 error / challenge / denied / verify 等）
5. 主動現場反饋抓拍（人工於黑窗輸入備註或 AI Agent 呼叫 record_feedback，
   即時封存當前頁面提示文字、URL 與最近 30 筆 API 請求軌跡）
"""

from __future__ import annotations

import asyncio
import datetime
import json
import logging
import re
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

logger = logging.getLogger(__name__)

_SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "id_token",
        "refresh_token",
        "auth",
        "authorization",
        "key",
        "api_key",
        "apikey",
        "password",
        "passwd",
        "pwd",
        "secret",
        "session",
        "sid",
        "cookie",
        "sig",
        "signature",
    }
)

_SENSITIVE_BODY_RE = re.compile(
    r'("(?:password|passwd|token|secret|api_key|authorization|cookie)"\s*:\s*")([^"]*)(")',
    re.IGNORECASE,
)

_NAV_SIGNAL_KEYWORDS = (
    "error",
    "blocked",
    "denied",
    "forbidden",
    "challenge",
    "verify",
    "captcha",
    "banned",
    "suspended",
)


def sanitize_url(raw_url: str) -> str:
    """遮罩 URL 內的帳號密碼與敏感查詢參數，確保診斷日誌不洩漏機密。"""
    try:
        parsed = urlparse(raw_url)
        netloc = parsed.hostname or ""
        if parsed.port is not None:
            netloc = f"{netloc}:{parsed.port}"
        if parsed.username:
            netloc = f"***:***@{netloc}"

        if parsed.query:
            pairs = parse_qsl(parsed.query, keep_blank_values=True)
            masked_pairs = [
                (k, "***" if k.lower() in _SENSITIVE_QUERY_KEYS else v)
                for k, v in pairs
            ]
            query = urlencode(masked_pairs)
        else:
            query = ""

        return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, query, ""))
    except Exception:  # noqa: BLE001
        return raw_url[:120]


def sanitize_snippet(text: str, *, max_chars: int = 240) -> str:
    """清理多餘換行、遮罩常見機密鍵值並截斷為簡短摘要。"""
    compact = re.sub(r"\s+", " ", text).strip()
    compact = _SENSITIVE_BODY_RE.sub(r"\1***\3", compact)
    if len(compact) > max_chars:
        return compact[:max_chars] + "..."
    return compact


def detect_json_business_error(payload: Any) -> Optional[str]:
    """檢查 HTTP 200 的 JSON 回應是否包含常見業務錯誤訊號。"""
    if not isinstance(payload, dict):
        return None

    if payload.get("ok") is False:
        return f"ok=false ({payload.get('message') or payload.get('error') or 'no detail'})"
    if payload.get("success") is False:
        return f"success=false ({payload.get('message') or payload.get('error') or 'no detail'})"

    err = payload.get("error")
    if err not in (None, False, "", 0, [], {}):
        return f"error={err}"

    errs = payload.get("errors")
    if isinstance(errs, list) and len(errs) > 0:
        return f"errors={errs[0]}"
    if isinstance(errs, dict) and len(errs) > 0:
        return f"errors={errs}"

    status_val = str(payload.get("status", "")).lower()
    if status_val in ("error", "fail", "failed", "denied", "rejected"):
        return f"status={status_val} ({payload.get('message') or payload.get('reason') or ''})"

    return None


@dataclass(frozen=True)
class FeedbackEvent:
    """單筆網站錯誤、業務失敗或主動反饋紀錄。"""

    timestamp: str
    kind: str  # http_error | api_business_error | request_failed | page_error | console_error | navigation_signal | manual_feedback
    summary: str
    url: str = ""
    method: str = ""
    status: Optional[int] = None
    resource_type: str = ""
    detail: str = ""

    def to_console_line(self) -> str:
        status_part = f" {self.status}" if self.status is not None else ""
        method_part = f"{self.method} " if self.method else ""
        url_part = f" {self.url[:110]}" if self.url else ""
        detail_part = f" -> {self.detail}" if self.detail else ""
        return f"  [反饋:{self.kind}{status_part}] {method_part}{self.summary}{url_part}{detail_part}"


class FeedbackCollector:
    """掛載於 BrowserContext（涵蓋所有分頁）收集全維度網站與使用者反饋。"""

    def __init__(
        self,
        *,
        session_id: str,
        backend: str,
        max_events: int = 250,
        recent_api_limit: int = 30,
        captured_json_limit: int = 20,
        live_print: bool = False,
        is_self_blocked: Optional[Any] = None,
    ) -> None:
        self._session_id = session_id
        self._backend = backend
        self._max_events = max_events
        self._live_print = live_print
        self._is_self_blocked = is_self_blocked
        self._events: List[FeedbackEvent] = []
        self._recent_apis: Deque[Dict[str, Any]] = deque(maxlen=recent_api_limit)
        self._captured_json: Deque[Dict[str, Any]] = deque(maxlen=captured_json_limit)
        self._rate_limit_hits: int = 0
        self._last_rate_limit_url: Optional[str] = None
        self._manual_snapshots: List[Dict[str, Any]] = []
        self._pending_tasks: List[asyncio.Task[Any]] = []
        self._attached_pages: set[int] = set()

    @property
    def events(self) -> List[FeedbackEvent]:
        return list(self._events)

    @property
    def rate_limit_count(self) -> int:
        """本會話偵測到 HTTP 429 限流回應之累積次數。"""
        return self._rate_limit_hits

    @property
    def last_rate_limit_url(self) -> Optional[str]:
        """最後一次觸發 HTTP 429 之去敏網址。"""
        return self._last_rate_limit_url

    def get_captured_json(
        self,
        *,
        url_contains: Optional[str] = None,
        limit: int = 10,
    ) -> List[Dict[str, Any]]:
        """查詢背景 XHR/Fetch 收到的去敏 JSON API 回應（盯報價／查資料直讀）。"""
        entries = list(self._captured_json)
        if url_contains:
            needle = url_contains.strip().lower()
            entries = [e for e in entries if needle in str(e.get("url", "")).lower()]
        return entries[-max(1, int(limit)) :]

    def set_live_print(self, enabled: bool) -> None:
        self._live_print = enabled

    def attach_to_context(self, context: Any) -> None:
        """監聽現有與未來新開啟的所有分頁事件。"""
        context.on("page", self._attach_page)
        for existing in list(context.pages):
            self._attach_page(existing)

    def _attach_page(self, page: Any) -> None:
        pid = id(page)
        if pid in self._attached_pages:
            return
        self._attached_pages.add(pid)
        page.on("pageerror", self._on_page_error)
        page.on("console", self._on_console)
        page.on("requestfailed", self._on_request_failed)
        page.on("response", self._on_response)
        page.on("framenavigated", self._on_frame_navigated)

    def _record(self, event: FeedbackEvent) -> None:
        if len(self._events) < self._max_events:
            self._events.append(event)
        if self._live_print:
            print(event.to_console_line(), flush=True)

    @staticmethod
    def _now_iso() -> str:
        return datetime.datetime.now().astimezone().isoformat(timespec="seconds")

    def _on_frame_navigated(self, frame: Any) -> None:
        try:
            # 僅關注主框架導向，避免廣告 iframe 洗版
            if getattr(frame, "parent_frame", None) is not None:
                return
            raw_url = str(getattr(frame, "url", "") or "")
            lower = raw_url.lower()
            if any(kw in lower for kw in _NAV_SIGNAL_KEYWORDS):
                self._record(
                    FeedbackEvent(
                        timestamp=self._now_iso(),
                        kind="navigation_signal",
                        summary="偵測到疑似錯誤／驗證導向頁",
                        url=sanitize_url(raw_url),
                    )
                )
        except Exception as exc:  # noqa: BLE001
            logger.debug("解析 framenavigated 失敗：%s", exc)

    def _on_page_error(self, error: Any) -> None:
        self._record(
            FeedbackEvent(
                timestamp=self._now_iso(),
                kind="page_error",
                summary=sanitize_snippet(str(error)),
            )
        )

    def _on_console(self, msg: Any) -> None:
        try:
            msg_type = str(msg.type).lower()
            if msg_type != "error":
                return
            text = sanitize_snippet(str(msg.text))
            loc = getattr(msg, "location", None) or {}
            url = (
                sanitize_url(str(loc.get("url", "")))
                if isinstance(loc, dict) and loc.get("url")
                else ""
            )
            self._record(
                FeedbackEvent(
                    timestamp=self._now_iso(),
                    kind="console_error",
                    summary=text,
                    url=url,
                )
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("解析 console 訊息失敗：%s", exc)

    def _on_request_failed(self, request: Any) -> None:
        try:
            raw_url = str(request.url)
            if self._is_self_blocked is not None and self._is_self_blocked(raw_url):
                return
            url = sanitize_url(raw_url)
            failure = str(getattr(request, "failure", "") or "unknown")
            low_fail = failure.lower()
            # 過濾主動攔截與切頁／滑動取消圖片載入造成的非錯誤雜訊，避免洗版
            if any(
                noise in low_fail
                for noise in ("blockedbyclient", "ns_binding_aborted", "err_aborted")
            ):
                return
            self._record(
                FeedbackEvent(
                    timestamp=self._now_iso(),
                    kind="request_failed",
                    summary=failure,
                    url=url,
                    method=str(getattr(request, "method", "")),
                    resource_type=str(getattr(request, "resource_type", "")),
                )
            )
        except Exception as exc:  # noqa: BLE001
            logger.debug("解析 requestfailed 失敗：%s", exc)

    def _on_response(self, response: Any) -> None:
        try:
            status = int(response.status)
            req = response.request
            url = sanitize_url(str(response.url))
            method = str(getattr(req, "method", ""))
            res_type = str(getattr(req, "resource_type", "")).lower()
            status_text = str(getattr(response, "status_text", "") or "")
            headers = getattr(response, "headers", {}) or {}
            content_type = str(headers.get("content-type", "")).lower()

            # 紀錄最近 XHR/Fetch API 軌跡（即使 HTTP 200 也保留摘要，供現場反饋回溯）
            if res_type in ("fetch", "xhr"):
                self._recent_apis.append(
                    {
                        "timestamp": self._now_iso(),
                        "method": method,
                        "status": status,
                        "url": url,
                        "content_type": content_type.split(";", 1)[0],
                    }
                )

            if status == 429:
                self._rate_limit_hits += 1
                self._last_rate_limit_url = url

            if status >= 400:
                self._schedule_task(
                    self._capture_http_error(
                        response=response,
                        url=url,
                        method=method,
                        status=status,
                        status_text=status_text,
                        resource_type=res_type,
                        content_type=content_type,
                    )
                )
            elif res_type in ("fetch", "xhr") and "json" in content_type:
                self._schedule_task(
                    self._inspect_json_business_error(
                        response=response,
                        url=url,
                        method=method,
                        status=status,
                        resource_type=res_type,
                    )
                )
        except Exception as exc:  # noqa: BLE001
            logger.debug("解析 response 失敗：%s", exc)

    def _schedule_task(self, coro: Any) -> None:
        task = asyncio.create_task(coro)
        self._pending_tasks.append(task)
        task.add_done_callback(
            lambda t: self._pending_tasks.remove(t)
            if t in self._pending_tasks
            else None
        )

    async def _capture_http_error(
        self,
        *,
        response: Any,
        url: str,
        method: str,
        status: int,
        status_text: str,
        resource_type: str,
        content_type: str,
    ) -> None:
        detail = ""
        if any(t in content_type for t in ("json", "text", "xml", "problem", "javascript")):
            try:
                body = await asyncio.wait_for(response.text(), timeout=1.5)
                detail = sanitize_snippet(body, max_chars=240)
            except Exception:  # noqa: BLE001
                detail = ""

        self._record(
            FeedbackEvent(
                timestamp=self._now_iso(),
                kind="http_error",
                summary=status_text or f"HTTP {status}",
                url=url,
                method=method,
                status=status,
                resource_type=resource_type,
                detail=detail,
            )
        )

    async def _inspect_json_business_error(
        self,
        *,
        response: Any,
        url: str,
        method: str,
        status: int,
        resource_type: str,
    ) -> None:
        try:
            body = await asyncio.wait_for(response.text(), timeout=1.5)
            if not body or len(body) > 200_000:
                return
            parsed = json.loads(body)
        except Exception:  # noqa: BLE001
            return

        # 旁路保存一份去敏且有界之背景 JSON 回應摘要，供 Agent 直接讀結構化資料
        self._captured_json.append(
            {
                "timestamp": self._now_iso(),
                "method": method,
                "status": status,
                "url": url,
                "body_excerpt": sanitize_snippet(body, max_chars=2000),
            }
        )

        signal = detect_json_business_error(parsed)
        if signal is None:
            return

        self._record(
            FeedbackEvent(
                timestamp=self._now_iso(),
                kind="api_business_error",
                summary=sanitize_snippet(signal, max_chars=160),
                url=url,
                method=method,
                status=status,
                resource_type=resource_type,
                detail=sanitize_snippet(body, max_chars=240),
            )
        )

    async def capture_manual_feedback(
        self,
        page: Any,
        note: str = "",
    ) -> Dict[str, Any]:
        """主動抓拍當下畫面錯誤提示（包含 role=alert / 紅字 Toast / 可見正文 / 最近 API 軌跡）。"""
        await self.flush()
        url = ""
        title = ""
        alerts: List[str] = []
        visible_text = ""

        try:
            if page is not None and not page.is_closed():
                url = sanitize_url(str(page.url))
                title = str(await page.title())
                ui_info = await asyncio.wait_for(
                    page.evaluate(
                        """() => {
                            const alertNodes = Array.from(
                                document.querySelectorAll(
                                    '[role="alert"], [aria-live="assertive"], [aria-live="polite"], ' +
                                    '.error, .alert, .toast, [class*="error"], [class*="alert"], [class*="invalid"]'
                                )
                            );
                            const alerts = [];
                            const seen = new Set();
                            for (const el of alertNodes) {
                                const txt = (el.innerText || '').trim();
                                if (txt && txt.length <= 240 && !seen.has(txt)) {
                                    seen.add(txt);
                                    alerts.push(txt);
                                    if (alerts.length >= 12) break;
                                }
                            }
                            const bodyText = document.body ? (document.body.innerText || '') : '';
                            return { alerts, bodyText: bodyText.slice(0, 1200) };
                        }"""
                    ),
                    timeout=3.0,
                )
                alerts = [sanitize_snippet(a, max_chars=200) for a in ui_info.get("alerts", [])]
                visible_text = sanitize_snippet(str(ui_info.get("bodyText", "")), max_chars=800)
        except Exception as exc:  # noqa: BLE001
            logger.debug("抓拍頁面 UI 狀態失敗：%s", exc)

        snapshot = {
            "timestamp": self._now_iso(),
            "note": sanitize_snippet(note, max_chars=300) if note else "(使用者現場抓拍)",
            "url": url,
            "title": title,
            "ui_alerts": alerts,
            "visible_text_excerpt": visible_text,
            "recent_api_calls": list(self._recent_apis)[-15:],
        }
        self._manual_snapshots.append(snapshot)

        alert_hint = alerts[0] if alerts else "已抓拍當下畫面與最近 API 軌跡"
        self._record(
            FeedbackEvent(
                timestamp=snapshot["timestamp"],
                kind="manual_feedback",
                summary=snapshot["note"],
                url=url,
                detail=alert_hint,
            )
        )
        return snapshot

    async def flush(self, timeout_sec: float = 2.0) -> None:
        """等待所有非同步內文擷取任務完成。"""
        if not self._pending_tasks:
            return
        tasks = list(self._pending_tasks)
        await asyncio.wait(tasks, timeout=timeout_sec)

    def build_report(
        self,
        *,
        traffic_stats: Optional[Dict[str, Any]] = None,
        blocked_samples: Optional[List[str]] = None,
        profile_summary: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """彙整結構化全維度診斷報告（同時給人工排查與 AI Agent 決策使用）。"""
        counts: Dict[str, int] = {}
        for ev in self._events:
            counts[ev.kind] = counts.get(ev.kind, 0) + 1

        return {
            "session_id": self._session_id,
            "backend": self._backend,
            "generated_at": self._now_iso(),
            "profile": profile_summary or {},
            "traffic_stats": traffic_stats or {},
            "blocked_samples": [
                sanitize_url(s) if s.startswith("http") else s
                for s in (blocked_samples or [])
            ],
            "event_counts": counts,
            "rate_limit_hits": self._rate_limit_hits,
            "total_feedback_events": len(self._events),
            "events": [asdict(ev) for ev in self._events],
            "manual_snapshots": list(self._manual_snapshots),
            "recent_api_calls": list(self._recent_apis),
        }

    def save_report(
        self,
        output_dir: str | Path,
        *,
        traffic_stats: Optional[Dict[str, Any]] = None,
        blocked_samples: Optional[List[str]] = None,
        profile_summary: Optional[Dict[str, Any]] = None,
        max_kept_files: int = 10,
    ) -> Path:
        """將診斷報告寫入指定目錄（同時更新 feedback_latest.json 並自動清理舊檔防佔空間）。"""
        report = self.build_report(
            traffic_stats=traffic_stats,
            blocked_samples=blocked_samples,
            profile_summary=profile_summary,
        )
        folder = Path(output_dir)
        folder.mkdir(parents=True, exist_ok=True)
        encoded = json.dumps(report, ensure_ascii=False, indent=2)

        session_file = folder / f"feedback_{self._session_id}.json"
        latest_file = folder / "feedback_latest.json"
        session_file.write_text(encoded, encoding="utf-8")
        latest_file.write_text(encoded, encoding="utf-8")
        self._rotate_old_reports(folder, max_kept_files=max_kept_files)
        return latest_file

    @staticmethod
    def _rotate_old_reports(folder: Path, *, max_kept_files: int = 10) -> None:
        """僅保留最新 N 份歷史 feedback_*.json（不含 feedback_latest.json），避免久用佔用磁碟。"""
        limit = max(1, int(max_kept_files))
        history_files = [
            p
            for p in folder.glob("feedback_*.json")
            if p.is_file() and p.name != "feedback_latest.json"
        ]
        if len(history_files) <= limit:
            return
        history_files.sort(key=lambda p: p.stat().st_mtime, reverse=True)
        for old_file in history_files[limit:]:
            try:
                old_file.unlink()
            except OSError:
                pass
