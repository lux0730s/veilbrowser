"""VeilBrowser 標準 MCP (Model Context Protocol) JSON-RPC 2.0 stdio Server。

設計原則：
1. 零第三方 MCP SDK 依賴，純標準庫實作完整 stdio JSON-RPC 2.0 協定（相容 2024-11-05 / 2025-03-26）。
2. 嚴格遵守 stdio 隔離：stdout 僅輸出 JSON-RPC 回應，所有日誌導向 stderr。
3. 極簡低 Token 工具集（9 個短工具），減少 AI 系統提示詞負擔。
4. 內建 McpSessionPool 控管並發與閒置回收，防止 Agent 遺忘關閉導致記憶體外洩。
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from typing import Any, Callable, Dict, List, Optional

from veilbrowser.config.models import VeilConfig
from veilbrowser.core.exceptions import VeilBrowserError
from veilbrowser.mcp.session_pool import McpSessionPool
from veilbrowser.proxy.manager import ProxyManager

logger = logging.getLogger(__name__)

SERVER_NAME = "veilbrowser"
SERVER_VERSION = "0.2.1"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "veil_new_session",
        "description": "建立全新無痕隱私訪客會話（零歷史殘留、自動套用代理與 IP 防撞去重）。回傳 session_id。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "headless": {
                    "type": "boolean",
                    "description": "是否背景無頭執行（預設沿用設定檔，通常為 true）",
                },
                "bandwidth_saver": {
                    "type": "boolean",
                    "description": "是否啟用省流模式攔截圖片／影音（預設沿用設定檔）",
                },
                "no_adblock": {
                    "type": "boolean",
                    "description": "若目標網站要求關閉廣告攔截，可設為 true",
                    "default": False,
                },
                "strict_mode": {
                    "type": "boolean",
                    "description": "是否啟用 strict 極致防追蹤模式（預設 false 為 balanced）",
                    "default": False,
                },
                "allow_downloads": {
                    "type": "boolean",
                    "description": "是否允許下載檔案至該會話專屬隔離暫存夾（關窗一併自動銷毀，預設 false）",
                    "default": False,
                },
            },
        },
    },
    {
        "name": "veil_goto",
        "description": "前往指定網址並直接回傳低 Token 的 @e1 語意快照（免截圖、免整份 HTML）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "會話編號"},
                "url": {"type": "string", "description": "目標 http:// 或 https:// 網址"},
                "wait_until": {
                    "type": "string",
                    "enum": ["domcontentloaded", "load", "networkidle"],
                    "default": "domcontentloaded",
                },
            },
            "required": ["session_id", "url"],
        },
    },
    {
        "name": "veil_observe",
        "description": "重新擷取目前活躍分頁的低 Token 語意快照；支援 diff=true、list_tabs=true、tab_index 切換分頁，以及按需截圖備援（screenshot=true）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "會話編號"},
                "diff": {
                    "type": "boolean",
                    "default": False,
                    "description": "設為 true 時僅回傳與前一次同網址快照的差異（無變更則回 NO_CHANGE，極致省 Token）",
                },
                "list_tabs": {
                    "type": "boolean",
                    "default": False,
                    "description": "設為 true 僅列出目前開啟的分頁清單（不重拍快照）",
                },
                "tab_index": {
                    "type": "integer",
                    "description": "選填分頁索引（0 起算），切換至指定分頁並回傳其快照",
                },
                "screenshot": {
                    "type": "boolean",
                    "default": False,
                    "description": "遇到 canvas／圖表／視覺異常時按需截圖至 session 隔離暫存夾（預設 JPEG 省流量，關窗自動銷毀）",
                },
                "screenshot_full_page": {
                    "type": "boolean",
                    "default": False,
                    "description": "搭配 screenshot=true 時是否擷取整頁長截圖",
                },
                "screenshot_as_image": {
                    "type": "boolean",
                    "default": False,
                    "description": "搭配 screenshot=true 時是否同時回傳標準 MCP image 內容塊給多模態模型觀看",
                },
            },
            "required": ["session_id"],
        },
    },
    {
        "name": "veil_click",
        "description": "點擊語意快照中的目標元素編號（例如 @e2），零 DOM 污染定位且自動跟隨新開分頁。設 observe_after=true 可直接回傳最新畫面。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "會話編號"},
                "ref": {"type": "string", "description": "目標元素編號（如 @e2）"},
                "observe_after": {
                    "type": "boolean",
                    "default": False,
                    "description": "點完後是否立即附帶回傳最新低 Token 語意快照",
                },
                "diff": {
                    "type": "boolean",
                    "default": False,
                    "description": "搭配 observe_after=true 時，同頁操作僅回傳差異（NO_CHANGE 或變更元素）",
                },
            },
            "required": ["session_id", "ref"],
        },
    },
    {
        "name": "veil_fill",
        "description": "在輸入框填入文字、設 select=true 選取原生 <select> 下拉選單，或提供 file_path 上傳檔案至 <input type=file>（自動封鎖機密檔）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "會話編號"},
                "ref": {"type": "string", "description": "目標輸入框、下拉選單或檔案上傳元件編號（如 @e1）"},
                "text": {"type": "string", "description": "要填入的文字內容（或 select=true 時的選項文字／值）"},
                "select": {
                    "type": "boolean",
                    "default": False,
                    "description": "設為 true 以操作原生 <select> 下拉選單（依 label 或 value 選取）",
                },
                "file_path": {
                    "type": "string",
                    "description": "選填本機檔案路徑；填入時直接上傳至目標檔案輸入框（拒傳 .env / .pem / .key 等機密檔）",
                },
            },
            "required": ["session_id", "ref"],
        },
    },
    {
        "name": "veil_press_or_scroll",
        "description": "輔助導覽動作：送出鍵盤按鍵（key）、上下捲動（direction）、返回上一頁（back=true）或等待文字出現（wait_for_text）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "會話編號"},
                "key": {"type": "string", "description": "鍵盤按鍵名稱（如 Enter / Escape）"},
                "direction": {
                    "type": "string",
                    "enum": ["down", "up"],
                    "description": "捲動方向",
                },
                "pixels": {
                    "type": "integer",
                    "default": 600,
                    "description": "捲動像素距離",
                },
                "back": {
                    "type": "boolean",
                    "default": False,
                    "description": "設為 true 返回瀏覽器上一頁並回傳最新快照",
                },
                "wait_for_text": {
                    "type": "string",
                    "description": "等待指定可見文字出現在畫面上",
                },
                "wait_for_response_url": {
                    "type": "string",
                    "description": "等待包含此關鍵字的背景 API 回應抵達並回傳去敏摘要（如 /api/price）",
                },
                "timeout_ms": {
                    "type": "integer",
                    "description": "選填等待逾時毫秒數",
                },
            },
            "required": ["session_id"],
        },
    },
    {
        "name": "veil_get_feedback",
        "description": "讀取網站錯誤反饋（HTTP 4xx/5xx、429 限流、業務錯誤、JS 錯誤），亦可設 include_json=true 或 json_filter 查詢背景 JSON API 回應。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "會話編號"},
                "note": {
                    "type": "string",
                    "description": "選填備註；填入時同步抓拍當前頁面錯誤紅字與正文摘要",
                },
                "include_json": {
                    "type": "boolean",
                    "default": False,
                    "description": "設為 true 時附帶最近攔截到的去敏背景 JSON API 回應",
                },
                "json_filter": {
                    "type": "string",
                    "description": "選填網址關鍵字（如 /api/price），自動過濾並回傳對應的背景 JSON API 回應",
                },
                "include_downloads": {
                    "type": "boolean",
                    "default": False,
                    "description": "設為 true 時附帶本會話隔離暫存夾內的所有已下載檔案清單",
                },
            },
            "required": ["session_id"],
        },
    },
    {
        "name": "veil_handoff_human",
        "description": "遇到登入、2FA 驗證碼、人機驗證或確認付款時，暫停自動化並將可見視窗（headless=false）交由真人接手，待完成條件達成後回傳最新快照。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "會話編號"},
                "reason": {
                    "type": "string",
                    "description": "請真人協助操作的簡短說明（如：請完成登入或人機驗證）",
                },
                "wait_for_url_contains": {
                    "type": "string",
                    "description": "接手完成條件之一：操作完成後目標網址會包含的字串（如 /dashboard）",
                },
                "wait_for_text": {
                    "type": "string",
                    "description": "接手完成條件之一：操作完成後畫面上會出現的可見文字（如 驗證成功）",
                },
                "timeout_sec": {
                    "type": "integer",
                    "default": 180,
                    "description": "最長等待真人操作秒數（5~600，預設 180）",
                },
            },
            "required": ["session_id", "reason"],
        },
    },
    {
        "name": "veil_close_session",
        "description": "立即關閉並徹底銷毀指定訪客會話之所有 Cookie、快取與暫存目錄。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "session_id": {"type": "string", "description": "要銷毀的會話編號"},
            },
            "required": ["session_id"],
        },
    },
    {
        "name": "veil_proxy_check",
        "description": "實測目前代理出口 IP、國家地區、延遲與是否成功隔離本機家庭 IP。",
        "inputSchema": {
            "type": "object",
            "properties": {},
        },
    },
]


def _normalize_url(raw_url: str) -> str:
    trimmed = raw_url.strip()
    if "://" not in trimmed:
        return f"https://{trimmed}"
    return trimmed


class VeilMcpServer:
    """處理 MCP JSON-RPC 2.0 請求並調度 VeilBrowser 會話池。"""

    def __init__(
        self,
        config: VeilConfig,
        *,
        max_sessions: int = 5,
        idle_timeout_sec: float = 300.0,
        client_factory: Optional[Callable[[VeilConfig], Any]] = None,
    ) -> None:
        self._config = config
        self._pool = McpSessionPool(
            config,
            max_sessions=max_sessions,
            idle_timeout_sec=idle_timeout_sec,
            client_factory=client_factory,
        )

    @property
    def pool(self) -> McpSessionPool:
        return self._pool

    async def shutdown(self) -> None:
        await self._pool.close_all()

    async def handle_message(self, message: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """處理單則 JSON-RPC 2.0 請求；若為通知（無 id）則回傳 None。"""
        msg_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}

        # Notification（無 id）不應回傳 JSON-RPC response
        if msg_id is None and method in ("notifications/initialized", "notifications/cancelled"):
            return None

        if method == "initialize":
            client_version = params.get("protocolVersion") or DEFAULT_PROTOCOL_VERSION
            return self._ok(
                msg_id,
                {
                    "protocolVersion": client_version,
                    "capabilities": {
                        "tools": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": SERVER_VERSION,
                    },
                },
            )

        if method == "ping":
            return self._ok(msg_id, {})

        if method == "tools/list":
            return self._ok(msg_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            arguments = params.get("arguments") or {}
            if not isinstance(arguments, dict):
                return self._tool_error(msg_id, "工具參數必須為 JSON 物件")
            return await self._dispatch_tool(msg_id, tool_name, arguments)

        if msg_id is None:
            return None
        return self._rpc_error(msg_id, -32601, f"不支援的 MCP 方法：{method}")

    async def _dispatch_tool(
        self,
        msg_id: Any,
        name: str,
        args: Dict[str, Any],
    ) -> Dict[str, Any]:
        try:
            if name == "veil_new_session":
                session = await self._pool.create_session(
                    headless=args.get("headless"),
                    bandwidth_saver=args.get("bandwidth_saver"),
                    no_adblock=bool(args.get("no_adblock", False)),
                    strict_mode=bool(args.get("strict_mode", False)),
                    allow_downloads=args.get("allow_downloads"),
                )
                payload = {
                    "session_id": session.session_id,
                    "backend": session.backend_used,
                    "profile": {
                        "viewport": f"{session.profile.viewport_width}x{session.profile.viewport_height}",
                        "locale": session.profile.locale,
                        "timezone": session.profile.timezone_id,
                    },
                    "proxy": session.proxy.masked_url() if session.proxy else "direct",
                    "exit_ip": (
                        session.exit_ip_info.to_dict()
                        if session.exit_ip_info is not None
                        else None
                    ),
                }
                return self._tool_text(msg_id, json.dumps(payload, ensure_ascii=False))

            if name == "veil_goto":
                sid = self._require_str(args, "session_id")
                url = _normalize_url(self._require_str(args, "url"))
                wait_until = str(args.get("wait_until") or "domcontentloaded")
                session = await self._pool.get_session(sid)
                snap = await session.goto(url, wait_until=wait_until)
                rendered = session.format_snapshot(snap, diff=False)
                text = (
                    f"{rendered}\n\n"
                    f"[METRICS] saved={snap.compression_ratio * 100:.1f}% "
                    f"({snap.raw_html_chars}->{snap.snapshot_chars} chars) | "
                    f"blocked={session.traffic_stats['blocked_total']}/{session.traffic_stats['total_requests']}"
                )
                return self._tool_text(msg_id, text)

            if name == "veil_observe":
                sid = self._require_str(args, "session_id")
                session = await self._pool.get_session(sid)
                if bool(args.get("list_tabs", False)):
                    return self._tool_text(
                        msg_id,
                        json.dumps({"tabs": session.list_tabs()}, ensure_ascii=False),
                    )
                diff_mode = bool(args.get("diff", False))
                if args.get("tab_index") is not None:
                    snap = await session.switch_tab(int(args["tab_index"]))
                else:
                    snap = await session.observe()
                rendered = session.format_snapshot(snap, diff=diff_mode)
                if bool(args.get("screenshot", False)):
                    as_image = bool(args.get("screenshot_as_image", False))
                    shot = await session.screenshot(
                        full_page=bool(args.get("screenshot_full_page", False)),
                        include_base64=as_image,
                    )
                    rendered = (
                        f"{rendered}\n\n"
                        f"[SCREENSHOT] path={shot['path']} ({shot['bytes']} bytes, {shot['mime_type']})"
                    )
                    if as_image and shot.get("base64"):
                        return {
                            "jsonrpc": "2.0",
                            "id": msg_id,
                            "result": {
                                "content": [
                                    {"type": "text", "text": rendered},
                                    {
                                        "type": "image",
                                        "data": shot["base64"],
                                        "mimeType": shot["mime_type"],
                                    },
                                ],
                                "isError": False,
                            },
                        }
                return self._tool_text(msg_id, rendered)

            if name == "veil_click":
                sid = self._require_str(args, "session_id")
                ref = self._require_str(args, "ref")
                observe_after = bool(args.get("observe_after", False))
                diff_mode = bool(args.get("diff", False))
                session = await self._pool.get_session(sid)
                prev_dl_count = len(await session.list_downloads())
                res = await session.click(ref)
                downloads_after = await session.list_downloads()
                new_downloads = downloads_after[prev_dl_count:]
                if observe_after:
                    snap = await session.observe()
                    rendered = session.format_snapshot(snap, diff=diff_mode)
                    dl_note = (
                        f"\n[DOWNLOADS] {json.dumps(new_downloads, ensure_ascii=False)}"
                        if new_downloads
                        else ""
                    )
                    return self._tool_text(
                        msg_id,
                        f"[CLICKED] {res.message}{dl_note}\n\n{rendered}",
                    )
                click_payload: Dict[str, Any] = {
                    "ok": res.ok,
                    "action": res.action,
                    "ref": res.target_ref,
                    "url": res.url,
                    "message": res.message,
                }
                if new_downloads:
                    click_payload["downloads"] = new_downloads
                return self._tool_text(
                    msg_id,
                    json.dumps(click_payload, ensure_ascii=False),
                )

            if name == "veil_fill":
                sid = self._require_str(args, "session_id")
                ref = self._require_str(args, "ref")
                file_path = args.get("file_path")
                select_mode = bool(args.get("select", False))
                session = await self._pool.get_session(sid)
                if file_path is not None and str(file_path).strip():
                    res = await session.upload_file(ref, str(file_path).strip())
                else:
                    if "text" not in args:
                        raise ValueError("缺少必要參數：text 或 file_path")
                    text_val = str(args.get("text", ""))
                    res = (
                        await session.select(ref, text_val)
                        if select_mode
                        else await session.fill(ref, text_val)
                    )
                return self._tool_text(
                    msg_id,
                    json.dumps(
                        {
                            "ok": res.ok,
                            "action": res.action,
                            "ref": res.target_ref,
                            "url": res.url,
                            "message": res.message,
                        },
                        ensure_ascii=False,
                    ),
                )

            if name == "veil_press_or_scroll":
                sid = self._require_str(args, "session_id")
                session = await self._pool.get_session(sid)
                key = args.get("key")
                direction = args.get("direction")
                go_back_flag = bool(args.get("back", False))
                wait_text = args.get("wait_for_text")
                wait_resp_url = args.get("wait_for_response_url")
                timeout_ms = (
                    int(args["timeout_ms"]) if args.get("timeout_ms") is not None else None
                )
                if go_back_flag:
                    snap = await session.go_back(timeout_ms=timeout_ms)
                    return self._tool_text(msg_id, session.format_snapshot(snap, diff=False))
                if wait_resp_url:
                    resp_info = await session.wait_for_response(
                        str(wait_resp_url), timeout_ms=timeout_ms
                    )
                    return self._tool_text(
                        msg_id,
                        json.dumps(resp_info, ensure_ascii=False),
                    )
                if wait_text:
                    res = await session.wait_for_text(
                        str(wait_text), timeout_ms=timeout_ms
                    )
                elif key:
                    res = await session.press(str(key))
                elif direction:
                    pixels = int(args.get("pixels", 600))
                    res = await session.scroll(direction=str(direction), pixels=pixels)
                else:
                    return self._tool_error(
                        msg_id,
                        "請提供 key、direction、back=true、wait_for_text 或 wait_for_response_url 其中之一",
                    )
                return self._tool_text(
                    msg_id,
                    json.dumps(
                        {"ok": res.ok, "action": res.action, "message": res.message},
                        ensure_ascii=False,
                    ),
                )

            if name == "veil_get_feedback":
                sid = self._require_str(args, "session_id")
                note = args.get("note")
                include_json = bool(args.get("include_json", False))
                json_filter = args.get("json_filter")
                include_downloads = bool(args.get("include_downloads", False))
                session = await self._pool.get_session(sid)
                if note is not None and str(note).strip():
                    await session.record_feedback(str(note).strip())
                report = await session.get_feedback_report()
                if include_json or (json_filter is not None and str(json_filter).strip()):
                    report["captured_json"] = await session.get_captured_json(
                        url_contains=str(json_filter).strip() if json_filter else None,
                    )
                if include_downloads:
                    report["downloads"] = await session.list_downloads()
                return self._tool_text(msg_id, json.dumps(report, ensure_ascii=False))

            if name == "veil_handoff_human":
                sid = self._require_str(args, "session_id")
                reason = self._require_str(args, "reason")
                session = await self._pool.get_session(sid)
                snap = await session.handoff_to_human(
                    reason=reason,
                    wait_for_url_contains=args.get("wait_for_url_contains"),
                    wait_for_text=args.get("wait_for_text"),
                    timeout_sec=float(args.get("timeout_sec", 180)),
                )
                rendered = session.format_snapshot(snap, diff=False)
                return self._tool_text(
                    msg_id,
                    f"[HUMAN_HANDOFF_COMPLETED]\n\n{rendered}",
                )

            if name == "veil_close_session":
                sid = self._require_str(args, "session_id")
                res = await self._pool.close_session(sid)
                payload = {
                    "session_id": sid,
                    "found": res.found,
                    "closed": res.closed,
                    "cleanup_failed": res.cleanup_failed,
                    "context_close_failed": res.context_close_failed,
                    "remaining_temp_dir": res.remaining_temp_dir,
                    "active_remaining": self._pool.active_count,
                }
                return self._tool_text(
                    msg_id,
                    json.dumps(payload, ensure_ascii=False),
                    is_error=bool(res.found and not res.closed),
                )

            if name == "veil_proxy_check":
                mgr = ProxyManager(self._config.proxy)
                result = await mgr.check_current_exit()
                return self._tool_text(msg_id, json.dumps(result, ensure_ascii=False))

            return self._tool_error(msg_id, f"未知的工具名稱：{name}")
        except VeilBrowserError as exc:
            return self._tool_error(
                msg_id,
                f"{exc} (retryable={exc.retryable})",
            )
        except Exception as exc:  # noqa: BLE001
            return self._tool_error(msg_id, f"工具執行失敗 ({name})：{exc}")

    @staticmethod
    def _require_str(args: Dict[str, Any], key: str) -> str:
        val = args.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"缺少必要字串參數：{key}")
        return val.strip()

    @staticmethod
    def _ok(msg_id: Any, result: Dict[str, Any]) -> Dict[str, Any]:
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    @staticmethod
    def _rpc_error(msg_id: Any, code: int, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": code, "message": message},
        }

    @staticmethod
    def _tool_text(msg_id: Any, text: str, *, is_error: bool = False) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [{"type": "text", "text": text}],
                "isError": is_error,
            },
        }

    @staticmethod
    def _tool_error(msg_id: Any, message: str) -> Dict[str, Any]:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [{"type": "text", "text": message}],
                "isError": True,
            },
        }


async def serve_stdio(
    config: VeilConfig,
    *,
    max_sessions: int = 5,
    idle_timeout_sec: float = 300.0,
) -> int:
    """以標準 stdio newline-delimited JSON-RPC 2.0 運行 VeilBrowser MCP Server。"""
    # 確保所有 logging 只輸出到 stderr，絕不污染 stdout JSON-RPC 頻道
    logging.basicConfig(
        stream=sys.stderr,
        level=logging.WARNING,
        format="[veilbrowser-mcp] %(levelname)s %(message)s",
        force=True,
    )
    if hasattr(sys.stdin, "reconfigure"):
        try:
            sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:  # noqa: BLE001
            pass

    server = VeilMcpServer(
        config,
        max_sessions=max_sessions,
        idle_timeout_sec=idle_timeout_sec,
    )
    loop = asyncio.get_running_loop()

    try:
        while True:
            raw_line = await loop.run_in_executor(None, sys.stdin.readline)
            if raw_line == "":
                break
            stripped = raw_line.strip()
            if not stripped:
                continue

            try:
                message = json.loads(stripped)
            except json.JSONDecodeError as exc:
                err = VeilMcpServer._rpc_error(None, -32700, f"JSON 解析失敗：{exc}")
                sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
                sys.stdout.flush()
                continue

            if not isinstance(message, dict):
                err = VeilMcpServer._rpc_error(None, -32600, "JSON-RPC 請求必須為物件")
                sys.stdout.write(json.dumps(err, ensure_ascii=False) + "\n")
                sys.stdout.flush()
                continue

            response = await server.handle_message(message)
            if response is not None:
                sys.stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
                sys.stdout.flush()
    finally:
        await server.shutdown()
    return 0
