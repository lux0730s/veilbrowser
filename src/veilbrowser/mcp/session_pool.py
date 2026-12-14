"""MCP 多會話生命週期池：控管並發上限（含預佔位防 Race）、閒置自動回收與結束全量清理。"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional

from veilbrowser.agent.client import VeilBrowserClient
from veilbrowser.config.models import PrivacyMode, VeilConfig
from veilbrowser.core.exceptions import FatalError, RetryableError
from veilbrowser.core.session import EphemeralSession

logger = logging.getLogger(__name__)


@dataclass
class _ManagedEntry:
    session_id: str
    client: VeilBrowserClient
    session_cm: Any
    session: EphemeralSession
    created_at: float
    last_active_at: float


class McpSessionPool:
    """管理 AI Agent 透過 MCP 開啟的多個獨立無痕訪客會話。

    安全防護：
    - 透過鎖內預佔位（_pending_count）嚴格保證活躍＋啟動中會話絕不超過 max_sessions。
    - 自動淘汰超過 idle_timeout_sec 未操作的閒置會話並銷毀暫存目錄。
    - close_all() 保證 Server 退出時零殘留瀏覽器行程。
    """

    def __init__(
        self,
        base_config: VeilConfig,
        *,
        max_sessions: int = 5,
        idle_timeout_sec: float = 300.0,
        client_factory: Optional[Callable[[VeilConfig], Any]] = None,
    ) -> None:
        self._base_config = base_config
        self._max_sessions = max(1, int(max_sessions))
        self._idle_timeout_sec = max(10.0, float(idle_timeout_sec))
        self._client_factory = client_factory or VeilBrowserClient
        self._entries: Dict[str, _ManagedEntry] = {}
        self._pending_count = 0
        self._lock = asyncio.Lock()

    @property
    def active_count(self) -> int:
        return len(self._entries)

    @property
    def pending_count(self) -> int:
        return self._pending_count

    async def reap_idle_sessions(self) -> List[str]:
        """回收所有已超過閒置時間的孤兒會話。"""
        now = time.monotonic()
        expired_ids: List[str] = []
        async with self._lock:
            for sid, entry in list(self._entries.items()):
                if (now - entry.last_active_at) >= self._idle_timeout_sec:
                    expired_ids.append(sid)

        for sid in expired_ids:
            logger.info("回收閒置逾時之 MCP 會話：%s", sid)
            await self.close_session(sid)
        return expired_ids

    async def create_session(
        self,
        *,
        headless: Optional[bool] = None,
        bandwidth_saver: Optional[bool] = None,
        no_adblock: bool = False,
        strict_mode: bool = False,
    ) -> EphemeralSession:
        """開啟一個全新無痕訪客會話並納入池中管理（鎖內預佔位防並發超開）。"""
        await self.reap_idle_sessions()

        async with self._lock:
            if (len(self._entries) + self._pending_count) >= self._max_sessions:
                raise RetryableError(
                    f"已達同時活躍會話上限（{self._max_sessions}），請先呼叫 veil_close_session 關閉舊會話",
                    module="mcp.session_pool",
                    stage="create_session",
                    context={
                        "active_sessions": list(self._entries.keys()),
                        "pending_count": self._pending_count,
                    },
                )
            self._pending_count += 1

        cfg = self._base_config.model_copy(deep=True)
        if headless is not None:
            cfg.engine.headless = bool(headless)
        if bandwidth_saver is not None:
            cfg.privacy.bandwidth_saver = bool(bandwidth_saver)
        if no_adblock:
            cfg.privacy.block_trackers = False
        if strict_mode:
            cfg.privacy.mode = PrivacyMode.STRICT

        client = self._client_factory(cfg)
        try:
            await client.start()
            session_cm = client.new_fresh_session()
            try:
                session = await session_cm.__aenter__()
            except Exception:
                await client.close()
                raise

            now = time.monotonic()
            entry = _ManagedEntry(
                session_id=session.session_id,
                client=client,
                session_cm=session_cm,
                session=session,
                created_at=now,
                last_active_at=now,
            )
            async with self._lock:
                self._entries[session.session_id] = entry
                self._pending_count -= 1
            return session
        except Exception:
            async with self._lock:
                self._pending_count = max(0, self._pending_count - 1)
            raise

    async def get_session(self, session_id: str) -> EphemeralSession:
        """依 session_id 取得活躍會話並更新最後活動時間。"""
        await self.reap_idle_sessions()
        async with self._lock:
            entry = self._entries.get(session_id)
            if entry is None:
                raise FatalError(
                    f"找不到活躍會話：{session_id}（可能已關閉或閒置逾時回收）",
                    module="mcp.session_pool",
                    stage="get_session",
                    context={"active_sessions": list(self._entries.keys())},
                )
            entry.last_active_at = time.monotonic()
            return entry.session

    async def close_session(self, session_id: str) -> bool:
        """立即關閉並徹底銷毀指定會話之瀏覽器與暫存目錄（冪等）。"""
        async with self._lock:
            entry = self._entries.pop(session_id, None)
        if entry is None:
            return False

        try:
            await entry.session_cm.__aexit__(None, None, None)
        finally:
            await entry.client.close()
        return True

    async def close_all(self) -> int:
        """關閉全部活躍會話（用於 MCP Server 結束清理）。"""
        async with self._lock:
            sids = list(self._entries.keys())
        closed = 0
        for sid in sids:
            if await self.close_session(sid):
                closed += 1
        return closed
