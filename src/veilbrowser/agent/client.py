"""VeilBrowserClient：給 AI Agent、SDK 與 CLI 使用的統一高階門面。"""

from __future__ import annotations

import logging
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator, Optional

from veilbrowser.config.models import EngineBackend, VeilConfig
from veilbrowser.core.exceptions import EngineUnavailableError
from veilbrowser.core.session import EphemeralSession
from veilbrowser.engines.base import BrowserEngineAdapter
from veilbrowser.engines.factory import create_and_start_engine
from veilbrowser.engines.playwright_engine import PlaywrightEngineAdapter
from veilbrowser.privacy.interceptor import PrivacyInterceptor, TrackerRuleMatcher
from veilbrowser.privacy.profile import DeviceProfileGenerator
from veilbrowser.profiles.manager import ProfileManager
from veilbrowser.proxy.manager import ProxyManager
from veilbrowser.semantic.actions import SemanticActionExecutor
from veilbrowser.semantic.snapshotter import SemanticSnapshotter

logger = logging.getLogger(__name__)

logger = logging.getLogger(__name__)


class VeilBrowserClient:
    """管理瀏覽器引擎生命週期並按需核發「全新無痕訪客」Session。"""

    def __init__(
        self,
        config: Optional[VeilConfig] = None,
        *,
        engine: Optional[BrowserEngineAdapter] = None,
        proxy_manager: Optional[ProxyManager] = None,
    ) -> None:
        self._config = config or VeilConfig()
        self._engine = engine
        self._owns_engine = engine is None
        self._proxy_manager = proxy_manager or ProxyManager(self._config.proxy)
        self._profile_gen = DeviceProfileGenerator(self._config.privacy)
        self._snapshotter = SemanticSnapshotter(self._config.semantic)
        self._actions = SemanticActionExecutor()

        # 預載追蹤器規則於記憶體，避免每個新 Session 重複讀檔
        if (
            self._config.privacy.block_trackers
            and self._config.privacy.tracker_rules_path
        ):
            self._tracker_matcher = TrackerRuleMatcher.from_file(
                self._config.privacy.tracker_rules_path
            )
        else:
            self._tracker_matcher = TrackerRuleMatcher([])

    @classmethod
    def from_yaml(cls, path: str | Path) -> "VeilBrowserClient":
        return cls(config=VeilConfig.from_yaml(path))

    @property
    def config(self) -> VeilConfig:
        return self._config

    @property
    def proxy_manager(self) -> ProxyManager:
        return self._proxy_manager

    @property
    def tracker_rule_count(self) -> int:
        return self._tracker_matcher.rule_count

    async def start(self) -> None:
        """啟動底層瀏覽器引擎（冪等）。"""
        if self._engine is None:
            self._engine = await create_and_start_engine(self._config)
        else:
            await self._engine.start()

    async def close(self) -> None:
        """安全關閉底層瀏覽器引擎與回收所有行程（冪等）。"""
        if self._engine is not None and self._owns_engine:
            await self._engine.stop()
            self._engine = None

    async def __aenter__(self) -> "VeilBrowserClient":
        await self.start()
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.close()

    @asynccontextmanager
    async def new_fresh_session(self) -> AsyncIterator[EphemeralSession]:
        """建立一個全新、零歷史關聯的無痕訪客會話；離開 with 區塊立即徹底銷毀。"""
        if self._engine is None:
            await self.start()
        assert self._engine is not None

        session_id = EphemeralSession.new_session_id()
        profile = self._profile_gen.generate()
        proxy, exit_ip_info = await self._proxy_manager.acquire_with_dedup(
            session_id=session_id
        )
        interceptor = PrivacyInterceptor(
            self._config.privacy,
            matcher=self._tracker_matcher,
        )

        try:
            handle = await self._engine.create_ephemeral_handle(
                session_id=session_id,
                profile=profile,
                proxy=proxy,
                interceptor=interceptor,
            )
        except EngineUnavailableError as exc:
            if (
                self._engine.backend == EngineBackend.CAMOUFOX
                and self._config.engine.fallback_to_standard
                and self._owns_engine
            ):
                logger.warning(
                    "Camoufox 建立會話失敗，依 fallback_to_standard=true 切換至標準 Firefox：%s",
                    exc,
                )
                try:
                    await self._engine.stop()
                except Exception:  # noqa: BLE001
                    pass
                fallback = PlaywrightEngineAdapter(
                    engine_config=self._config.engine,
                    privacy_config=self._config.privacy,
                    backend=EngineBackend.FIREFOX,
                    enforce_remote_dns=self._config.proxy.enforce_remote_dns,
                )
                await fallback.start()
                self._engine = fallback
                handle = await self._engine.create_ephemeral_handle(
                    session_id=session_id,
                    profile=profile,
                    proxy=proxy,
                    interceptor=interceptor,
                )
            else:
                raise
        handle.exit_ip_info = exit_ip_info
        session = EphemeralSession(
            handle=handle,
            config=self._config,
            snapshotter=self._snapshotter,
            action_executor=self._actions,
        )
        try:
            yield session
        finally:
            await session.close()

    @asynccontextmanager
    async def open_profile_session(
        self,
        profile_name: str,
        *,
        profiles_dir: Optional[str | Path] = None,
        category: Optional[str] = None,
    ) -> AsyncIterator[EphemeralSession]:
        """開啟具名持久空間（保留書籤、登入狀態與獨立 Cookie；關閉視窗保留資料不刪除）。"""
        if self._engine is None:
            await self.start()
        assert self._engine is not None

        pm = ProfileManager(base_dir=profiles_dir)
        ws_profile = pm.get_or_create(
            profile_name,
            category=category,
            backend=self._engine.backend.value,
        )
        session_id = f"prof_{ws_profile.name}"
        device_profile = self._profile_gen.generate()
        proxy, exit_ip_info = await self._proxy_manager.acquire_with_dedup(
            session_id=session_id
        )
        interceptor = PrivacyInterceptor(
            self._config.privacy,
            matcher=self._tracker_matcher,
        )
        handle = await self._engine.create_persistent_handle(
            session_id=session_id,
            profile_name=ws_profile.name,
            user_data_dir=ws_profile.data_dir,
            profile=device_profile,
            proxy=proxy,
            interceptor=interceptor,
        )
        handle.exit_ip_info = exit_ip_info
        session = EphemeralSession(
            handle=handle,
            config=self._config,
            snapshotter=self._snapshotter,
            action_executor=self._actions,
        )
        try:
            yield session
        finally:
            await session.close()
