"""引擎工廠：依設定建立指定引擎，並在允許時自動安全降級至標準 Firefox。"""

from __future__ import annotations

import logging

from veilbrowser.config.models import EngineBackend, VeilConfig
from veilbrowser.core.exceptions import EngineUnavailableError
from veilbrowser.engines.base import BrowserEngineAdapter
from veilbrowser.engines.camoufox_engine import (
    CamoufoxEngineAdapter,
    check_camoufox_status,
)
from veilbrowser.engines.playwright_engine import PlaywrightEngineAdapter

logger = logging.getLogger(__name__)


def resolve_effective_backend(configured: EngineBackend) -> EngineBackend:
    """依本機實際就緒狀態解析最終會啟用的引擎（auto 優先選已就緒之 Camoufox，否則無痛選 Firefox）。"""
    if configured == EngineBackend.AUTO:
        status = check_camoufox_status()
        return EngineBackend.CAMOUFOX if status["binary_ready"] else EngineBackend.FIREFOX
    return configured


async def create_and_start_engine(config: VeilConfig) -> BrowserEngineAdapter:
    """建立並啟動瀏覽器引擎適配器；支援 auto 自動選擇與安全降級至標準 Firefox。"""
    backend = config.engine.backend
    effective = resolve_effective_backend(backend)

    if backend == EngineBackend.AUTO and effective == EngineBackend.FIREFOX:
        logger.info("backend=auto：本機尚未安裝 Camoufox 本體，直接啟用標準 Playwright Firefox。")
        adapter: BrowserEngineAdapter = PlaywrightEngineAdapter(
            engine_config=config.engine,
            privacy_config=config.privacy,
            backend=EngineBackend.FIREFOX,
            enforce_remote_dns=config.proxy.enforce_remote_dns,
        )
        await adapter.start()
        return adapter

    if effective == EngineBackend.CAMOUFOX:
        adapter = CamoufoxEngineAdapter(
            engine_config=config.engine,
            privacy_config=config.privacy,
            enforce_remote_dns=config.proxy.enforce_remote_dns,
        )
        try:
            await adapter.start()
            return adapter
        except EngineUnavailableError as exc:
            if not config.engine.fallback_to_standard:
                raise
            logger.warning(
                "Camoufox 尚未就緒，依 fallback_to_standard=true 安全降級為標準 Firefox：%s",
                exc,
            )
            fallback = PlaywrightEngineAdapter(
                engine_config=config.engine,
                privacy_config=config.privacy,
                backend=EngineBackend.FIREFOX,
                enforce_remote_dns=config.proxy.enforce_remote_dns,
            )
            await fallback.start()
            return fallback

    adapter = PlaywrightEngineAdapter(
        engine_config=config.engine,
        privacy_config=config.privacy,
        backend=effective,
        enforce_remote_dns=config.proxy.enforce_remote_dns,
    )
    await adapter.start()
    return adapter
