"""引擎工廠：依設定建立指定引擎，並在允許時自動安全降級至標準 Firefox。"""

from __future__ import annotations

import logging

from veilbrowser.config.models import EngineBackend, VeilConfig
from veilbrowser.core.exceptions import EngineUnavailableError
from veilbrowser.engines.base import BrowserEngineAdapter
from veilbrowser.engines.camoufox_engine import CamoufoxEngineAdapter
from veilbrowser.engines.playwright_engine import PlaywrightEngineAdapter

logger = logging.getLogger(__name__)


async def create_and_start_engine(config: VeilConfig) -> BrowserEngineAdapter:
    """建立並啟動瀏覽器引擎適配器；若 Camoufox 不可用且啟用降級，自動切至標準 Firefox。"""
    backend = config.engine.backend
    if backend == EngineBackend.CAMOUFOX:
        adapter: BrowserEngineAdapter = CamoufoxEngineAdapter(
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
        backend=backend,
        enforce_remote_dns=config.proxy.enforce_remote_dns,
    )
    await adapter.start()
    return adapter
