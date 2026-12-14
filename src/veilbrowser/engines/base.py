"""瀏覽器引擎抽象契約（所有開源瀏覽器核心的安全嫁接隔離邊界）。"""

from __future__ import annotations

import logging
import shutil
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from veilbrowser.config.models import EngineBackend
from veilbrowser.privacy.interceptor import PrivacyInterceptor
from veilbrowser.privacy.profile import DeviceProfile
from veilbrowser.proxy.base import ProxyEndpoint

logger = logging.getLogger(__name__)


@dataclass
class EphemeralHandle:
    """單次無痕隔離會話的底層控制柄，負責追蹤與強制清理所有暫存資源。"""

    session_id: str
    backend_used: EngineBackend
    page: Any
    context: Any
    profile: DeviceProfile
    proxy: Optional[ProxyEndpoint]
    interceptor: PrivacyInterceptor
    exit_ip_info: Optional[Any] = None
    temp_dir: Optional[Path] = None
    profile_name: Optional[str] = None
    _close_callback: Optional[Any] = field(default=None, repr=False)
    closed: bool = False

    async def close(self) -> None:
        """冪等釋放頁面、瀏覽器上下文、獨立行程（若有）與暫存目錄。"""
        if self.closed:
            return
        self.closed = True
        errors: list[str] = []

        try:
            if self._close_callback is not None:
                await self._close_callback()
            elif self.context is not None:
                await self.context.close()
        except Exception as exc:  # noqa: BLE001 - 清理階段記錄錯誤但不阻斷後續目錄刪除
            errors.append(f"context close failed: {exc}")

        if self.temp_dir is not None and self.temp_dir.exists():
            try:
                shutil.rmtree(self.temp_dir, ignore_errors=False)
            except OSError as exc:
                # Windows 上檔案句柄可能延遲釋放，改用 ignore_errors 再清理一次並記錄警示
                shutil.rmtree(self.temp_dir, ignore_errors=True)
                errors.append(f"temp_dir cleanup warning ({self.temp_dir}): {exc}")

        if errors:
            logger.warning(
                "Session %s 資源清理過程出現非致命警示：%s",
                self.session_id,
                "; ".join(errors),
            )


class BrowserEngineAdapter(ABC):
    """所有第三方瀏覽器核心必須實作的統一介面。"""

    @property
    @abstractmethod
    def backend(self) -> EngineBackend:
        """回傳此適配器對應的引擎類型。"""

    @abstractmethod
    async def start(self) -> None:
        """初始化引擎資源（可冪等呼叫）。"""

    @abstractmethod
    async def create_ephemeral_handle(
        self,
        *,
        session_id: str,
        profile: DeviceProfile,
        proxy: Optional[ProxyEndpoint],
        interceptor: PrivacyInterceptor,
    ) -> EphemeralHandle:
        """建立一個全新、零歷史殘留且用完即毀的瀏覽器會話控制柄。"""

    async def create_persistent_handle(
        self,
        *,
        session_id: str,
        profile_name: str,
        user_data_dir: Path,
        profile: DeviceProfile,
        proxy: Optional[ProxyEndpoint],
        interceptor: PrivacyInterceptor,
    ) -> EphemeralHandle:
        """建立一個保留書籤、登入狀態與設定的具名持久空間控制柄（關閉時絕不刪資料夾）。"""
        raise NotImplementedError(f"引擎 {self.backend.value} 尚未實作持久空間支援")

    @abstractmethod
    async def stop(self) -> None:
        """安全關閉整個引擎並回收所有背景行程（可冪等呼叫）。"""
