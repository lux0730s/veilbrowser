"""瀏覽器引擎抽象契約（所有開源瀏覽器核心的安全嫁接隔離邊界）。"""

from __future__ import annotations

import asyncio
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


async def remove_dir_with_retry(
    path: Optional[Path],
    *,
    retries: int = 3,
    delay_sec: float = 0.15,
) -> tuple[bool, Optional[str]]:
    """帶短退避重試地刪除暫存目錄（處理 Windows 瀏覽器關閉後短暫檔案鎖）。

    回傳 (是否已徹底不存在, 最後錯誤訊息)。
    """
    if path is None or not path.exists():
        return True, None

    last_err: Optional[str] = None
    for attempt in range(max(1, retries)):
        try:
            shutil.rmtree(path, ignore_errors=False)
            if not path.exists():
                return True, None
        except OSError as exc:
            last_err = str(exc)
        if attempt + 1 < retries:
            await asyncio.sleep(delay_sec * (attempt + 1))

    return (not path.exists()), last_err


@dataclass
class EphemeralHandle:
    """單次無痕隔離會話的底層控制柄，負責追蹤與 fail-closed 清理所有暫存資源。"""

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
    _context_closed: bool = field(default=False, repr=False)
    closed: bool = False
    cleanup_failed: bool = False
    context_close_failed: bool = False

    async def close(self) -> bool:
        """冪等釋放頁面、瀏覽器上下文與暫存目錄；僅在上下文關閉且暫存清空時回傳 True。"""
        errors: list[str] = []

        if not self._context_closed:
            try:
                if self._close_callback is not None:
                    await self._close_callback()
                elif self.context is not None:
                    await self.context.close()
                self._context_closed = True
                self.context_close_failed = False
            except Exception as exc:  # noqa: BLE001 - 記錄關閉失敗但不阻斷後續暫存清理
                self.context_close_failed = True
                errors.append(f"context close failed: {exc}")

        if self.temp_dir is not None and self.temp_dir.exists():
            removed, rm_err = await remove_dir_with_retry(self.temp_dir)
            if not removed:
                self.cleanup_failed = True
                errors.append(f"temp_dir cleanup failed ({self.temp_dir}): {rm_err}")
            else:
                self.cleanup_failed = False
        else:
            self.cleanup_failed = False

        self.closed = (
            self._context_closed
            and not self.cleanup_failed
            and not self.context_close_failed
        )

        if errors:
            logger.warning(
                "Session %s 資源清理異常：%s",
                self.session_id,
                "; ".join(errors),
            )
        return self.closed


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
