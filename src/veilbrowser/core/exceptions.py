"""VeilBrowser 分級例外系統：明確區分可重試錯誤、不可恢復錯誤與安全紅線錯誤。"""

from __future__ import annotations

from typing import Any, Dict, Optional


class VeilBrowserError(Exception):
    """所有 VeilBrowser 例外的基底類別，保留除錯上下文（不含機密與憑證）。"""

    retryable: bool = False

    def __init__(
        self,
        message: str,
        *,
        module: str = "veilbrowser",
        stage: str = "unknown",
        context: Optional[Dict[str, Any]] = None,
        cause: Optional[BaseException] = None,
    ) -> None:
        self.module = module
        self.stage = stage
        self.context = context or {}
        self.cause = cause
        detail = f"[{module}:{stage}] {message}"
        if self.context:
            safe_ctx = ", ".join(f"{k}={v!r}" for k, v in self.context.items())
            detail = f"{detail} ({safe_ctx})"
        super().__init__(detail)


class RetryableError(VeilBrowserError):
    """暫時性可重試錯誤（如網路逾時、單一 Proxy 節點失效、短暫元素未就緒）。"""

    retryable = True


class FatalError(VeilBrowserError):
    """不可恢復錯誤（如設定錯誤、缺少必要核心引擎且停用降級、不支援的動作）。"""

    retryable = False


class SecurityViolationError(FatalError):
    """安全或隱私邊界違規（如不安全的代理協定、非法 URL 協定、憑證洩漏風險）。"""


class EngineUnavailableError(FatalError):
    """指定瀏覽器核心未安裝或啟動失敗。"""


class ProxyAcquisitionError(RetryableError):
    """無法取得可用的健康代理出口節點。"""


class NavigationTimeoutError(RetryableError):
    """網頁載入或導覽超時。"""


class ElementNotFoundError(RetryableError):
    """指定的語意元素編號（如 @e1）在目前快照中不存在或已失效。"""
