"""核心例外與會話管理模組匯出。"""

from .exceptions import (
    ElementNotFoundError,
    EngineUnavailableError,
    FatalError,
    NavigationTimeoutError,
    ProxyAcquisitionError,
    RetryableError,
    SecurityViolationError,
    VeilBrowserError,
)
from .session import EphemeralSession

__all__ = [
    "ElementNotFoundError",
    "EngineUnavailableError",
    "EphemeralSession",
    "FatalError",
    "NavigationTimeoutError",
    "ProxyAcquisitionError",
    "RetryableError",
    "SecurityViolationError",
    "VeilBrowserError",
]
