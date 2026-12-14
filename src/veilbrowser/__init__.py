"""VeilBrowser — 低成本 AI Agent 專用隱私瀏覽器引擎。"""

from veilbrowser.agent.client import VeilBrowserClient
from veilbrowser.config.models import (
    EngineBackend,
    PrivacyConfig,
    ProfileStrategy,
    ProxyConfig,
    ProxyMode,
    SemanticConfig,
    VeilConfig,
)
from veilbrowser.core.session import EphemeralSession
from veilbrowser.semantic.models import ActionResult, PageSnapshot, SemanticElement

__all__ = [
    "ActionResult",
    "EngineBackend",
    "EphemeralSession",
    "PageSnapshot",
    "PrivacyConfig",
    "ProfileStrategy",
    "ProxyConfig",
    "ProxyMode",
    "SemanticConfig",
    "SemanticElement",
    "VeilBrowserClient",
    "VeilConfig",
]
