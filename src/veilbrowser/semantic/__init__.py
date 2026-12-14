"""低 Token 語意壓縮與互動動作模組匯出。"""

from .actions import SemanticActionExecutor
from .models import ActionResult, PageSnapshot, SemanticElement
from .snapshotter import (
    INTERACTIVE_ROLES,
    SemanticSnapshotter,
    compact_plain_text,
    parse_aria_snapshot_yaml,
)

__all__ = [
    "ActionResult",
    "INTERACTIVE_ROLES",
    "PageSnapshot",
    "SemanticActionExecutor",
    "SemanticElement",
    "SemanticSnapshotter",
    "compact_plain_text",
    "parse_aria_snapshot_yaml",
]
