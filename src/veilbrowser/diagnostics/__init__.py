"""即時診斷與網站錯誤反饋模組匯出。"""

from .collector import (
    FeedbackCollector,
    FeedbackEvent,
    detect_json_business_error,
    sanitize_snippet,
    sanitize_url,
)

__all__ = [
    "FeedbackCollector",
    "FeedbackEvent",
    "detect_json_business_error",
    "sanitize_snippet",
    "sanitize_url",
]
