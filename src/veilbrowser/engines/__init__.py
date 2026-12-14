"""瀏覽器引擎適配層公開匯出。"""

from .base import BrowserEngineAdapter, EphemeralHandle
from .camoufox_engine import CamoufoxEngineAdapter
from .factory import create_and_start_engine
from .playwright_engine import PlaywrightEngineAdapter, build_firefox_privacy_prefs

__all__ = [
    "BrowserEngineAdapter",
    "CamoufoxEngineAdapter",
    "EphemeralHandle",
    "PlaywrightEngineAdapter",
    "build_firefox_privacy_prefs",
    "create_and_start_engine",
]
