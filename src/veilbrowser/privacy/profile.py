"""一致性一般日常裝置設定檔產生器（Crowd Blending 理念）。

目標：避免產生殘缺或內部矛盾的瀏覽器參數（特別是「本機直連 IP 國家與時區／語系打架」），
讓每個新 Session 皆呈現自然、常見且與出口地區協調的標準桌面環境。
"""

from __future__ import annotations

import datetime
import locale as sys_locale
import secrets
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from veilbrowser.config.models import PrivacyConfig, ProfileStrategy


@dataclass(frozen=True)
class DeviceProfile:
    """單一 Session 的標準日常裝置參數組合。"""

    profile_id: str
    viewport_width: int
    viewport_height: int
    device_scale_factor: float
    locale: str
    timezone_id: str
    color_scheme: str
    accept_language: str

    def to_playwright_context_kwargs(self) -> Dict[str, object]:
        """轉換為 Playwright new_context() 相容參數字典。"""
        return {
            "viewport": {
                "width": self.viewport_width,
                "height": self.viewport_height,
            },
            "device_scale_factor": self.device_scale_factor,
            "locale": self.locale,
            "timezone_id": self.timezone_id,
            "color_scheme": self.color_scheme,
            "extra_http_headers": {
                "Accept-Language": self.accept_language,
            },
        }


# 常見真實桌面解析度
_COMMON_VIEWPORTS: Tuple[Tuple[int, int, float], ...] = (
    (1366, 768, 1.0),
    (1440, 900, 1.0),
    (1536, 864, 1.0),
    (1280, 720, 1.0),
    (1280, 800, 1.0),
    (1600, 900, 1.0),
)

# 內部一致的 (locale, timezone_id, accept_language) 組合
_CONSISTENT_REGIONS: Tuple[Tuple[str, str, str], ...] = (
    ("zh-TW", "Asia/Taipei", "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7"),
    ("en-US", "America/New_York", "en-US,en;q=0.9"),
    ("en-US", "America/Los_Angeles", "en-US,en;q=0.9"),
    ("en-GB", "Europe/London", "en-GB,en;q=0.9"),
    ("ja-JP", "Asia/Tokyo", "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7"),
)

_LOCALE_TO_ACCEPT_LANG: Dict[str, str] = {
    loc: accept for loc, _, accept in _CONSISTENT_REGIONS
}

# 依本機 UTC 偏移量推斷常見 IANA 時區（相容 Windows CP950 / 無 zoneinfo 資料庫環境）
_UTC_OFFSET_HOURS_TO_REGION: Dict[int, Tuple[str, str, str]] = {
    8: ("zh-TW", "Asia/Taipei", "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7"),
    9: ("ja-JP", "Asia/Tokyo", "ja-JP,ja;q=0.9,en-US;q=0.8,en;q=0.7"),
    0: ("en-GB", "Europe/London", "en-GB,en;q=0.9"),
    -5: ("en-US", "America/New_York", "en-US,en;q=0.9"),
    -4: ("en-US", "America/New_York", "en-US,en;q=0.9"),
    -8: ("en-US", "America/Los_Angeles", "en-US,en;q=0.9"),
    -7: ("en-US", "America/Los_Angeles", "en-US,en;q=0.9"),
}


def detect_host_region() -> Tuple[str, str, str]:
    """偵測本機合理 (locale, timezone_id, accept_language)，避免直連時 IP 與時區打架。"""
    local_tz = datetime.datetime.now().astimezone().tzinfo
    offset = local_tz.utcoffset(datetime.datetime.now()) if local_tz else None
    offset_hours = int(round(offset.total_seconds() / 3600)) if offset else 8

    base_locale, tz_id, accept_lang = _UTC_OFFSET_HOURS_TO_REGION.get(
        offset_hours, ("en-US", "America/New_York", "en-US,en;q=0.9")
    )

    # 僅在系統語系與本機時區區域相容時做微調，避免英文開發機配台灣時區造成矛盾
    try:
        raw_loc = sys_locale.getdefaultlocale()[0] or ""
    except Exception:  # noqa: BLE001
        raw_loc = ""
    norm = raw_loc.replace("_", "-").lower()
    if offset_hours == 8 and (norm.startswith("zh") or "chinese" in norm):
        base_locale = "zh-TW"
        accept_lang = _LOCALE_TO_ACCEPT_LANG["zh-TW"]
    elif offset_hours == 9 and norm.startswith("ja"):
        base_locale = "ja-JP"
        accept_lang = _LOCALE_TO_ACCEPT_LANG["ja-JP"]
    elif offset_hours == 0 and norm.startswith("en-gb"):
        base_locale = "en-GB"
        accept_lang = _LOCALE_TO_ACCEPT_LANG["en-GB"]

    return base_locale, tz_id, accept_lang


class DeviceProfileGenerator:
    """為每次 Session 產生一致且無歷史關聯的一般裝置設定。"""

    def __init__(self, config: PrivacyConfig) -> None:
        self._config = config

    def generate(self) -> DeviceProfile:
        """產生一個新的裝置設定。"""
        if self._config.profile_strategy == ProfileStrategy.FIXED_STANDARD:
            width, height, dpr = _COMMON_VIEWPORTS[0]
            locale, tz, accept_lang = _CONSISTENT_REGIONS[0]
            color_scheme = "light"
        elif self._config.profile_strategy == ProfileStrategy.MATCH_HOST:
            width, height, dpr = secrets.choice(_COMMON_VIEWPORTS)
            locale, tz, accept_lang = detect_host_region()
            color_scheme = "light"
        else:
            width, height, dpr = secrets.choice(_COMMON_VIEWPORTS)
            locale, tz, accept_lang = secrets.choice(_CONSISTENT_REGIONS)
            color_scheme = secrets.choice(["light", "light", "dark"])

        if self._config.locale:
            locale = self._config.locale
            accept_lang = _LOCALE_TO_ACCEPT_LANG.get(
                locale, f"{locale},en-US;q=0.8,en;q=0.7"
            )
        if self._config.timezone_id:
            tz = self._config.timezone_id

        return DeviceProfile(
            profile_id=secrets.token_hex(6),
            viewport_width=width,
            viewport_height=height,
            device_scale_factor=dpr,
            locale=locale,
            timezone_id=tz,
            color_scheme=color_scheme,
            accept_language=accept_lang,
        )

    @staticmethod
    def list_supported_regions() -> List[Tuple[str, str]]:
        """回傳內建支援的 (locale, timezone_id) 一致性組合清單。"""
        return [(loc, tz) for loc, tz, _ in _CONSISTENT_REGIONS]
