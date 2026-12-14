"""出口 IP 實測探測器與本機 SHA-256 IP 防撞去重守門員。"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Optional

import httpx

from veilbrowser.proxy.base import ProxyEndpoint

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class ExitIpInfo:
    """出口 IP 與地理位置實測結果。"""

    ip: str
    country: str = ""
    region: str = ""
    city: str = ""
    timezone: str = ""
    isp: str = ""
    latency_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _fetch_json_sync_via_requests(
    url: str,
    proxy_url: Optional[str],
    timeout_sec: float,
) -> Dict[str, Any]:
    """支援 SOCKS5/SOCKS5h 的同步請求備援（利用已安裝之 requests + PySocks）。"""
    import requests  # type: ignore[import-untyped]

    proxies = {"http": proxy_url, "https": proxy_url} if proxy_url else None
    resp = requests.get(
        url,
        proxies=proxies,
        timeout=timeout_sec,
        headers={"Accept": "application/json"},
    )
    resp.raise_for_status()
    data = resp.json()
    return data if isinstance(data, dict) else {}


async def _fetch_json(
    url: str,
    proxy_url: Optional[str],
    timeout_sec: float,
) -> Dict[str, Any]:
    if proxy_url and proxy_url.lower().startswith("socks"):
        return await asyncio.to_thread(
            _fetch_json_sync_via_requests, url, proxy_url, timeout_sec
        )
    async with httpx.AsyncClient(
        proxy=proxy_url,
        timeout=timeout_sec,
        follow_redirects=True,
    ) as client:
        resp = await client.get(url, headers={"Accept": "application/json"})
        resp.raise_for_status()
        data = resp.json()
        return data if isinstance(data, dict) else {}


async def probe_exit_ip(
    endpoint: Optional[ProxyEndpoint],
    *,
    timeout_sec: float = 8.0,
    enforce_remote_dns: bool = True,
) -> Optional[ExitIpInfo]:
    """透過指定代理（或直連）實測目前對外公網 IP 與所在地區。"""
    proxy_url = (
        endpoint.to_httpx_url(enforce_remote_dns=enforce_remote_dns)
        if endpoint is not None
        else None
    )

    # 第一優先：含地區／時區／ISP 的免金鑰探測端點
    start = time.monotonic()
    try:
        data = await _fetch_json("https://ipwho.is/", proxy_url, timeout_sec)
        ip = str(data.get("ip", "")).strip()
        if ip and data.get("success", True) is not False:
            tz_info = data.get("timezone")
            tz_id = tz_info.get("id", "") if isinstance(tz_info, dict) else str(tz_info or "")
            conn_info = data.get("connection")
            isp = conn_info.get("isp", "") if isinstance(conn_info, dict) else ""
            return ExitIpInfo(
                ip=ip,
                country=str(data.get("country_code") or data.get("country") or ""),
                region=str(data.get("region") or ""),
                city=str(data.get("city") or ""),
                timezone=tz_id,
                isp=str(isp),
                latency_ms=round((time.monotonic() - start) * 1000.0, 1),
            )
    except Exception as exc:  # noqa: BLE001
        logger.debug("主 IP 探測端點 ipwho.is 失敗，切換備援：%s", exc)

    # 備援：僅回傳純 IP 的極輕量端點
    start = time.monotonic()
    try:
        data = await _fetch_json(
            "https://api.ipify.org?format=json", proxy_url, timeout_sec
        )
        ip = str(data.get("ip", "")).strip()
        if ip:
            return ExitIpInfo(
                ip=ip,
                latency_ms=round((time.monotonic() - start) * 1000.0, 1),
            )
    except Exception as exc:  # noqa: BLE001
        logger.debug("備援 IP 探測端點 api.ipify.org 失敗：%s", exc)

    return None


class IpHistoryGuard:
    """以 SHA-256 雜湊記錄近期使用過之出口 IP，避免代理商重複配發相同 IP 觸發風控。"""

    def __init__(
        self,
        history_path: str | Path = "logs/ip_history.json",
        *,
        cooldown_hours: float = 24.0,
    ) -> None:
        self._path = Path(history_path)
        self._cooldown_sec = max(60.0, float(cooldown_hours) * 3600.0)
        self._entries: Dict[str, float] = {}
        self._load()

    @staticmethod
    def hash_ip(ip: str) -> str:
        return hashlib.sha256(ip.strip().encode("utf-8")).hexdigest()[:24]

    def _load(self) -> None:
        if not self._path.is_file():
            self._entries = {}
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._entries = {
                    str(k): float(v)
                    for k, v in raw.items()
                    if isinstance(v, (int, float))
                }
        except Exception as exc:  # noqa: BLE001
            logger.warning("讀取 IP 歷史檔失敗，已重置：%s", exc)
            self._entries = {}
        self._prune()

    def _prune(self, now: Optional[float] = None) -> None:
        current = time.time() if now is None else now
        cutoff = current - self._cooldown_sec
        self._entries = {k: ts for k, ts in self._entries.items() if ts >= cutoff}

    def _save(self) -> None:
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._path.write_text(
                json.dumps(self._entries, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except OSError as exc:
            logger.warning("寫入 IP 歷史檔失敗：%s", exc)

    def is_recently_used(self, ip: str, *, now: Optional[float] = None) -> bool:
        self._prune(now=now)
        return self.hash_ip(ip) in self._entries

    def mark_used(self, ip: str, *, now: Optional[float] = None) -> None:
        current = time.time() if now is None else now
        self._prune(now=current)
        self._entries[self.hash_ip(ip)] = current
        self._save()

    def active_count(self) -> int:
        self._prune()
        return len(self._entries)

    def clear(self) -> None:
        self._entries = {}
        if self._path.exists():
            try:
                self._path.unlink()
            except OSError:
                pass
