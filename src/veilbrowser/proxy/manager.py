"""ProxyManager：統一調度 direct / pool / tor / warp / gateway 與 IP 防撞去重。"""

from __future__ import annotations

import asyncio
import logging
import secrets
import time
from typing import Callable, Coroutine, Dict, List, Optional, Tuple

from veilbrowser.config.models import ProxyConfig, ProxyMode
from veilbrowser.core.exceptions import FatalError, ProxyAcquisitionError
from veilbrowser.proxy.base import ProxyEndpoint, ProxyHealth
from veilbrowser.proxy.ip_guard import ExitIpInfo, IpHistoryGuard, probe_exit_ip
from veilbrowser.proxy.tor import TorController

logger = logging.getLogger(__name__)

HealthProbeFn = Callable[[ProxyEndpoint, float], Coroutine[None, None, Tuple[bool, float]]]
IpProbeFn = Callable[[Optional[ProxyEndpoint], float, bool], Coroutine[None, None, Optional[ExitIpInfo]]]


async def default_tcp_health_probe(
    endpoint: ProxyEndpoint, timeout_sec: float
) -> Tuple[bool, float]:
    """預設輕量 TCP 連線探測，驗證代理節點存活並量測延遲（毫秒）。"""
    start = time.monotonic()
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(endpoint.host, endpoint.port),
            timeout=timeout_sec,
        )
        latency_ms = (time.monotonic() - start) * 1000.0
        return True, latency_ms
    except (OSError, asyncio.TimeoutError):
        return False, 0.0
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def _default_ip_probe(
    endpoint: Optional[ProxyEndpoint],
    timeout_sec: float,
    enforce_remote_dns: bool,
) -> Optional[ExitIpInfo]:
    return await probe_exit_ip(
        endpoint,
        timeout_sec=timeout_sec,
        enforce_remote_dns=enforce_remote_dns,
    )


class ProxyManager:
    """管理每個 Session 的代理分配、輪替、健康檢查、壞點冷卻與 IP 防撞去重。"""

    def __init__(
        self,
        config: ProxyConfig,
        *,
        health_probe: Optional[HealthProbeFn] = None,
        ip_probe: Optional[IpProbeFn] = None,
        ip_guard: Optional[IpHistoryGuard] = None,
    ) -> None:
        self._config = config
        self._health_probe: HealthProbeFn = health_probe or default_tcp_health_probe
        self._ip_probe: IpProbeFn = ip_probe or _default_ip_probe
        self._ip_guard = ip_guard or IpHistoryGuard(
            history_path=config.ip_history_path,
            cooldown_hours=config.ip_cooldown_hours,
        )
        self._tor = TorController(config.tor)
        self._pool: List[ProxyEndpoint] = [
            ProxyEndpoint(raw_url=u, source="pool") for u in config.pool_endpoints
        ]
        self._health: Dict[str, ProxyHealth] = {
            ep.masked_url(): ProxyHealth() for ep in self._pool
        }
        self._rr_index = 0
        self._lock = asyncio.Lock()

    @property
    def mode(self) -> ProxyMode:
        return self._config.mode

    @property
    def enforce_remote_dns(self) -> bool:
        return self._config.enforce_remote_dns

    @property
    def ip_guard(self) -> IpHistoryGuard:
        return self._ip_guard

    async def acquire(self, session_id: Optional[str] = None) -> Optional[ProxyEndpoint]:
        """為單一 Session 取得代理出口；direct 模式回傳 None。"""
        mode = self._config.mode
        if mode == ProxyMode.DIRECT:
            return None

        if mode == ProxyMode.TOR:
            return await self._tor.acquire_fresh_endpoint()

        if mode == ProxyMode.WARP:
            return await self._acquire_warp()

        if mode == ProxyMode.GATEWAY:
            return await self._acquire_gateway(session_id)

        if mode == ProxyMode.POOL:
            return await self._acquire_from_pool()

        raise FatalError(
            f"未知的 Proxy 模式：{mode}",
            module="proxy.manager",
            stage="acquire",
        )

    async def acquire_with_dedup(
        self, session_id: Optional[str] = None
    ) -> Tuple[Optional[ProxyEndpoint], Optional[ExitIpInfo]]:
        """取得代理出口並實測出口 IP；若啟用去重且抽到最近用過的 IP，自動重抽新出口。"""
        if self._config.mode == ProxyMode.DIRECT:
            return None, None

        if not self._config.dedup_recent_ips:
            ep = await self.acquire(session_id=session_id)
            return ep, None

        attempts = max(1, self._config.max_unique_ip_attempts)
        last_ep: Optional[ProxyEndpoint] = None
        last_info: Optional[ExitIpInfo] = None

        for attempt in range(attempts):
            candidate_sid = (
                session_id if (attempt == 0 and session_id) else secrets.token_hex(8)
            )
            ep = await self.acquire(session_id=candidate_sid)
            if ep is None:
                return None, None
            last_ep = ep

            info = await self._ip_probe(
                ep,
                self._config.health_check_timeout_sec,
                self._config.enforce_remote_dns,
            )
            last_info = info
            if info is None:
                if self._config.strict_ip_dedup:
                    raise ProxyAcquisitionError(
                        "strict_ip_dedup=true 時無法確認出口 IP，已拒絕放行以避免碰撞",
                        module="proxy.manager",
                        stage="acquire_with_dedup",
                        context={"endpoint": ep.masked_url()},
                    )
                # 寬容模式（預設）：離線或外部探測不可達時不阻斷瀏覽器啟動
                return ep, None

            if not self._ip_guard.is_recently_used(info.ip):
                self._ip_guard.mark_used(info.ip)
                return ep, info

            logger.info(
                "第 %d/%d 次抽到近期已用過的出口 IP（%s），嘗試重抽全新出口...",
                attempt + 1,
                attempts,
                info.ip,
            )

        if self._config.strict_ip_dedup:
            raise ProxyAcquisitionError(
                f"已重試 {attempts} 次仍抽到近期使用過的出口 IP，依 strict_ip_dedup=true 拒絕放行",
                module="proxy.manager",
                stage="acquire_with_dedup",
                context={"attempts": attempts},
            )

        # 寬容模式：達最大重試次數時放行最後一次健康出口並更新紀錄，避免無限卡死
        if last_info is not None:
            self._ip_guard.mark_used(last_info.ip)
        return last_ep, last_info

    async def check_current_exit(self) -> Dict[str, object]:
        """全面健檢：實測本機直連 IP 與目前代理出口 IP，確認是否成功換 IP 且無洩漏。"""
        direct_info = await self._ip_probe(None, self._config.health_check_timeout_sec, True)
        if self._config.mode == ProxyMode.DIRECT:
            return {
                "mode": self._config.mode.value,
                "ok": direct_info is not None,
                "endpoint": "direct（家庭／本機直連）",
                "direct_ip": direct_info.to_dict() if direct_info else None,
                "exit_ip": direct_info.to_dict() if direct_info else None,
                "ip_changed": False,
                "recently_used": (
                    self._ip_guard.is_recently_used(direct_info.ip)
                    if direct_info
                    else False
                ),
                "history_count": self._ip_guard.active_count(),
            }

        ep = await self.acquire(session_id=f"chk_{secrets.token_hex(4)}")
        exit_info = await self._ip_probe(
            ep,
            self._config.health_check_timeout_sec,
            self._config.enforce_remote_dns,
        )
        ip_changed = bool(
            direct_info and exit_info and direct_info.ip != exit_info.ip
        )
        return {
            "mode": self._config.mode.value,
            "ok": exit_info is not None,
            "endpoint": ep.masked_url() if ep else None,
            "direct_ip": direct_info.to_dict() if direct_info else None,
            "exit_ip": exit_info.to_dict() if exit_info else None,
            "ip_changed": ip_changed,
            "recently_used": (
                self._ip_guard.is_recently_used(exit_info.ip) if exit_info else False
            ),
            "history_count": self._ip_guard.active_count(),
        }

    async def _acquire_warp(self) -> ProxyEndpoint:
        warp_cfg = self._config.warp
        endpoint = ProxyEndpoint(
            raw_url=f"socks5h://{warp_cfg.socks_host}:{warp_cfg.socks_port}",
            source="warp",
        )
        if self._config.health_check_on_acquire:
            ok, latency = await self._health_probe(endpoint, warp_cfg.timeout_sec)
            if not ok:
                raise ProxyAcquisitionError(
                    "找不到本機 Cloudflare WARP 本地代理（請安裝官方 WARP 並執行 "
                    "`warp-cli mode proxy` 與 `warp-cli connect`）",
                    module="proxy.manager",
                    stage="acquire_warp",
                    context={"endpoint": endpoint.masked_url()},
                )
            logger.debug("WARP 本地代理就緒：%s (%.1fms)", endpoint.masked_url(), latency)
        return endpoint

    async def _acquire_gateway(self, session_id: Optional[str]) -> ProxyEndpoint:
        template = self._config.gateway_url_template
        if not template:
            raise FatalError(
                "gateway 模式需要設定 proxy.gateway_url_template（或在 .env 設定 VEIL_PROXY_GATEWAY）",
                module="proxy.manager",
                stage="acquire_gateway",
            )
        token = session_id or secrets.token_hex(8)
        url = template.replace("{session_id}", token)
        endpoint = ProxyEndpoint(raw_url=url, source="gateway")
        if self._config.health_check_on_acquire:
            ok, latency = await self._health_probe(
                endpoint, self._config.health_check_timeout_sec
            )
            if not ok:
                raise ProxyAcquisitionError(
                    "動態代理閘道健康檢查失敗",
                    module="proxy.manager",
                    stage="acquire_gateway",
                    context={"endpoint": endpoint.masked_url()},
                )
            logger.debug("Gateway 代理就緒：%s (%.1fms)", endpoint.masked_url(), latency)
        return endpoint

    async def _acquire_from_pool(self) -> ProxyEndpoint:
        if not self._pool:
            raise ProxyAcquisitionError(
                "pool 模式未設定任何代理節點（請在 .env 設定 VEIL_PROXY_POOL 或 config/default.yaml）",
                module="proxy.manager",
                stage="acquire_pool",
            )

        async with self._lock:
            total = len(self._pool)
            candidates: List[ProxyEndpoint] = []
            for offset in range(total):
                ep = self._pool[(self._rr_index + offset) % total]
                if not self._health[ep.masked_url()].is_in_cooldown():
                    candidates.append(ep)
            if not candidates:
                candidates = [
                    self._pool[(self._rr_index + offset) % total]
                    for offset in range(total)
                ]
            self._rr_index = (self._rr_index + 1) % total

        for ep in candidates:
            key = ep.masked_url()
            if not self._config.health_check_on_acquire:
                return ep
            ok, latency = await self._health_probe(
                ep, self._config.health_check_timeout_sec
            )
            if ok:
                self._health[key].record_success(latency)
                logger.debug("Pool 代理就緒：%s (%.1fms)", key, latency)
                return ep
            self._health[key].record_failure(self._config.failure_cooldown_sec)
            logger.warning("Pool 代理健檢失敗，已暫時冷卻：%s", key)

        raise ProxyAcquisitionError(
            "代理池中目前沒有可通過健康檢查的節點",
            module="proxy.manager",
            stage="acquire_pool",
            context={"pool_size": len(self._pool)},
        )

    def report_failure(self, endpoint: ProxyEndpoint) -> None:
        """當 Session 執行期間代理失敗時回報冷卻。"""
        key = endpoint.masked_url()
        if key in self._health:
            self._health[key].record_failure(self._config.failure_cooldown_sec)

    def get_pool_snapshot(self) -> Dict[str, Dict[str, object]]:
        """輸出目前代理池健康狀態（安全遮罩後）。"""
        return {
            key: {
                "consecutive_failures": h.consecutive_failures,
                "last_latency_ms": h.last_latency_ms,
                "in_cooldown": h.is_in_cooldown(),
            }
            for key, h in self._health.items()
        }
