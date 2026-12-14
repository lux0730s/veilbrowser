"""本機 Tor 出口控制器（自動偵測 9050 / Tor Browser 9150 埠與 NEWNYM 換線）。"""

from __future__ import annotations

import asyncio
import logging
from typing import List, Optional

from veilbrowser.config.models import TorConfig
from veilbrowser.core.exceptions import ProxyAcquisitionError
from veilbrowser.proxy.base import ProxyEndpoint

logger = logging.getLogger(__name__)


class TorController:
    """純 Python asyncio 實作的輕量 Tor 控制器，零第三方額外依賴。"""

    def __init__(self, config: TorConfig) -> None:
        self._config = config

    def candidate_socks_ports(self) -> List[int]:
        ports: List[int] = [self._config.socks_port]
        for p in self._config.fallback_socks_ports:
            if p not in ports:
                ports.append(p)
        return ports

    def get_endpoint(self, port: Optional[int] = None) -> ProxyEndpoint:
        """回傳本機 Tor SOCKS5h 代理端點。"""
        actual_port = port or self._config.socks_port
        return ProxyEndpoint(
            raw_url=f"socks5h://{self._config.socks_host}:{actual_port}",
            source="tor",
        )

    async def check_port_alive(self, port: int, timeout_sec: float = 3.0) -> bool:
        """檢查本機指定 Tor SOCKS5 連接埠是否處於監聽狀態。"""
        try:
            _, writer = await asyncio.wait_for(
                asyncio.open_connection(self._config.socks_host, port),
                timeout=timeout_sec,
            )
            writer.close()
            await writer.wait_closed()
            return True
        except (OSError, asyncio.TimeoutError):
            return False

    async def find_alive_socks_port(self, timeout_sec: float = 3.0) -> Optional[int]:
        """依序檢查主埠（9050）與 Tor Browser 備援埠（9150）。"""
        for port in self.candidate_socks_ports():
            if await self.check_port_alive(port, timeout_sec=timeout_sec):
                return port
        return None

    async def check_socks_alive(self, timeout_sec: float = 3.0) -> bool:
        return (await self.find_alive_socks_port(timeout_sec=timeout_sec)) is not None

    async def request_new_circuit(self) -> bool:
        """透過 Tor ControlPort 發送 SIGNAL NEWNYM，請求切換全新出口電路。"""
        timeout = self._config.control_timeout_sec
        writer: asyncio.StreamWriter | None = None
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    self._config.control_host, self._config.control_port
                ),
                timeout=timeout,
            )
            auth_cmd = (
                f'AUTHENTICATE "{self._config.control_password}"\r\n'
                if self._config.control_password
                else "AUTHENTICATE\r\n"
            )
            writer.write(auth_cmd.encode("utf-8"))
            await writer.drain()
            auth_resp = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not auth_resp.startswith(b"250"):
                logger.warning(
                    "Tor ControlPort 驗證未通過（仍可使用既有 SOCKS5 出口）：%s",
                    auth_resp.decode("utf-8", errors="replace").strip(),
                )
                return False

            writer.write(b"SIGNAL NEWNYM\r\n")
            await writer.drain()
            nym_resp = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not nym_resp.startswith(b"250"):
                logger.warning(
                    "Tor SIGNAL NEWNYM 未成功：%s",
                    nym_resp.decode("utf-8", errors="replace").strip(),
                )
                return False
            return True
        except (OSError, asyncio.TimeoutError) as exc:
            logger.warning(
                "無法連線至 Tor ControlPort (%s:%s)：%s",
                self._config.control_host,
                self._config.control_port,
                exc,
            )
            return False
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass

    async def acquire_fresh_endpoint(self) -> ProxyEndpoint:
        """自動偵測可用的 Tor SOCKS5 埠（9050 / 9150），並請求切換新出口電路。"""
        port = await self.find_alive_socks_port(timeout_sec=self._config.control_timeout_sec)
        if port is None:
            raise ProxyAcquisitionError(
                "本機 Tor SOCKS5 服務未啟動（已檢查連接埠 9050 / 9150）",
                module="proxy.tor",
                stage="acquire",
                context={
                    "host": self._config.socks_host,
                    "ports": self.candidate_socks_ports(),
                },
            )
        if self._config.rotate_circuit_per_session:
            await self.request_new_circuit()
        return self.get_endpoint(port=port)
