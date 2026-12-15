"""標準 Playwright 瀏覽器引擎適配器（官方安全備援與基準引擎）。"""

from __future__ import annotations

import logging
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional

from playwright.async_api import Browser, Playwright, async_playwright

from veilbrowser.config.models import (
    EngineBackend,
    EngineConfig,
    PrivacyConfig,
    PrivacyMode,
)
from veilbrowser.core.exceptions import EngineUnavailableError
from veilbrowser.engines.base import (
    BrowserEngineAdapter,
    EphemeralHandle,
    remove_dir_with_retry,
)
from veilbrowser.privacy.interceptor import PrivacyInterceptor
from veilbrowser.privacy.profile import DeviceProfile
from veilbrowser.proxy.base import ProxyEndpoint

logger = logging.getLogger(__name__)


def _ensure_local_browsers_path() -> None:
    """若專案內存在自包含的 .playwright-browsers 目錄且未設環境變數，優先使用之。"""
    if os.environ.get("PLAYWRIGHT_BROWSERS_PATH"):
        return
    candidates = [
        Path.cwd() / ".playwright-browsers",
        Path(__file__).resolve().parents[3] / ".playwright-browsers",
    ]
    for candidate in candidates:
        if candidate.is_dir():
            os.environ["PLAYWRIGHT_BROWSERS_PATH"] = str(candidate)
            return


def build_firefox_privacy_prefs(
    privacy_config: PrivacyConfig,
    *,
    enforce_remote_dns: bool = True,
    using_proxy: bool = False,
) -> Dict[str, Any]:
    """組裝 Firefox 隱私偏好設定。

    - `balanced` 模式：盡量貼近一般日常 Firefox 預設行為，僅關閉背景遙測；
      僅當實際掛載 Proxy 或進入 `strict` 模式時，才強制鎖定 WebRTC ICE 與遠端 DNS。
    - `strict` 模式：徹底停用 WebRTC、Media Navigator、Beacon、Battery 等 API。
    """
    is_strict = privacy_config.mode == PrivacyMode.STRICT
    prefs: Dict[str, Any] = {
        "toolkit.telemetry.enabled": False,
        "toolkit.telemetry.unified": False,
        "datareporting.healthreport.uploadEnabled": False,
    }
    if enforce_remote_dns and (using_proxy or is_strict):
        prefs["network.proxy.socks_remote_dns"] = True

    if is_strict:
        prefs["privacy.donottrackheader.enabled"] = False
        prefs["network.prefetch-next"] = False
        prefs["network.dns.disablePrefetch"] = True
        prefs["network.predictor.enabled"] = False
        prefs["privacy.trackingprotection.enabled"] = True
        prefs["privacy.trackingprotection.socialtracking.enabled"] = True
        prefs["beacon.enabled"] = False
        prefs["dom.battery.enabled"] = False
        prefs["geo.enabled"] = False
        if privacy_config.enforce_webrtc_protection:
            prefs["media.peerconnection.enabled"] = False
            prefs["media.navigator.enabled"] = False
    elif using_proxy and privacy_config.enforce_webrtc_protection:
        # balanced + Proxy：保留標準 API 完整度，改用 ICE 策略防止本機私網 IP 外洩
        prefs["media.peerconnection.ice.default_address_only"] = True
        prefs["media.peerconnection.ice.no_host"] = True
        prefs["media.peerconnection.ice.proxy_only_if_behind_proxy"] = True

    return prefs


class PlaywrightEngineAdapter(BrowserEngineAdapter):
    """封裝官方 Playwright Firefox / Chromium，提供毫秒級無痕 Context 隔離。"""

    def __init__(
        self,
        *,
        engine_config: EngineConfig,
        privacy_config: PrivacyConfig,
        backend: Optional[EngineBackend] = None,
        enforce_remote_dns: bool = True,
    ) -> None:
        selected = backend or engine_config.backend
        if selected not in (EngineBackend.FIREFOX, EngineBackend.CHROMIUM):
            selected = EngineBackend.FIREFOX
        self._backend = selected
        self._engine_config = engine_config
        self._privacy_config = privacy_config
        self._enforce_remote_dns = enforce_remote_dns
        self._pw: Optional[Playwright] = None
        self._browser: Optional[Browser] = None

    @property
    def backend(self) -> EngineBackend:
        return self._backend

    async def start(self) -> None:
        if self._browser is not None:
            return
        _ensure_local_browsers_path()
        try:
            self._pw = await async_playwright().start()
            if self._backend == EngineBackend.FIREFOX:
                prefs = build_firefox_privacy_prefs(
                    self._privacy_config,
                    enforce_remote_dns=self._enforce_remote_dns,
                )
                self._browser = await self._pw.firefox.launch(
                    headless=self._engine_config.headless,
                    firefox_user_prefs=prefs,
                )
            else:
                args = [
                    "--disable-blink-features=AutomationControlled",
                    "--disable-background-networking",
                    "--no-first-run",
                ]
                if self._privacy_config.enforce_webrtc_protection:
                    args.append("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
                self._browser = await self._pw.chromium.launch(
                    headless=self._engine_config.headless,
                    args=args,
                )
        except Exception as exc:
            await self.stop()
            raise EngineUnavailableError(
                f"無法啟動標準 Playwright 引擎 ({self._backend.value})：{exc}",
                module="engines.playwright_engine",
                stage="start",
                context={"backend": self._backend.value},
                cause=exc,
            ) from exc

    async def create_ephemeral_handle(
        self,
        *,
        session_id: str,
        profile: DeviceProfile,
        proxy: Optional[ProxyEndpoint],
        interceptor: PrivacyInterceptor,
    ) -> EphemeralHandle:
        if self._browser is None:
            await self.start()
        assert self._browser is not None

        temp_dir = Path(tempfile.mkdtemp(prefix=f"veil_{session_id}_"))
        ctx_kwargs: Dict[str, Any] = profile.to_playwright_context_kwargs()
        # Ephemeral Context 關閉即全毀；balanced 保留 Service Worker 相容性，strict 才封鎖
        ctx_kwargs["service_workers"] = (
            "block" if self._privacy_config.mode == PrivacyMode.STRICT else "allow"
        )
        ctx_kwargs["accept_downloads"] = self._privacy_config.allow_downloads
        ctx_kwargs["ignore_https_errors"] = self._engine_config.ignore_https_errors
        if proxy is not None:
            ctx_kwargs["proxy"] = proxy.to_playwright_proxy(
                enforce_remote_dns=self._enforce_remote_dns
            )

        context = None
        try:
            context = await self._browser.new_context(**ctx_kwargs)
            if not interceptor.is_noop:
                await context.route("**/*", interceptor.handle_playwright_route)
            page = await context.new_page()
            page.set_default_navigation_timeout(self._engine_config.navigation_timeout_ms)
            page.set_default_timeout(self._engine_config.action_timeout_ms)
        except Exception:
            if context is not None:
                try:
                    await context.close()
                except Exception:  # noqa: BLE001
                    pass
            await remove_dir_with_retry(temp_dir)
            raise

        async def _close_cb() -> None:
            try:
                await context.clear_cookies()
            except Exception:  # noqa: BLE001
                pass
            await context.close()

        return EphemeralHandle(
            session_id=session_id,
            backend_used=self._backend,
            page=page,
            context=context,
            profile=profile,
            proxy=proxy,
            interceptor=interceptor,
            temp_dir=temp_dir,
            _close_callback=_close_cb,
        )

    async def create_persistent_handle(
        self,
        *,
        session_id: str,
        profile_name: str,
        user_data_dir: Path,
        profile: DeviceProfile,
        proxy: Optional[ProxyEndpoint],
        interceptor: PrivacyInterceptor,
    ) -> EphemeralHandle:
        """以獨立 user_data_dir 啟動持久日常空間（保留書籤、登入、自由縮放視窗與下載）。"""
        _ensure_local_browsers_path()
        if self._pw is None:
            self._pw = await async_playwright().start()

        user_data_dir.mkdir(parents=True, exist_ok=True)
        launch_kwargs: Dict[str, Any] = {
            "headless": self._engine_config.headless,
            "no_viewport": not self._engine_config.headless,
            "accept_downloads": True,
            "ignore_https_errors": self._engine_config.ignore_https_errors,
            "locale": profile.locale,
            "timezone_id": profile.timezone_id,
            "service_workers": (
                "block" if self._privacy_config.mode == PrivacyMode.STRICT else "allow"
            ),
        }
        if self._engine_config.headless:
            launch_kwargs["viewport"] = {
                "width": profile.viewport_width,
                "height": profile.viewport_height,
            }
        if proxy is not None:
            launch_kwargs["proxy"] = proxy.to_playwright_proxy(
                enforce_remote_dns=self._enforce_remote_dns
            )

        if self._backend == EngineBackend.FIREFOX:
            launch_kwargs["firefox_user_prefs"] = build_firefox_privacy_prefs(
                self._privacy_config,
                enforce_remote_dns=self._enforce_remote_dns,
                using_proxy=proxy is not None,
            )
            context = await self._pw.firefox.launch_persistent_context(
                str(user_data_dir), **launch_kwargs
            )
        else:
            args = [
                "--disable-blink-features=AutomationControlled",
                "--disable-background-networking",
                "--no-first-run",
            ]
            if proxy is not None and self._privacy_config.enforce_webrtc_protection:
                args.append("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
            launch_kwargs["args"] = args
            context = await self._pw.chromium.launch_persistent_context(
                str(user_data_dir), **launch_kwargs
            )

        if not interceptor.is_noop:
            await context.route("**/*", interceptor.handle_playwright_route)
        page = context.pages[0] if context.pages else await context.new_page()
        page.set_default_navigation_timeout(self._engine_config.navigation_timeout_ms)
        page.set_default_timeout(self._engine_config.action_timeout_ms)

        async def _close_cb() -> None:
            await context.close()

        return EphemeralHandle(
            session_id=session_id,
            backend_used=self._backend,
            page=page,
            context=context,
            profile=profile,
            proxy=proxy,
            interceptor=interceptor,
            temp_dir=None,  # 持久空間絕不刪除資料夾
            profile_name=profile_name,
            _close_callback=_close_cb,
        )

    async def stop(self) -> None:
        if self._browser is not None:
            try:
                await self._browser.close()
            except Exception as exc:  # noqa: BLE001
                logger.warning("關閉 Playwright Browser 時出現警示：%s", exc)
            finally:
                self._browser = None
        if self._pw is not None:
            try:
                await self._pw.stop()
            except Exception as exc:  # noqa: BLE001
                logger.warning("停止 Playwright 驅動時出現警示：%s", exc)
            finally:
                self._pw = None
