"""Camoufox 安全嫁接適配器（C++ 層自然裝置一致性 + 可控攔截 + 安全降級）。

安全嫁接策略：
1. 僅在啟用 `backend: camoufox` 時動態匯入 `camoufox.async_api.AsyncCamoufox`。
2. 排除 Camoufox 預設內建的 `DefaultAddons.UBO`（uBlock Origin），改由 VeilBrowser 自身
   支援白名單與 `--no-adblock` 的 `PrivacyInterceptor` 統一管理，避免誤殺網站驗證腳本。
3. 保留 Camoufox C++ 層生成之完整自然指紋與視窗一致性，不在 `new_context()` 覆寫矛盾屬性。
4. 有 Proxy 時啟用 `geoip=True` 自動對齊出口地區；直連時使用與本機一致的 locale / timezone。
5. 以 `inspect.signature` 動態比對 `launch_options` 參數，確保跨版本簽章安全。
"""

from __future__ import annotations

import importlib
import inspect
import logging
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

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
from veilbrowser.engines.playwright_engine import build_firefox_privacy_prefs
from veilbrowser.privacy.interceptor import PrivacyInterceptor
from veilbrowser.privacy.profile import DeviceProfile
from veilbrowser.proxy.base import ProxyEndpoint

logger = logging.getLogger(__name__)


def _detect_host_os_name() -> str:
    if sys.platform.startswith("win"):
        return "windows"
    if sys.platform == "darwin":
        return "macos"
    return "linux"


_CANDIDATE_PACKAGES: Tuple[str, ...] = ("camoucat", "camoufox")


def _find_pkgman_module() -> Tuple[Optional[str], Optional[Any], Optional[str]]:
    """優先尋找新套件 camoucat，向下相容舊套件 camoufox。"""
    last_err: Optional[str] = None
    for pkg in _CANDIDATE_PACKAGES:
        try:
            mod = importlib.import_module(f"{pkg}.pkgman")
            return pkg, mod, None
        except Exception as exc:  # noqa: BLE001
            last_err = str(exc)
    return None, None, last_err


def check_camoufox_status() -> Dict[str, Any]:
    """檢查 Camoucat / Camoufox Python 套件與瀏覽器本體執行檔是否皆已就緒（絕不自動觸發下載）。"""
    pkg_name, pkgman, err = _find_pkgman_module()
    if pkgman is None or pkg_name is None:
        return {
            "package_name": None,
            "package_installed": False,
            "binary_ready": False,
            "executable": None,
            "reason": f"camoucat / camoufox 套件未安裝：{err}",
        }

    try:
        path_fn = getattr(pkgman, "camoucat_path", None) or getattr(
            pkgman, "camoufox_path", None
        )
        if path_fn is not None and "download_if_missing" in inspect.signature(path_fn).parameters:
            browser_dir = path_fn(download_if_missing=False)
        else:
            browser_dir = Path(pkgman.INSTALL_DIR)
            if not browser_dir.exists() or not any(browser_dir.iterdir()):
                return {
                    "package_name": pkg_name,
                    "package_installed": True,
                    "binary_ready": False,
                    "executable": None,
                    "reason": f"{pkg_name} 瀏覽器本體尚未下載（請執行 `python -m {pkg_name} fetch`）",
                }
        exe = pkgman.launch_path(browser_dir)
        exe_exists = bool(exe and Path(exe).exists())
        return {
            "package_name": pkg_name,
            "package_installed": True,
            "binary_ready": exe_exists,
            "executable": str(exe) if exe_exists else None,
            "reason": (
                None
                if exe_exists
                else f"{pkg_name} 執行檔不存在（請執行 `python -m {pkg_name} fetch`）"
            ),
        }
    except Exception as exc:  # noqa: BLE001
        return {
            "package_name": pkg_name,
            "package_installed": True,
            "binary_ready": False,
            "executable": None,
            "reason": str(exc),
        }


def _import_camoufox_symbols() -> Tuple[Any, Any, Any]:
    """優先載入新套件 camoucat，並完整向下相容舊套件 camoufox。"""
    last_exc: Optional[Exception] = None
    for pkg in _CANDIDATE_PACKAGES:
        try:
            addons_mod = importlib.import_module(f"{pkg}.addons")
            async_mod = importlib.import_module(f"{pkg}.async_api")
            utils_mod = importlib.import_module(f"{pkg}.utils")
            async_cls = getattr(async_mod, "AsyncCamoucat", None) or getattr(
                async_mod, "AsyncCamoufox"
            )
            return async_cls, addons_mod.DefaultAddons, utils_mod.launch_options
        except Exception as exc:  # noqa: BLE001
            last_exc = exc

    raise EngineUnavailableError(
        "尚未安裝可選核心 camoucat / camoufox（請執行 pip install -e '.[camoufox]' 與 python -m camoufox fetch）",
        module="engines.camoufox_engine",
        stage="import",
        cause=last_exc,
    ) from last_exc


def _ensure_fpgen_unicode_safe() -> None:
    """修復 Windows 中文路徑下 indexed_zstd 無法開啟 values.dat.zst 的底層限制。

    fpgen.unpacker.get_dat_file() 優先讀取未壓縮的 values.dat（走 Python 原生 open()，
    完整支援 Unicode 路徑）；此函式會以冪等原子寫入方式預先解壓。
    """
    try:
        from fpgen.unpacker import VALUES_DATA  # type: ignore[import-not-found]
        import zstandard  # type: ignore[import-not-found]
    except ImportError:
        return

    zst_path = VALUES_DATA.with_suffix(".dat.zst")
    if VALUES_DATA.exists() or not zst_path.exists():
        return

    tmp_out = VALUES_DATA.with_suffix(".dat.tmp")
    try:
        dctx = zstandard.ZstdDecompressor()
        with open(zst_path, "rb") as src, open(tmp_out, "wb") as dst:
            dctx.copy_stream(src, dst)
        tmp_out.replace(VALUES_DATA)
        logger.info("已自動解壓 fpgen 資料檔以相容 Unicode 路徑：%s", VALUES_DATA)
    except Exception as exc:  # noqa: BLE001
        if tmp_out.exists():
            try:
                tmp_out.unlink()
            except OSError:
                pass
        logger.warning("自動解壓 fpgen values.dat.zst 失敗：%s", exc)


class CamoufoxEngineAdapter(BrowserEngineAdapter):
    """Camoufox (Firefox C++ 層自然裝置核心) 安全嫁接適配器。"""

    def __init__(
        self,
        *,
        engine_config: EngineConfig,
        privacy_config: PrivacyConfig,
        enforce_remote_dns: bool = True,
    ) -> None:
        self._engine_config = engine_config
        self._privacy_config = privacy_config
        self._enforce_remote_dns = enforce_remote_dns
        self._camoufox_cls: Any = None
        self._default_addons: Any = None
        self._launch_options_fn: Any = None

    @property
    def backend(self) -> EngineBackend:
        return EngineBackend.CAMOUFOX

    async def start(self) -> None:
        """驗證 camoufox 套件與瀏覽器本體皆已就緒，並確保 Windows 中文路徑相容。"""
        if self._camoufox_cls is None:
            (
                self._camoufox_cls,
                self._default_addons,
                self._launch_options_fn,
            ) = _import_camoufox_symbols()
            status = check_camoufox_status()
            if not status["binary_ready"]:
                self._camoufox_cls = None
                raise EngineUnavailableError(
                    f"Camoufox 瀏覽器本體尚未下載或不可用：{status['reason']}（請執行 `python -m camoufox fetch`）",
                    module="engines.camoufox_engine",
                    stage="start",
                    context={"camoufox_status": status},
                )
        _ensure_fpgen_unicode_safe()

    async def create_ephemeral_handle(
        self,
        *,
        session_id: str,
        profile: DeviceProfile,
        proxy: Optional[ProxyEndpoint],
        interceptor: PrivacyInterceptor,
    ) -> EphemeralHandle:
        if self._camoufox_cls is None:
            await self.start()

        temp_dir = Path(tempfile.mkdtemp(prefix=f"veil_cfx_{session_id}_"))
        is_strict = self._privacy_config.mode == PrivacyMode.STRICT
        # balanced 模式使用「臨時一般用戶 Profile（非無痕視窗）」避免被 FPJS Pro 標記為 Incognito，
        # 關閉視窗時由 EphemeralHandle.close() 整包物理刪除 temp_dir，兼顧正常度與完全無痕。
        use_temp_normal_profile = not is_strict

        raw_kwargs: Dict[str, Any] = {
            "headless": self._engine_config.headless,
            "os": _detect_host_os_name(),
            "enable_cache": use_temp_normal_profile,
            # 一律排除內建 uBlock Origin，避免黑箱誤殺目標網站註冊／裝置驗證腳本
            "exclude_addons": [self._default_addons.UBO],
            # balanced 保留正常 WebRTC API，strict 才徹底停用 WebRTC
            "block_webrtc": is_strict and self._privacy_config.enforce_webrtc_protection,
            "firefox_user_prefs": build_firefox_privacy_prefs(
                self._privacy_config,
                enforce_remote_dns=self._enforce_remote_dns,
                using_proxy=proxy is not None,
            ),
        }

        if proxy is not None:
            raw_kwargs["proxy"] = proxy.to_playwright_proxy(
                enforce_remote_dns=self._enforce_remote_dns
            )
            # 透過代理連線時，優先以 Camoufox geoip 對齊出口地區與 WebRTC IP
            raw_kwargs["geoip"] = True
        else:
            # 本機直連時與本機地區／語系一致，避免 IP 與時區矛盾
            raw_kwargs["locale"] = profile.locale
            raw_kwargs["config"] = {"timezone": profile.timezone_id}
            raw_kwargs["i_know_what_im_doing"] = True

        accepted_kwargs = self._filter_supported_kwargs(
            self._launch_options_fn, raw_kwargs
        )
        if use_temp_normal_profile:
            accepted_kwargs["persistent_context"] = True
            accepted_kwargs["user_data_dir"] = str(temp_dir)
            accepted_kwargs["service_workers"] = "allow"
            accepted_kwargs["accept_downloads"] = self._privacy_config.allow_downloads
            if self._engine_config.ignore_https_errors:
                accepted_kwargs["ignore_https_errors"] = True

        cm = self._camoufox_cls(**accepted_kwargs)
        try:
            launched = await cm.__aenter__()
            if use_temp_normal_profile:
                context = launched
                if not interceptor.is_noop:
                    await context.route("**/*", interceptor.handle_playwright_route)
                page = context.pages[0] if context.pages else await context.new_page()
            else:
                ctx_kwargs: Dict[str, Any] = {
                    "service_workers": "block",
                    "accept_downloads": self._privacy_config.allow_downloads,
                    "ignore_https_errors": self._engine_config.ignore_https_errors,
                }
                context = await launched.new_context(**ctx_kwargs)
                if not interceptor.is_noop:
                    await context.route("**/*", interceptor.handle_playwright_route)
                page = await context.new_page()
            page.set_default_navigation_timeout(self._engine_config.navigation_timeout_ms)
            page.set_default_timeout(self._engine_config.action_timeout_ms)
        except Exception as exc:
            try:
                await cm.__aexit__(type(exc), exc, exc.__traceback__)
            except Exception:  # noqa: BLE001
                pass
            await remove_dir_with_retry(temp_dir)
            raise EngineUnavailableError(
                f"Camoufox 會話啟動失敗：{exc}",
                module="engines.camoufox_engine",
                stage="create_ephemeral_handle",
                context={"session_id": session_id},
                cause=exc,
            ) from exc

        async def _close_cb() -> None:
            # persistent_context 下 context 即是 cm 管理的物件，由 __aexit__ 一併安全關閉釋放檔案鎖
            if not use_temp_normal_profile:
                try:
                    await context.close()
                except Exception:  # noqa: BLE001
                    pass
            await cm.__aexit__(None, None, None)

        return EphemeralHandle(
            session_id=session_id,
            backend_used=EngineBackend.CAMOUFOX,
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
        """於指定 user_data_dir 啟動 Camoufox 持久空間（關閉時保留資料夾）。"""
        if self._camoufox_cls is None:
            await self.start()

        user_data_dir.mkdir(parents=True, exist_ok=True)
        is_strict = self._privacy_config.mode == PrivacyMode.STRICT
        raw_kwargs: Dict[str, Any] = {
            "headless": self._engine_config.headless,
            "os": _detect_host_os_name(),
            "enable_cache": True,
            "exclude_addons": [self._default_addons.UBO],
            "block_webrtc": is_strict and self._privacy_config.enforce_webrtc_protection,
            "firefox_user_prefs": build_firefox_privacy_prefs(
                self._privacy_config,
                enforce_remote_dns=self._enforce_remote_dns,
                using_proxy=proxy is not None,
            ),
        }
        if proxy is not None:
            raw_kwargs["proxy"] = proxy.to_playwright_proxy(
                enforce_remote_dns=self._enforce_remote_dns
            )
            raw_kwargs["geoip"] = True
        else:
            raw_kwargs["locale"] = profile.locale
            raw_kwargs["config"] = {"timezone": profile.timezone_id}
            raw_kwargs["i_know_what_im_doing"] = True

        accepted_kwargs = self._filter_supported_kwargs(
            self._launch_options_fn, raw_kwargs
        )
        accepted_kwargs["persistent_context"] = True
        accepted_kwargs["user_data_dir"] = str(user_data_dir)
        accepted_kwargs["service_workers"] = "block" if is_strict else "allow"
        accepted_kwargs["accept_downloads"] = True
        if self._engine_config.ignore_https_errors:
            accepted_kwargs["ignore_https_errors"] = True

        cm = self._camoufox_cls(**accepted_kwargs)
        try:
            context = await cm.__aenter__()
            if not interceptor.is_noop:
                await context.route("**/*", interceptor.handle_playwright_route)
            page = context.pages[0] if context.pages else await context.new_page()
            page.set_default_navigation_timeout(self._engine_config.navigation_timeout_ms)
            page.set_default_timeout(self._engine_config.action_timeout_ms)
        except Exception as exc:
            try:
                await cm.__aexit__(type(exc), exc, exc.__traceback__)
            except Exception:  # noqa: BLE001
                pass
            raise EngineUnavailableError(
                f"Camoufox 持久空間啟動失敗：{exc}",
                module="engines.camoufox_engine",
                stage="create_persistent_handle",
                context={"session_id": session_id, "profile_name": profile_name},
                cause=exc,
            ) from exc

        async def _close_cb() -> None:
            await cm.__aexit__(None, None, None)

        return EphemeralHandle(
            session_id=session_id,
            backend_used=EngineBackend.CAMOUFOX,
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
        return None

    @staticmethod
    def _filter_supported_kwargs(fn: Any, kwargs: Dict[str, Any]) -> Dict[str, Any]:
        try:
            sig = inspect.signature(fn)
        except (TypeError, ValueError):
            return kwargs
        params = sig.parameters
        valid_names = {
            name
            for name, p in params.items()
            if p.kind
            in (
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                inspect.Parameter.KEYWORD_ONLY,
            )
        }
        return {k: v for k, v in kwargs.items() if k in valid_names}
