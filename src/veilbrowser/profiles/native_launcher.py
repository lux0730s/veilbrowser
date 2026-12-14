"""原生正統瀏覽器獨立空間啟動器（跨 Windows / macOS / Linux，零自動化驅動）。"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional

from veilbrowser.core.exceptions import EngineUnavailableError
from veilbrowser.proxy.base import ProxyEndpoint


@dataclass(frozen=True)
class NativeBrowserBinary:
    """偵測到的本機正統瀏覽器可執行檔資訊。"""

    kind: str  # "chrome" | "edge" | "firefox"
    executable: Path


def _platform_browser_candidates(platform: str) -> Dict[str, List[Path]]:
    """回傳指定作業系統下各正統瀏覽器之常見安裝路徑清單。"""
    if platform.startswith("win"):
        local_app = os.environ.get("LOCALAPPDATA", "")
        chrome_paths = [
            Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe"),
        ]
        if local_app:
            chrome_paths.append(Path(local_app) / r"Google\Chrome\Application\chrome.exe")
        return {
            "chrome": chrome_paths,
            "firefox": [
                Path(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
                Path(r"C:\Program Files (x86)\Mozilla Firefox\firefox.exe"),
            ],
            "edge": [
                Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
                Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"),
            ],
        }

    if platform == "darwin":
        return {
            "chrome": [
                Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
                Path("/Applications/Chromium.app/Contents/MacOS/Chromium"),
            ],
            "firefox": [
                Path("/Applications/Firefox.app/Contents/MacOS/firefox"),
            ],
            "edge": [
                Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
            ],
        }

    # Linux 及其他 POSIX 系統（除固定路徑外亦由 PATH 查表）
    return {
        "chrome": [
            Path("/usr/bin/google-chrome"),
            Path("/usr/bin/google-chrome-stable"),
            Path("/usr/bin/chromium"),
            Path("/usr/bin/chromium-browser"),
        ],
        "firefox": [
            Path("/usr/bin/firefox"),
            Path("/snap/bin/firefox"),
        ],
        "edge": [
            Path("/usr/bin/microsoft-edge"),
            Path("/usr/bin/microsoft-edge-stable"),
        ],
    }


_POSIX_WHICH_NAMES: Dict[str, List[str]] = {
    "chrome": ["google-chrome", "google-chrome-stable", "chromium", "chromium-browser"],
    "firefox": ["firefox"],
    "edge": ["microsoft-edge", "microsoft-edge-stable"],
}


def detect_native_browser(
    preferred: Optional[str] = None,
    *,
    platform: Optional[str] = None,
    exists_fn: Optional[Callable[[Path], bool]] = None,
    which_fn: Optional[Callable[[str], Optional[str]]] = None,
) -> NativeBrowserBinary:
    """依優先序偵測本機官方正式版瀏覽器（支援 Windows / macOS / Linux）。"""
    target_platform = platform or sys.platform
    check_exists = exists_fn or (lambda p: p.is_file())
    resolve_which = which_fn or shutil.which

    candidates_map = _platform_browser_candidates(target_platform)
    order = (
        [preferred.lower()]
        if preferred and preferred.lower() in candidates_map
        else ["chrome", "firefox", "edge"]
    )

    for kind in order:
        for path in candidates_map[kind]:
            if check_exists(path):
                return NativeBrowserBinary(kind=kind, executable=path)
        if not target_platform.startswith("win"):
            for cmd_name in _POSIX_WHICH_NAMES.get(kind, []):
                found = resolve_which(cmd_name)
                if found:
                    return NativeBrowserBinary(kind=kind, executable=Path(found))

    raise EngineUnavailableError(
        f"找不到本機安裝的官方正式瀏覽器（Chrome / Firefox / Edge，平台={target_platform}）",
        module="profiles.native_launcher",
        stage="detect",
    )


def build_native_launch_command(
    binary: NativeBrowserBinary,
    *,
    user_data_dir: Path,
    start_target: str,
    proxy: Optional[ProxyEndpoint] = None,
    enforce_webrtc_protection: bool = True,
) -> List[str]:
    """組裝零自動化標記的原生瀏覽器啟動參數清單。"""
    user_data_dir.mkdir(parents=True, exist_ok=True)
    exe = str(binary.executable)

    if binary.kind in ("chrome", "edge"):
        cmd = [
            exe,
            f"--user-data-dir={user_data_dir}",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
        ]
        if proxy is not None:
            pw_scheme = "socks5" if proxy.scheme == "socks5h" else proxy.scheme
            cmd.append(f"--proxy-server={pw_scheme}://{proxy.host}:{proxy.port}")
            if proxy.scheme in ("socks5", "socks5h"):
                cmd.append("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1")
            if enforce_webrtc_protection:
                cmd.append("--force-webrtc-ip-handling-policy=disable_non_proxied_udp")
        cmd.append(start_target)
        return cmd

    _write_firefox_user_js(
        user_data_dir,
        proxy=proxy,
        enforce_webrtc_protection=enforce_webrtc_protection,
    )
    return [exe, "-no-remote", "-profile", str(user_data_dir), start_target]


def _write_firefox_user_js(
    profile_dir: Path,
    *,
    proxy: Optional[ProxyEndpoint],
    enforce_webrtc_protection: bool,
) -> None:
    lines = [
        "// Auto-generated by VeilBrowser native profile launcher",
        'user_pref("toolkit.telemetry.enabled", false);',
        'user_pref("toolkit.telemetry.unified", false);',
        'user_pref("datareporting.healthreport.uploadEnabled", false);',
        'user_pref("privacy.trackingprotection.enabled", true);',
    ]
    if proxy is not None:
        lines.append('user_pref("network.proxy.type", 1);')
        if proxy.scheme in ("socks5", "socks5h"):
            lines.append(f'user_pref("network.proxy.socks", "{proxy.host}");')
            lines.append(f'user_pref("network.proxy.socks_port", {proxy.port});')
            lines.append('user_pref("network.proxy.socks_version", 5);')
            lines.append('user_pref("network.proxy.socks_remote_dns", true);')
        else:
            lines.append(f'user_pref("network.proxy.http", "{proxy.host}");')
            lines.append(f'user_pref("network.proxy.http_port", {proxy.port});')
            lines.append(f'user_pref("network.proxy.ssl", "{proxy.host}");')
            lines.append(f'user_pref("network.proxy.ssl_port", {proxy.port});')
        if enforce_webrtc_protection:
            lines.append('user_pref("media.peerconnection.ice.default_address_only", true);')
            lines.append('user_pref("media.peerconnection.ice.no_host", true);')
    else:
        lines.append('user_pref("network.proxy.type", 0);')

    (profile_dir / "user.js").write_text("\n".join(lines) + "\n", encoding="utf-8")


def launch_native_profile_and_wait(
    binary: NativeBrowserBinary,
    *,
    user_data_dir: Path,
    start_target: str,
    proxy: Optional[ProxyEndpoint] = None,
    enforce_webrtc_protection: bool = True,
) -> int:
    """以原生正統模式啟動瀏覽器並等待使用者關閉視窗。"""
    if proxy is not None and proxy.username and binary.kind in ("chrome", "edge"):
        print(
            "  [提示] Chrome/Edge 原生模式使用需帳密驗證之 Proxy 時，瀏覽器開啟後會彈出驗證框，輸入一次即可。"
        )
    cmd = build_native_launch_command(
        binary,
        user_data_dir=user_data_dir,
        start_target=start_target,
        proxy=proxy,
        enforce_webrtc_protection=enforce_webrtc_protection,
    )
    proc = subprocess.Popen(cmd)
    try:
        return proc.wait()
    except KeyboardInterrupt:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        return 0
