"""VeilBrowser 核心模組單元測試（不依賴外部網路）。"""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Tuple

import pytest

from veilbrowser.config import (
    EngineBackend,
    PrivacyConfig,
    PrivacyMode,
    ProfileStrategy,
    ProxyConfig,
    ProxyMode,
    VeilConfig,
)
from veilbrowser.core.exceptions import (
    FatalError,
    ProxyAcquisitionError,
    SecurityViolationError,
)
from veilbrowser.diagnostics import (
    detect_json_business_error,
    sanitize_snippet,
    sanitize_url,
)
from veilbrowser.privacy import (
    DeviceProfileGenerator,
    PrivacyInterceptor,
    TrackerRuleMatcher,
)
from veilbrowser.proxy import (
    ExitIpInfo,
    IpHistoryGuard,
    ProxyEndpoint,
    ProxyManager,
)
from veilbrowser.semantic.models import PageSnapshot, SemanticElement
from veilbrowser.semantic.snapshotter import (
    compact_plain_text,
    parse_aria_snapshot_yaml,
)
from veilbrowser.ui.startpage import render_startpage_html


def test_load_default_yaml_config() -> None:
    cfg = VeilConfig.from_yaml(Path("config/default.yaml"))
    assert cfg.engine.backend == EngineBackend.CAMOUFOX
    assert cfg.engine.fallback_to_standard is True
    assert cfg.privacy.mode == PrivacyMode.BALANCED
    assert cfg.privacy.profile_strategy == ProfileStrategy.MATCH_HOST
    assert cfg.privacy.ephemeral_storage is True
    assert cfg.privacy.block_trackers is True
    assert cfg.proxy.mode == ProxyMode.DIRECT


def test_proxy_endpoint_validation_and_masking() -> None:
    ep = ProxyEndpoint("socks5://alice:supersecret@127.0.0.1:9050")
    assert ep.effective_scheme(enforce_remote_dns=True) == "socks5h"
    masked = ep.masked_url()
    assert "supersecret" not in masked
    assert "alice" not in masked
    assert "127.0.0.1:9050" in masked

    pw = ep.to_playwright_proxy()
    assert pw["server"] == "socks5://127.0.0.1:9050"
    assert pw["username"] == "alice"
    assert pw["password"] == "supersecret"

    with pytest.raises(SecurityViolationError):
        ProxyEndpoint("ftp://127.0.0.1:21")


@pytest.mark.asyncio
async def test_proxy_manager_direct_and_pool_failover() -> None:
    direct_mgr = ProxyManager(ProxyConfig(mode=ProxyMode.DIRECT))
    assert await direct_mgr.acquire() is None

    async def fake_probe(ep: ProxyEndpoint, _timeout: float) -> Tuple[bool, float]:
        # 第一台模擬掛掉，第二台健康
        if ep.port == 10001:
            return False, 0.0
        return True, 12.5

    pool_cfg = ProxyConfig(
        mode=ProxyMode.POOL,
        pool_endpoints=["http://127.0.0.1:10001", "socks5://127.0.0.1:10002"],
        health_check_on_acquire=True,
    )
    pool_mgr = ProxyManager(pool_cfg, health_probe=fake_probe)
    acquired = await pool_mgr.acquire()
    assert acquired is not None
    assert acquired.port == 10002

    snapshot = pool_mgr.get_pool_snapshot()
    assert snapshot["http://127.0.0.1:10001"]["in_cooldown"] is True
    assert snapshot["socks5://127.0.0.1:10002"]["in_cooldown"] is False


@pytest.mark.asyncio
async def test_proxy_manager_gateway_template_and_errors() -> None:
    bad_cfg = ProxyConfig(mode=ProxyMode.GATEWAY, gateway_url_template=None)
    bad_mgr = ProxyManager(bad_cfg)
    with pytest.raises(FatalError):
        await bad_mgr.acquire()

    gw_cfg = ProxyConfig(
        mode=ProxyMode.GATEWAY,
        gateway_url_template="http://user-{session_id}:pass@127.0.0.1:8080",
        health_check_on_acquire=False,
    )
    gw_mgr = ProxyManager(gw_cfg)
    ep1 = await gw_mgr.acquire(session_id="abc111")
    ep2 = await gw_mgr.acquire(session_id="def222")
    assert ep1 is not None and ep2 is not None
    assert ep1.username == "user-abc111"
    assert ep2.username == "user-def222"


@pytest.mark.asyncio
async def test_proxy_manager_empty_pool_raises_retryable() -> None:
    mgr = ProxyManager(ProxyConfig(mode=ProxyMode.POOL, pool_endpoints=[]))
    with pytest.raises(ProxyAcquisitionError) as exc_info:
        await mgr.acquire()
    assert exc_info.value.retryable is True


def test_tracker_rule_matcher_and_privacy_interceptor() -> None:
    matcher = TrackerRuleMatcher(
        [
            "# comment",
            "doubleclick.net",
            "facebook.com/tr",
        ]
    )
    assert matcher.is_tracker("https://stats.g.doubleclick.net/r/collect") is True
    assert matcher.is_tracker("https://www.facebook.com/tr?id=123") is True
    assert matcher.is_tracker("https://example.com/app.js") is False

    cfg = PrivacyConfig(
        block_trackers=True,
        bandwidth_saver=True,
        blocked_resource_types=["media", "font", "image"],
    )
    interceptor = PrivacyInterceptor(cfg, matcher=matcher)

    blocked, reason = interceptor.should_block(
        "https://stats.g.doubleclick.net/pixel", "script"
    )
    assert blocked is True and reason == "tracker"

    blocked_img, reason_img = interceptor.should_block(
        "https://example.com/banner.png", "image"
    )
    assert blocked_img is True and reason_img == "bandwidth:image"

    blocked_doc, reason_doc = interceptor.should_block(
        "https://example.com/", "document"
    )
    assert blocked_doc is False and reason_doc is None

    # data: URI 必須放行以免破壞正常前端元件
    blocked_data, _ = interceptor.should_block("data:image/png;base64,AAA", "image")
    assert blocked_data is False

    # 白名單網域必須優先放行，避免誤殺目標站驗證腳本
    allow_cfg = PrivacyConfig(
        block_trackers=True,
        allowlist_domains=["doubleclick.net"],
    )
    allow_interceptor = PrivacyInterceptor(allow_cfg, matcher=matcher)
    blocked_allow, _ = allow_interceptor.should_block(
        "https://stats.g.doubleclick.net/pixel", "script"
    )
    assert blocked_allow is False


def test_device_profile_generator_consistency() -> None:
    gen = DeviceProfileGenerator(
        PrivacyConfig(profile_strategy=ProfileStrategy.RANDOM_COMMON)
    )
    p1 = gen.generate()
    p2 = gen.generate()
    assert p1.profile_id != p2.profile_id
    assert p1.viewport_width >= 1280
    assert p1.viewport_height >= 720
    assert p1.locale in p1.accept_language

    fixed_gen = DeviceProfileGenerator(
        PrivacyConfig(
            profile_strategy=ProfileStrategy.FIXED_STANDARD,
            locale="zh-TW",
            timezone_id="Asia/Taipei",
        )
    )
    pf = fixed_gen.generate()
    assert pf.locale == "zh-TW"
    assert pf.timezone_id == "Asia/Taipei"


def test_page_snapshot_compact_prompt_and_compression() -> None:
    el1 = SemanticElement(ref="@e1", role="textbox", name="搜尋關鍵字")
    el2 = SemanticElement(ref="@e2", role="button", name="送出")
    prompt = PageSnapshot(
        url="https://example.com",
        title="範例首頁",
        elements=[el1, el2],
        text_summary="歡迎來到範例頁面。",
        raw_html_chars=10000,
        snapshot_chars=200,
    )
    rendered = prompt.to_prompt_text()
    assert "[@e1] textbox" in rendered
    assert "[@e2] button" in rendered
    assert prompt.compression_ratio == 0.98


def test_parse_aria_snapshot_yaml_and_duplicate_occurrences() -> None:
    sample_yaml = """
    - heading "首頁" [level=1]
    - link:
      - /url: https://example.com/home?token=SECRET123
    - textbox "搜尋商品"
    - button "加入購物車"
    - button "加入購物車"
    - checkbox "訂閱通知" [checked]
    - link "查看條款":
      - /url: #terms
    - button "停用按鈕" [disabled]
    """
    elements, truncated = parse_aria_snapshot_yaml(sample_yaml, max_elements=50)
    assert truncated is False
    assert len(elements) == 7
    assert elements[0].ref == "@e1" and elements[0].role == "link" and elements[0].name == ""
    assert elements[0].hint == "href=example.com/home"
    assert "SECRET123" not in elements[0].to_compact_line()
    assert "(href=example.com/home)" in elements[0].to_compact_line()
    assert elements[1].ref == "@e2" and elements[1].role == "textbox"
    assert elements[2].name == "加入購物車" and elements[2].occurrence == 0
    assert elements[3].name == "加入購物車" and elements[3].occurrence == 1
    assert elements[4].checked is True
    assert elements[5].role == "link" and elements[5].name == "查看條款"
    assert elements[6].disabled is True

    cleaned, was_cut = compact_plain_text("  第一行   文字 \n\n\n 第二行  ", max_chars=8)
    assert was_cut is True
    assert len(cleaned) <= 8


def test_startpage_html_escaping_and_content() -> None:
    html = render_startpage_html(
        session_id="sess_<script>alert(1)</script>",
        backend="firefox",
        viewport="1440x900",
        locale="zh-TW",
        timezone_id="Asia/Taipei",
        proxy_display="direct（直連）",
        tracker_rules_count=67,
        webrtc_protected=True,
        bandwidth_saver=False,
    )
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "67 條規則啟用中" in html
    assert "VeilBrowser" in html
    assert "關視窗即自動全毀" in html

    prof_html = render_startpage_html(
        session_id="prof_daily",
        backend="firefox",
        viewport="自由縮放桌面視窗",
        locale="zh-TW",
        timezone_id="Asia/Taipei",
        proxy_display="direct（直連）",
        tracker_rules_count=55,
        webrtc_protected=True,
        bandwidth_saver=False,
        profile_name="daily",
    )
    assert "持久空間【daily】" in prof_html
    assert "關視窗即自動全毀" not in prof_html


def test_diagnostics_sanitizers_mask_sensitive_values() -> None:
    masked = sanitize_url("https://user:pass123@example.com/api/register?token=secret999&step=2")
    assert "pass123" not in masked
    assert "secret999" not in masked
    assert "step=2" in masked

    body = '{"error":"device_check_failed","password":"my_secret_pw","code":403}'
    cleaned = sanitize_snippet(body)
    assert "my_secret_pw" not in cleaned
    assert "device_check_failed" in cleaned

    assert detect_json_business_error({"ok": True, "data": 1}) is None
    assert detect_json_business_error({"ok": False, "message": "發生錯誤"}) is not None
    assert detect_json_business_error({"success": False, "error": "RISK"}) is not None
    assert detect_json_business_error({"errors": [{"msg": "invalid"}]}) is not None


def test_feedback_report_rotation_caps_disk_files(tmp_path: Path) -> None:
    from veilbrowser.diagnostics import FeedbackCollector

    for i in range(6):
        c = FeedbackCollector(session_id=f"s{i:02d}", backend="firefox")
        c.save_report(tmp_path, max_kept_files=3)

    kept = [p.name for p in tmp_path.glob("feedback_*.json") if p.name != "feedback_latest.json"]
    assert len(kept) == 3
    assert (tmp_path / "feedback_latest.json").is_file()


def test_dotenv_yaml_expansion(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "VEIL_PROXY_MODE=gateway\n"
        "VEIL_PROXY_GATEWAY=http://u-{session_id}:p@127.0.0.1:7777\n"
        "VEIL_PROXY_POOL=socks5://127.0.0.1:10808, http://127.0.0.1:8080\n",
        encoding="utf-8",
    )
    cfg = VeilConfig.from_yaml(Path("config/default.yaml"), dotenv_path=env_file)
    assert cfg.proxy.mode == ProxyMode.GATEWAY
    assert cfg.proxy.gateway_url_template == "http://u-{session_id}:p@127.0.0.1:7777"
    assert len(cfg.proxy.pool_endpoints) == 2


@pytest.mark.asyncio
async def test_ip_history_guard_and_unique_ip_retry(tmp_path: Path) -> None:
    guard = IpHistoryGuard(tmp_path / "ip_hist.json", cooldown_hours=24.0)
    guard.mark_used("203.0.113.10")
    assert guard.is_recently_used("203.0.113.10") is True
    assert guard.is_recently_used("203.0.113.99") is False
    # 確認磁碟上只保存雜湊，不存明文 IP
    raw_disk = (tmp_path / "ip_hist.json").read_text(encoding="utf-8")
    assert "203.0.113.10" not in raw_disk

    # 模擬 gateway 第一次配到已用過的 203.0.113.10，第二次自動重抽拿到全新 203.0.113.20
    call_count = 0

    async def fake_ip_probe(
        ep: ProxyEndpoint | None, _timeout: float, _remote_dns: bool
    ) -> ExitIpInfo | None:
        nonlocal call_count
        call_count += 1
        ip = "203.0.113.10" if call_count == 1 else "203.0.113.20"
        return ExitIpInfo(ip=ip, country="TW", city="Taipei", latency_ms=42.0)

    cfg = ProxyConfig(
        mode=ProxyMode.GATEWAY,
        gateway_url_template="http://u-{session_id}:p@127.0.0.1:7777",
        health_check_on_acquire=False,
        dedup_recent_ips=True,
        max_unique_ip_attempts=3,
    )
    mgr = ProxyManager(cfg, ip_probe=fake_ip_probe, ip_guard=guard)
    ep, info = await mgr.acquire_with_dedup(session_id="first")
    assert ep is not None and info is not None
    assert call_count == 2
    assert info.ip == "203.0.113.20"
    assert guard.is_recently_used("203.0.113.20") is True


@pytest.mark.asyncio
async def test_warp_mode_acquire_and_friendly_error() -> None:
    async def fail_probe(_ep: ProxyEndpoint, _timeout: float) -> Tuple[bool, float]:
        return False, 0.0

    mgr_fail = ProxyManager(
        ProxyConfig(mode=ProxyMode.WARP, health_check_on_acquire=True),
        health_probe=fail_probe,
    )
    with pytest.raises(ProxyAcquisitionError) as exc_info:
        await mgr_fail.acquire()
    assert "warp-cli" in str(exc_info.value)

    async def ok_probe(_ep: ProxyEndpoint, _timeout: float) -> Tuple[bool, float]:
        return True, 3.2

    mgr_ok = ProxyManager(
        ProxyConfig(mode=ProxyMode.WARP, health_check_on_acquire=True),
        health_probe=ok_probe,
    )
    ep = await mgr_ok.acquire()
    assert ep is not None
    assert ep.port == 40000
    assert ep.source == "warp"


def test_profile_manager_isolation_and_path_traversal_guard(tmp_path: Path) -> None:
    from veilbrowser.profiles import ProfileManager

    pm = ProfileManager(base_dir=tmp_path)
    p_daily = pm.get_or_create("daily")
    p_work = pm.get_or_create("work")
    assert p_daily.category == "personal"
    assert p_work.category == "work"
    assert p_daily.data_dir != p_work.data_dir
    assert p_daily.data_dir.is_dir()

    listed = pm.list_profiles()
    assert {p.name for p in listed} == {"daily", "work"}

    # 路徑穿越字元必須立刻被安全攔截
    with pytest.raises(SecurityViolationError):
        pm.get_or_create("../escape")

    assert pm.delete_profile("work") is True
    assert pm.delete_profile("work") is False
    assert {p.name for p in pm.list_profiles()} == {"daily"}


def test_native_launcher_command_has_zero_automation_flags(tmp_path: Path) -> None:
    from veilbrowser.profiles import NativeBrowserBinary, build_native_launch_command

    chrome_bin = NativeBrowserBinary(kind="chrome", executable=Path("chrome.exe"))
    proxy = ProxyEndpoint("socks5://127.0.0.1:40000")
    cmd = build_native_launch_command(
        chrome_bin,
        user_data_dir=tmp_path / "daily_chrome",
        start_target="file:///start.html",
        proxy=proxy,
    )
    joined = " ".join(cmd).lower()
    assert "--user-data-dir=" in joined
    assert "--proxy-server=socks5://127.0.0.1:40000" in joined
    assert "--host-resolver-rules=" in joined
    # 確保絕不出現任何自動化標記，防止 Google 等帳號登入頁拒登
    assert "automation" not in joined
    assert "remote-debugging" not in joined
    assert "webdriver" not in joined

    ff_bin = NativeBrowserBinary(kind="firefox", executable=Path("firefox.exe"))
    ff_dir = tmp_path / "daily_ff"
    ff_cmd = build_native_launch_command(
        ff_bin,
        user_data_dir=ff_dir,
        start_target="file:///start.html",
        proxy=proxy,
    )
    assert "-no-remote" in ff_cmd
    assert (ff_dir / "user.js").is_file()
    user_js = (ff_dir / "user.js").read_text(encoding="utf-8")
    assert 'network.proxy.socks_remote_dns", true' in user_js


@pytest.mark.asyncio
async def test_ephemeral_handle_fail_closed_cleanup_and_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil
    from veilbrowser.engines.base import EphemeralHandle

    temp_dir = tmp_path / "veil_locked_profile"
    temp_dir.mkdir()
    (temp_dir / "prefs.js").write_text("dummy", encoding="utf-8")

    close_calls = 0

    async def _fake_close() -> None:
        nonlocal close_calls
        close_calls += 1

    profile = DeviceProfileGenerator(PrivacyConfig()).generate()
    handle = EphemeralHandle(
        session_id="locked_test",
        backend_used=EngineBackend.CAMOUFOX,
        page=object(),
        context=object(),
        profile=profile,
        proxy=None,
        interceptor=PrivacyInterceptor(PrivacyConfig(), matcher=TrackerRuleMatcher([])),
        temp_dir=temp_dir,
        _close_callback=_fake_close,
    )

    real_rmtree = shutil.rmtree

    def _fail_rmtree(path: object, *args: object, **kwargs: object) -> None:
        raise PermissionError("file still locked")

    monkeypatch.setattr(shutil, "rmtree", _fail_rmtree)
    ok_first = await handle.close()
    assert ok_first is False
    assert handle.cleanup_failed is True
    assert handle.closed is False
    assert temp_dir.exists()
    assert close_calls == 1

    # 檔案鎖釋放後再次呼叫 close() 應成功補刪且不重複關閉 context
    monkeypatch.setattr(shutil, "rmtree", real_rmtree)
    ok_second = await handle.close()
    assert ok_second is True
    assert handle.cleanup_failed is False
    assert handle.closed is True
    assert not temp_dir.exists()
    assert close_calls == 1


@pytest.mark.asyncio
async def test_camoufox_startup_failure_cleans_up_temp_dir() -> None:
    import tempfile
    from types import SimpleNamespace
    from veilbrowser.config.models import EngineConfig
    from veilbrowser.core.exceptions import EngineUnavailableError
    from veilbrowser.engines.camoufox_engine import CamoufoxEngineAdapter

    class _FailingCamoufoxCM:
        def __init__(self, **kwargs: object) -> None:
            self.kwargs = kwargs

        async def __aenter__(self) -> object:
            raise RuntimeError("simulated browser crash on launch")

        async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

    adapter = CamoufoxEngineAdapter(
        engine_config=EngineConfig(),
        privacy_config=PrivacyConfig(),
    )
    adapter._camoufox_cls = _FailingCamoufoxCM
    adapter._default_addons = SimpleNamespace(UBO="UBO")
    adapter._launch_options_fn = lambda **kwargs: kwargs

    sid = "failstart_cleanup_check"
    with pytest.raises(EngineUnavailableError):
        await adapter.create_ephemeral_handle(
            session_id=sid,
            profile=DeviceProfileGenerator(PrivacyConfig()).generate(),
            proxy=None,
            interceptor=PrivacyInterceptor(PrivacyConfig(), matcher=TrackerRuleMatcher([])),
        )

    leftovers = list(Path(tempfile.gettempdir()).glob(f"veil_cfx_{sid}_*"))
    assert leftovers == []


@pytest.mark.asyncio
async def test_mcp_session_pool_concurrency_race_respects_max_sessions() -> None:
    from types import SimpleNamespace
    from veilbrowser.core.exceptions import RetryableError
    from veilbrowser.mcp.session_pool import McpSessionPool

    counter = 0

    class _FakeSessionCM:
        def __init__(self, sid: str) -> None:
            self._sid = sid

        async def __aenter__(self) -> object:
            return SimpleNamespace(session_id=self._sid)

        async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
            return None

    class _SlowFakeClient:
        def __init__(self, cfg: VeilConfig, *, fail: bool = False) -> None:
            self._cfg = cfg
            self._fail = fail

        async def start(self) -> None:
            await asyncio.sleep(0.08)
            if self._fail:
                raise RuntimeError("boom during start")

        def new_fresh_session(self) -> _FakeSessionCM:
            nonlocal counter
            counter += 1
            return _FakeSessionCM(f"sess_{counter}")

        async def close(self) -> None:
            return None

    pool = McpSessionPool(
        VeilConfig(),
        max_sessions=2,
        client_factory=lambda cfg: _SlowFakeClient(cfg),
    )

    results = await asyncio.gather(
        *[pool.create_session() for _ in range(5)],
        return_exceptions=True,
    )
    succeeded = [r for r in results if not isinstance(r, BaseException)]
    rejected = [r for r in results if isinstance(r, RetryableError)]
    assert len(succeeded) == 2
    assert len(rejected) == 3
    assert pool.active_count == 2
    assert pool.pending_count == 0
    await pool.close_all()
    assert pool.active_count == 0

    # 驗證啟動失敗不會洩漏 _pending_count 槽位
    attempts = 0

    def _flaky_factory(cfg: VeilConfig) -> _SlowFakeClient:
        nonlocal attempts
        attempts += 1
        return _SlowFakeClient(cfg, fail=(attempts == 1))

    pool2 = McpSessionPool(VeilConfig(), max_sessions=1, client_factory=_flaky_factory)
    with pytest.raises(RuntimeError):
        await pool2.create_session()
    assert pool2.pending_count == 0
    sess = await pool2.create_session()
    assert sess.session_id.startswith("sess_")
    await pool2.close_all()


@pytest.mark.asyncio
async def test_strict_ip_dedup_fail_closed(tmp_path: Path) -> None:
    guard = IpHistoryGuard(tmp_path / "strict_ip.json", cooldown_hours=24.0)
    guard.mark_used("203.0.113.55")

    async def _ok_health(ep: ProxyEndpoint, timeout: float) -> Tuple[bool, float]:
        return True, 5.0

    cfg = ProxyConfig(
        mode=ProxyMode.GATEWAY,
        gateway_url_template="http://u-session-{session_id}:p@127.0.0.1:8000",
        dedup_recent_ips=True,
        strict_ip_dedup=True,
        max_unique_ip_attempts=2,
    )

    async def _none_probe(ep: ProxyEndpoint | None, timeout: float, remote_dns: bool) -> None:
        return None

    mgr_none = ProxyManager(cfg, health_probe=_ok_health, ip_probe=_none_probe, ip_guard=guard)
    with pytest.raises(ProxyAcquisitionError):
        await mgr_none.acquire_with_dedup(session_id="s1")

    async def _dup_probe(
        ep: ProxyEndpoint | None, timeout: float, remote_dns: bool
    ) -> ExitIpInfo:
        return ExitIpInfo(ip="203.0.113.55")

    mgr_dup = ProxyManager(cfg, health_probe=_ok_health, ip_probe=_dup_probe, ip_guard=guard)
    with pytest.raises(ProxyAcquisitionError):
        await mgr_dup.acquire_with_dedup(session_id="s2")


def test_detect_native_browser_cross_platform_macos_and_linux() -> None:
    from veilbrowser.core.exceptions import EngineUnavailableError
    from veilbrowser.profiles.native_launcher import detect_native_browser

    mac_ff = Path("/Applications/Firefox.app/Contents/MacOS/firefox")
    detected_mac = detect_native_browser(
        platform="darwin",
        exists_fn=lambda p: p == mac_ff,
        which_fn=lambda _: None,
    )
    assert detected_mac.kind == "firefox"
    assert detected_mac.executable == mac_ff

    detected_linux = detect_native_browser(
        platform="linux",
        exists_fn=lambda _: False,
        which_fn=lambda name: "/usr/local/bin/chromium" if name == "chromium" else None,
    )
    assert detected_linux.kind == "chrome"
    assert detected_linux.executable == Path("/usr/local/bin/chromium")

    with pytest.raises(EngineUnavailableError):
        detect_native_browser(
            platform="linux",
            exists_fn=lambda _: False,
            which_fn=lambda _: None,
        )


def test_socksio_dependency_installed_for_httpx_socks() -> None:
    import socksio

    assert hasattr(socksio, "__version__")
