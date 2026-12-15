"""VeilBrowser 端對端驗收測試套件：
實測「每次造訪都像全新訪客」、「追蹤器與省流攔截」、「WebRTC 防洩漏」、
「低 Token 語意壓縮率 + @e1 零污染互動」以及「Camoufox 安全降級」。
"""

from __future__ import annotations

import secrets
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Tuple

import pytest

from veilbrowser.agent import VeilBrowserClient
from veilbrowser.config import (
    EngineBackend,
    EngineConfig,
    PrivacyConfig,
    PrivacyMode,
    ProxyConfig,
    ProxyMode,
    VeilConfig,
)
from veilbrowser.core.exceptions import ElementNotFoundError, EngineUnavailableError


def _build_noisy_test_page(visitor_id: str, returning: bool) -> str:
    # 刻意塞入模擬真實電商／新聞網站的大量 HTML/CSS/SVG/Layout 雜訊（約 25KB+）
    noise_blocks = "\n".join(
        f'<div class="layout-wrapper-{i}" data-track="impression-{i}" '
        f'style="margin:0;padding:0;box-sizing:border-box;display:none">'
        f'<span class="seo-meta">metadata-token-{i}-abcdefghijklmopqrstuvwxyz</span></div>'
        for i in range(180)
    )
    return f"""<!DOCTYPE html>
<html lang="zh-TW">
<head>
  <meta charset="utf-8" />
  <title>VeilBrowser 隱私與低成本驗收測試站</title>
  <link rel="preload" href="/static/fake-font.woff2" as="font" />
  <script async src="https://stats.g.doubleclick.net/r/collect?v=1"></script>
</head>
<body>
  <header>
    <h1>隱私瀏覽器驗收頁面</h1>
    <p id="server-status">visitor={visitor_id} returning={'true' if returning else 'false'}</p>
    <p id="client-storage-status">loading</p>
  </header>
  <main>
    <img src="/static/hero-banner.png" alt="banner" width="600" height="300" />
    <label for="q">搜尋商品</label>
    <input id="q" aria-label="搜尋商品" type="text" placeholder="請輸入關鍵字" />
    <button id="submit-btn" type="button" onclick="handleSearch()">查詢</button>
    <label><input id="agree" type="checkbox" aria-label="訂閱通知" /> 訂閱通知</label>
    <a href="#terms">查看條款</a>
    <div id="search-output">尚未查詢</div>
  </main>
  {noise_blocks}
  <script>
    (function() {{
      const prevLocal = localStorage.getItem('veil_returning_uid');
      const prevSession = sessionStorage.getItem('veil_session_mark');
      document.getElementById('client-storage-status').textContent =
        'prevLocal=' + (prevLocal || 'NONE') + ' prevSession=' + (prevSession || 'NONE');
      localStorage.setItem('veil_returning_uid', '{visitor_id}');
      sessionStorage.setItem('veil_session_mark', 'marked_{visitor_id}');
    }})();
    function handleSearch() {{
      const val = document.getElementById('q').value;
      document.getElementById('search-output').textContent = '查詢結果：' + val;
    }}
  </script>
</body>
</html>"""


class _TrackingTestServer:
    """本機模擬追蹤型網站（種 Cookie、記錄回訪次數、提供圖片/字型端點）。"""

    def __init__(self) -> None:
        self.visits: List[Dict[str, Any]] = []
        self._server: HTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.base_url: str = ""

    def start(self) -> None:
        visits = self.visits

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                if self.path.startswith("/api/soft-error"):
                    soft_body = (
                        b'{"ok":false,"message":"soft_register_error","secret":"MASK_ME"}'
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(soft_body)))
                    self.end_headers()
                    self.wfile.write(soft_body)
                    return
                if self.path.startswith("/api/fail-check"):
                    err_body = (
                        b'{"error":"mock_register_error","token":"SHOULD_MASK","reason":"rate_limit"}'
                    )
                    self.send_response(403)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err_body)))
                    self.end_headers()
                    self.wfile.write(err_body)
                    return
                if self.path.startswith("/static/"):
                    body = b"0" * 4096
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return

                cookie_header = self.headers.get("Cookie", "")
                returning = "veil_vid=" in cookie_header
                if returning:
                    visitor_id = cookie_header.split("veil_vid=", 1)[1].split(";", 1)[0]
                else:
                    visitor_id = f"v_{secrets.token_hex(6)}"

                visits.append(
                    {
                        "visitor_id": visitor_id,
                        "returning": returning,
                        "cookie_header": cookie_header,
                        "accept_language": self.headers.get("Accept-Language", ""),
                    }
                )

                html = _build_noisy_test_page(visitor_id, returning).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header(
                    "Set-Cookie",
                    f"veil_vid={visitor_id}; Path=/; Max-Age=86400; SameSite=Lax",
                )
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.base_url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None


@pytest.fixture
def tracking_server() -> Any:
    srv = _TrackingTestServer()
    srv.start()
    try:
        yield srv
    finally:
        srv.stop()


@pytest.mark.asyncio
async def test_fresh_visitor_isolation_and_low_token_compression(
    tracking_server: _TrackingTestServer,
) -> None:
    """核心端對端驗收：連續 3 次造訪皆被伺服器與前端視為全新訪客，並達成高壓縮率與低成本互動。"""
    cfg = VeilConfig(
        engine=EngineConfig(backend=EngineBackend.FIREFOX, headless=True),
        privacy=PrivacyConfig(
            mode=PrivacyMode.STRICT,
            ephemeral_storage=True,
            block_trackers=True,
            tracker_rules_path="config/tracker_rules.txt",
            bandwidth_saver=True,
            enforce_webrtc_protection=True,
        ),
        proxy=ProxyConfig(mode=ProxyMode.DIRECT),
    )

    seen_profiles: List[Tuple[int, int, str]] = []
    temp_dirs = []

    async with VeilBrowserClient(cfg) as client:
        for idx in range(3):
            async with client.new_fresh_session() as session:
                temp_dirs.append(session.temp_dir)
                seen_profiles.append(
                    (
                        session.profile.viewport_width,
                        session.profile.viewport_height,
                        session.profile.timezone_id,
                    )
                )
                snapshot = await session.goto(tracking_server.base_url, wait_until="load")

                # 1. 前端進入時絕不應讀到前一次殘留的 localStorage / sessionStorage
                assert "prevLocal=NONE prevSession=NONE" in snapshot.text_summary
                assert "returning=false" in snapshot.text_summary

                # 2. WebRTC 防真實 IP 洩漏驗證
                rtc_type = await session.page.evaluate("() => typeof window.RTCPeerConnection")
                assert rtc_type == "undefined"

                # 3. 追蹤器與省流攔截驗證
                stats = session.traffic_stats
                assert stats["blocked_trackers"] >= 1
                assert stats["blocked_bandwidth_saver"] >= 1

                # 4. 低 Token 語意壓縮率驗證（應大幅低於原始 25KB+ HTML）
                assert snapshot.raw_html_chars > 20000
                assert snapshot.compression_ratio >= 0.85

                # 5. 只在第一輪實測 @e1 填入文字與點擊按鈕，並驗證零 DOM 污染
                if idx == 0:
                    textbox = next(el for el in snapshot.elements if el.role == "textbox")
                    button = next(el for el in snapshot.elements if el.role == "button")
                    fill_res = await session.fill(textbox.ref, "隱私瀏覽器")
                    assert fill_res.ok is True
                    click_res = await session.click(button.ref)
                    assert click_res.ok is True

                    after = await session.observe()
                    assert "查詢結果：隱私瀏覽器" in after.text_summary

                    # 確認未在 DOM 上遺留任何代理標記
                    injected_count = await session.page.evaluate(
                        "() => document.querySelectorAll('[data-agent-id],[data-veil-ref]').length"
                    )
                    assert injected_count == 0

                    # 不存在的編號應回報可重試的 ElementNotFoundError
                    with pytest.raises(ElementNotFoundError):
                        await session.click("@e999")

    # 6. 伺服器端總計收到 3 次造訪，全部都是全新訪客且無任何重複 visitor_id
    assert len(tracking_server.visits) == 3
    assert all(v["returning"] is False for v in tracking_server.visits)
    assert all(v["cookie_header"] == "" for v in tracking_server.visits)
    visitor_ids = {v["visitor_id"] for v in tracking_server.visits}
    assert len(visitor_ids) == 3

    # 7. 所有 Session 的獨立暫存目錄皆已強制清除
    assert all(d is not None and not d.exists() for d in temp_dirs)


@pytest.mark.asyncio
async def test_camoufox_safe_fallback_and_strict_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """驗證當 Camoufox 無法匯入時：允許降級可安全切回標準 Firefox；停用降級則拋出明確錯誤。"""
    import veilbrowser.engines.camoufox_engine as cfx_mod

    def _raise_missing() -> Any:
        raise EngineUnavailableError(
            "模擬 Camoufox 不可用",
            module="engines.camoufox_engine",
            stage="import",
        )

    monkeypatch.setattr(cfx_mod, "_import_camoufox_symbols", _raise_missing)

    strict_cfg = VeilConfig(
        engine=EngineConfig(
            backend=EngineBackend.CAMOUFOX,
            fallback_to_standard=False,
        )
    )
    strict_client = VeilBrowserClient(strict_cfg)
    with pytest.raises(EngineUnavailableError):
        await strict_client.start()

    fallback_cfg = VeilConfig(
        engine=EngineConfig(
            backend=EngineBackend.CAMOUFOX,
            fallback_to_standard=True,
        )
    )
    async with VeilBrowserClient(fallback_cfg) as client:
        async with client.new_fresh_session() as session:
            assert session.backend_used == EngineBackend.FIREFOX.value


@pytest.mark.asyncio
async def test_camoufox_natural_device_and_fresh_visitor(
    tracking_server: _TrackingTestServer,
) -> None:
    """真實 Camoufox 核心驗收：無 webdriver 自動化標記、balanced 不殘缺 API、每次全新訪客。"""
    cfg = VeilConfig(
        engine=EngineConfig(
            backend=EngineBackend.CAMOUFOX,
            fallback_to_standard=False,
            headless=True,
        ),
        privacy=PrivacyConfig(
            mode=PrivacyMode.BALANCED,
            block_trackers=True,
            tracker_rules_path="config/tracker_rules.txt",
            bandwidth_saver=True,
            enforce_webrtc_protection=True,
        ),
        proxy=ProxyConfig(mode=ProxyMode.DIRECT),
    )

    temp_dirs = []
    async with VeilBrowserClient(cfg) as client:
        for idx in range(2):
            async with client.new_fresh_session() as session:
                temp_dirs.append(session.temp_dir)
                assert session.backend_used == EngineBackend.CAMOUFOX.value
                snapshot = await session.goto(tracking_server.base_url, wait_until="load")

                # 1. 核心自然度驗收：無自動化標記、balanced 模式下標準 API 完整不殘缺
                webdriver_flag = await session.page.evaluate("() => navigator.webdriver")
                assert webdriver_flag in (False, None)
                rtc_type = await session.page.evaluate("() => typeof window.RTCPeerConnection")
                assert rtc_type == "function"

                # 2. 每次皆為全新訪客且無本地殘留
                assert "prevLocal=NONE prevSession=NONE" in snapshot.text_summary
                assert "returning=false" in snapshot.text_summary

                # 3. 追蹤攔截與低 Token 語意壓縮皆正常運作
                assert session.traffic_stats["blocked_trackers"] >= 1
                assert snapshot.compression_ratio >= 0.85

                if idx == 0:
                    textbox = next(el for el in snapshot.elements if el.role == "textbox")
                    button = next(el for el in snapshot.elements if el.role == "button")
                    await session.fill(textbox.ref, "Camoufox驗證")
                    await session.click(button.ref)
                    after = await session.observe()
                    assert "查詢結果：Camoufox驗證" in after.text_summary

    assert len(tracking_server.visits) == 2
    assert all(v["returning"] is False for v in tracking_server.visits)
    assert len({v["visitor_id"] for v in tracking_server.visits}) == 2
    assert all(d is not None and not d.exists() for d in temp_dirs)


@pytest.mark.asyncio
async def test_interactive_startpage_and_wait_until_closed() -> None:
    """驗證人工直接開啟模式的離線起始頁載入與視窗關閉即自動退出銷毀機制。"""
    import asyncio
    from veilbrowser.ui.startpage import render_startpage_html

    cfg = VeilConfig(
        engine=EngineConfig(backend=EngineBackend.FIREFOX, headless=True),
        privacy=PrivacyConfig(bandwidth_saver=False),
    )
    async with VeilBrowserClient(cfg) as client:
        async with client.new_fresh_session() as session:
            html = render_startpage_html(
                session_id=session.session_id,
                backend=session.backend_used,
                viewport="1366x768",
                locale="zh-TW",
                timezone_id="Asia/Taipei",
                proxy_display="direct",
                tracker_rules_count=client.tracker_rule_count,
                webrtc_protected=True,
                bandwidth_saver=False,
            )
            await session.load_html(html)
            snap = await session.observe()
            assert "VeilBrowser" in snap.title
            assert session.session_id in snap.text_summary

            # 模擬使用者手動關掉分頁，確認 wait_until_closed 會立刻解除阻塞
            waiter = asyncio.create_task(session.wait_until_closed())
            await asyncio.sleep(0.1)
            await session.page.close()
            await asyncio.wait_for(waiter, timeout=5.0)
            temp_dir = session.temp_dir

        assert temp_dir is not None and not temp_dir.exists()


@pytest.mark.asyncio
async def test_feedback_collector_captures_http_and_console_errors(
    tracking_server: _TrackingTestServer,
    tmp_path: Any,
) -> None:
    """驗證即時診斷系統能捕獲網站 HTTP 403 JSON 錯誤與 Console 錯誤並正確遮罩機密。"""
    import json

    cfg = VeilConfig(
        engine=EngineConfig(backend=EngineBackend.FIREFOX, headless=True),
        privacy=PrivacyConfig(mode=PrivacyMode.BALANCED, bandwidth_saver=False),
    )
    async with VeilBrowserClient(cfg) as client:
        async with client.new_fresh_session() as session:
            await session.goto(tracking_server.base_url, wait_until="load")
            # 觸發模擬後端 403 API、HTTP 200 業務錯誤 JSON、前端 console.error 與頁內 alert 紅字
            await session.page.evaluate(
                """async () => {
                    await fetch('/api/fail-check?token=TOP_SECRET_ABC');
                    await fetch('/api/soft-error');
                    console.error('mock frontend register error');
                    const box = document.createElement('div');
                    box.setAttribute('role', 'alert');
                    box.textContent = '發生錯誤，請稍後再試';
                    document.body.appendChild(box);
                }"""
            )
            manual_snap = await session.record_feedback("按註冊送出跳出發生錯誤")
            report = await session.get_feedback_report()
            saved = await session.save_feedback_report(tmp_path)

            assert saved.exists()
            parsed = json.loads(saved.read_text(encoding="utf-8"))
            kinds = {ev["kind"] for ev in parsed["events"]}
            assert "http_error" in kinds
            assert "api_business_error" in kinds
            assert "console_error" in kinds
            assert "manual_feedback" in kinds

            http_ev = next(ev for ev in parsed["events"] if ev["kind"] == "http_error")
            assert http_ev["status"] == 403
            assert "TOP_SECRET_ABC" not in http_ev["url"]
            assert "SHOULD_MASK" not in http_ev["detail"]
            assert "mock_register_error" in http_ev["detail"]

            biz_ev = next(ev for ev in parsed["events"] if ev["kind"] == "api_business_error")
            assert biz_ev["status"] == 200
            assert "soft_register_error" in biz_ev["detail"]
            assert "MASK_ME" not in biz_ev["detail"]

            assert "發生錯誤，請稍後再試" in manual_snap["ui_alerts"]
            assert len(manual_snap["recent_api_calls"]) >= 2
            assert report["total_feedback_events"] >= 4


@pytest.mark.asyncio
async def test_persistent_profile_remembers_state_and_isolates_across_profiles(
    tracking_server: _TrackingTestServer,
    tmp_path: Any,
) -> None:
    """驗證具名持久空間：同空間重開會記住 Cookie/LocalStorage，不同空間之間 100% 物理隔離。"""
    cfg = VeilConfig(
        engine=EngineConfig(backend=EngineBackend.FIREFOX, headless=True),
        privacy=PrivacyConfig(mode=PrivacyMode.BALANCED, bandwidth_saver=False),
    )
    async with VeilBrowserClient(cfg) as client:
        # 1. 首次開啟 daily 空間（新訪客，並寫入 Cookie 與 localStorage）
        async with client.open_profile_session("daily", profiles_dir=tmp_path) as s1:
            assert s1.profile_name == "daily"
            assert s1.temp_dir is None
            snap1 = await s1.goto(tracking_server.base_url, wait_until="load")
            assert "returning=false" in snap1.text_summary
            assert "prevLocal=NONE" in snap1.text_summary

        # 2. 第二次重開同一個 daily 空間：應該記住上次的 Cookie 與 localStorage！
        async with client.open_profile_session("daily", profiles_dir=tmp_path) as s2:
            snap2 = await s2.goto(tracking_server.base_url, wait_until="load")
            assert "returning=true" in snap2.text_summary
            assert "prevLocal=NONE" not in snap2.text_summary

        # 3. 開啟另一個獨立空間 work：必須完全隔離、看不到 daily 的任何紀錄！
        async with client.open_profile_session("work", profiles_dir=tmp_path) as s3:
            snap3 = await s3.goto(tracking_server.base_url, wait_until="load")
            assert "returning=false" in snap3.text_summary
            assert "prevLocal=NONE" in snap3.text_summary


@pytest.mark.asyncio
async def test_phase_a_smart_article_diff_select_and_new_tab_tracking() -> None:
    """實機 Firefox 驗收 Phase A：<article> 過濾導覽列、同頁 Diff/NO_CHANGE、<select> 選單、target=_blank 新分頁自動切換。"""
    page_main = """<!DOCTYPE html>
<html lang="zh-TW">
<head><meta charset="utf-8"><title>報價監控站</title></head>
<body>
  <nav>
    <a href="#n1">頂部導覽選單一</a>
    <a href="#n2">頂部導覽選單二</a>
    <a href="#n3">頂部導覽選單三</a>
  </nav>
  <article>
    <h1>核心報價文章標題</h1>
    <p>這是一段長度超過一百二十個字元的真實文章正文內容，用來驗證語意快照器會優先鎖定 article 標籤，自動略過頂部多餘的導覽列文字與雜訊，大幅減少餵給 AI 模型的無效 Token 消耗，同時維持高精準度與完整重點擷取能力。</p>
    <p id="price">目前報價：$25,000</p>
    <label for="plan">方案選擇</label>
    <select id="plan" aria-label="方案選擇" onchange="document.getElementById('chosen').textContent='已選：'+this.value">
      <option value="basic">標準版</option>
      <option value="vip">VIP 方案</option>
    </select>
    <div id="chosen">已選：basic</div>
    <button type="button" onclick="document.getElementById('price').textContent='目前報價：$19,999（特價）'">刷新特價</button>
    <a href="/tab2" target="_blank" rel="noopener">開新分頁看詳情</a>
  </article>
</body>
</html>""".encode("utf-8")

    page_tab2 = """<!DOCTYPE html>
<html lang="zh-TW">
<head><meta charset="utf-8"><title>詳情新分頁</title></head>
<body><h1>歡迎來到新分頁詳情</h1><p>新分頁追蹤成功</p></body>
</html>""".encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            body = page_tab2 if self.path.startswith("/tab2") else page_main
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base_url = f"http://127.0.0.1:{port}"

    cfg = VeilConfig(
        engine=EngineConfig(backend=EngineBackend.FIREFOX, headless=True),
        privacy=PrivacyConfig(bandwidth_saver=False),
    )
    try:
        async with VeilBrowserClient(cfg) as client:
            async with client.new_fresh_session() as session:
                snap1 = await session.goto(base_url, wait_until="load")
                # 1. 驗證優先抽取 <article> 濾掉 <nav>
                assert snap1.content_source == "article"
                assert "核心報價文章標題" in snap1.text_summary
                assert "頂部導覽選單一" not in snap1.text_summary

                # 2. 驗證未變動重拍 -> NO_CHANGE
                snap_unchanged = await session.observe()
                diff_idle = session.format_snapshot(snap_unchanged, diff=True)
                assert "STATUS: NO_CHANGE" in diff_idle

                # 3. 驗證原生 <select> 下拉選單選取
                select_el = next(e for e in snap1.elements if e.role == "combobox")
                sel_res = await session.select(select_el.ref, "VIP 方案")
                assert sel_res.ok is True
                snap_after_sel = await session.observe()
                assert "已選：vip" in snap_after_sel.text_summary

                # 4. 驗證按鈕更新報價後，diff 模式僅顯示新價格
                btn_el = next(
                    e for e in snap_after_sel.elements if e.role == "button" and "刷新特價" in e.name
                )
                await session.click(btn_el.ref)
                snap_after_price = await session.observe()
                diff_price = session.format_snapshot(snap_after_price, diff=True)
                assert "目前報價：$19,999（特價）" in diff_price

                # 5. 驗證點擊 target=_blank 自動跟隨切換至新分頁，且能切回舊分頁
                link_el = next(
                    e for e in snap_after_price.elements if e.role == "link" and "開新分頁看詳情" in e.name
                )
                click_tab = await session.click(link_el.ref)
                assert "已自動切換至新分頁" in click_tab.message
                tabs = session.list_tabs()
                assert len(tabs) == 2
                assert tabs[1]["active"] is True
                snap_tab2 = await session.observe()
                assert "新分頁追蹤成功" in snap_tab2.text_summary

                snap_back_tab0 = await session.switch_tab(0)
                assert "核心報價文章標題" in snap_back_tab0.text_summary
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.asyncio
async def test_phase_b_json_capture_wait_for_response_and_429_alert() -> None:
    """實機 Firefox 驗收 Phase B：背景 JSON API 旁路擷取、wait_for_response 與 HTTP 429 限流紅燈。"""
    import asyncio

    page_html = """<!DOCTYPE html>
<html lang="zh-TW">
<head><meta charset="utf-8"><title>API 報價站</title></head>
<body>
  <h1>即時報價測試</h1>
  <button type="button" onclick="fetch('/api/price?token=leakme').then(r => r.json()).then(d => { document.getElementById('out').textContent = d.price; })">查報價</button>
  <button type="button" onclick="fetch('/api/limited')">觸發限流</button>
  <div id="out">待查</div>
</body>
</html>""".encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/api/price"):
                body = b'{"item":"RTX-5090","price":69900,"token":"supersecret"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
            elif self.path.startswith("/api/limited"):
                body = b'{"error":"too_many_requests"}'
                self.send_response(429)
                self.send_header("Content-Type", "application/json")
            else:
                body = page_html
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base_url = f"http://127.0.0.1:{port}"

    cfg = VeilConfig(
        engine=EngineConfig(backend=EngineBackend.FIREFOX, headless=True),
        privacy=PrivacyConfig(bandwidth_saver=False),
    )
    try:
        async with VeilBrowserClient(cfg) as client:
            async with client.new_fresh_session() as session:
                snap = await session.goto(base_url, wait_until="load")
                btn_price = next(e for e in snap.elements if "查報價" in e.name)
                btn_429 = next(e for e in snap.elements if "觸發限流" in e.name)

                # 1. 同時發動點擊與 wait_for_response，驗證毫秒級抓到背景 API 回應且自動去敏
                wait_task = asyncio.create_task(
                    session.wait_for_response("/api/price", timeout_ms=5000)
                )
                await asyncio.sleep(0.05)
                await session.click(btn_price.ref)
                resp_info = await wait_task
                assert resp_info["ok"] is True
                assert resp_info["status"] == 200
                assert "69900" in resp_info["body_excerpt"]
                assert "supersecret" not in resp_info["body_excerpt"]
                assert "leakme" not in resp_info["url"]

                # 2. 驗證旁路 JSON 環狀快取可事後過濾查詢
                captured = await session.get_captured_json(url_contains="/api/price")
                assert len(captured) >= 1
                assert "RTX-5090" in captured[-1]["body_excerpt"]

                # 3. 觸發 HTTP 429 並驗證快照頂部亮起 RATE_LIMITED 紅燈
                await session.click(btn_429.ref)
                await asyncio.sleep(0.2)
                snap2 = await session.observe()
                formatted = session.format_snapshot(snap2, diff=False)
                assert "[ALERT: RATE_LIMITED HTTP 429" in formatted
    finally:
        srv.shutdown()
        srv.server_close()


@pytest.mark.asyncio
async def test_real_browser_proxy_pool_rotation_and_failover() -> None:
    """實機 Firefox 驗收：真實瀏覽器流量穿過本機雙 Proxy 輪替，且節點掛掉時自動故障轉移。"""
    from veilbrowser.config import ProxyConfig, ProxyMode

    def _start_mock_http_proxy(exit_name: str, exit_ip: str) -> tuple[HTTPServer, int, list[str]]:
        hits: list[str] = []

        class ProxyHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

            def do_GET(self) -> None:  # noqa: N802
                hits.append(self.path)
                html = (
                    f"<!DOCTYPE html><html><head><meta charset='utf-8'>"
                    f"<title>{exit_name}</title></head>"
                    f"<body><h1>EXIT={exit_name}</h1><p>IP={exit_ip}</p>"
                    f"<p>PATH={self.path}</p></body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.end_headers()
                self.wfile.write(html)

        server = HTTPServer(("127.0.0.1", 0), ProxyHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, port, hits

    proxy_a, port_a, hits_a = _start_mock_http_proxy("Proxy-A", "203.0.113.10")
    proxy_b, port_b, hits_b = _start_mock_http_proxy("Proxy-B", "198.51.100.20")
    proxy_a_closed = False

    cfg = VeilConfig(
        engine=EngineConfig(backend=EngineBackend.FIREFOX, headless=True),
        privacy=PrivacyConfig(bandwidth_saver=False, block_trackers=False),
        proxy=ProxyConfig(
            mode=ProxyMode.POOL,
            pool_endpoints=[
                f"http://127.0.0.1:{port_a}",
                f"http://127.0.0.1:{port_b}",
            ],
            health_check_on_acquire=True,
            health_check_timeout_sec=1.5,
            dedup_recent_ips=False,
        ),
    )

    try:
        async with VeilBrowserClient(cfg) as client:
            # Session 1：流量必須真實穿過 Proxy-A
            async with client.new_fresh_session() as s1:
                snap1 = await s1.goto("http://veil-proxy-check.test/session1", wait_until="load")
                assert "EXIT=Proxy-A" in snap1.text_summary
                assert "IP=203.0.113.10" in snap1.text_summary
                assert len(hits_a) >= 1

            # Session 2：自動輪替改走 Proxy-B
            async with client.new_fresh_session() as s2:
                snap2 = await s2.goto("http://veil-proxy-check.test/session2", wait_until="load")
                assert "EXIT=Proxy-B" in snap2.text_summary
                assert "IP=198.51.100.20" in snap2.text_summary
                assert len(hits_b) >= 1

            # 模擬 Proxy-A 斷線：Session 3 應自動健檢跳過壞點，無縫故障轉移到 Proxy-B
            proxy_a.shutdown()
            proxy_a.server_close()
            proxy_a_closed = True

            async with client.new_fresh_session() as s3:
                snap3 = await s3.goto("http://veil-proxy-check.test/session3", wait_until="load")
                assert "EXIT=Proxy-B" in snap3.text_summary
                assert "IP=198.51.100.20" in snap3.text_summary
    finally:
        if not proxy_a_closed:
            proxy_a.shutdown()
            proxy_a.server_close()
        proxy_b.shutdown()
        proxy_b.server_close()


@pytest.mark.asyncio
async def test_v021_isolated_download_upload_screenshot_and_cleanup(tmp_path: Any) -> None:
    """實機 Firefox 驗收：隔離下載（關窗全毀）、檔案上傳（set_input_files）、按需 JPEG 截圖備援。"""
    import asyncio
    import base64
    from pathlib import Path

    page_html = """<!DOCTYPE html>
<html lang="zh-TW">
<head><meta charset="utf-8"><title>檔案與截圖測試頁</title></head>
<body>
  <h1>工作流檔案驗收</h1>
  <a href="/download" download="challenge.csv">下載報表</a>
  <label for="up">上傳檔案</label>
  <input id="up" aria-label="上傳檔案" type="file" onchange="document.getElementById('upout').textContent='已上傳：'+this.files[0].name" />
  <div id="upout">尚未上傳</div>
</body>
</html>""".encode("utf-8")

    csv_bytes = b"First Name,Last Name\nJensen,Huang\n"

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            if self.path.startswith("/download"):
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header(
                    "Content-Disposition", 'attachment; filename="../../challenge.csv"'
                )
                self.send_header("Content-Length", str(len(csv_bytes)))
                self.end_headers()
                self.wfile.write(csv_bytes)
            else:
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(page_html)))
                self.end_headers()
                self.wfile.write(page_html)

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base_url = f"http://127.0.0.1:{port}"

    sample_file = Path(tmp_path) / "invoice_demo.txt"
    sample_file.write_text("demo invoice payload", encoding="utf-8")

    cfg = VeilConfig(
        engine=EngineConfig(backend=EngineBackend.FIREFOX, headless=True),
        privacy=PrivacyConfig(bandwidth_saver=False, allow_downloads=True),
    )

    dl_path: Path | None = None
    shot_path: Path | None = None
    try:
        async with VeilBrowserClient(cfg) as client:
            async with client.new_fresh_session() as session:
                snap = await session.goto(base_url, wait_until="load")
                dl_link = next(e for e in snap.elements if "下載報表" in e.name)

                # 1. 測試隔離下載（含 ../../ 路徑穿越檔名清洗）
                wait_dl = asyncio.create_task(session.wait_for_download(timeout_ms=8000))
                await asyncio.sleep(0.05)
                await session.click(dl_link.ref)
                dl_rec = await wait_dl
                assert dl_rec["ok"] is True
                assert dl_rec["filename"] == "challenge.csv"
                dl_path = Path(dl_rec["path"])
                assert dl_path.is_file()
                assert dl_path.read_bytes() == csv_bytes
                assert session.temp_dir is not None
                assert dl_path.is_relative_to(session.temp_dir)

                # 2. 測試檔案上傳
                file_el = next(e for e in snap.elements if "上傳檔案" in e.name)
                up_res = await session.upload_file(file_el.ref, sample_file)
                assert up_res.ok is True
                snap_up = await session.observe()
                assert "已上傳：invoice_demo.txt" in snap_up.text_summary

                # 3. 測試按需 JPEG 截圖備援（含 MCP base64 輸出）
                shot = await session.screenshot(include_base64=True)
                assert shot["ok"] is True
                assert shot["mime_type"] == "image/jpeg"
                assert shot["bytes"] > 500
                shot_path = Path(shot["path"])
                assert shot_path.is_file()
                assert shot_path.is_relative_to(session.temp_dir)
                decoded = base64.b64decode(shot["base64"])
                assert decoded.startswith(b"\xff\xd8")

            # 4. 離開 session 後，下載檔與截圖必須隨 temp_dir 一併物理全毀！
            assert dl_path is not None and not dl_path.exists()
            assert shot_path is not None and not shot_path.exists()
    finally:
        srv.shutdown()
        srv.server_close()
