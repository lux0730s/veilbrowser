"""VeilBrowser CLI：同時支援「人工直接開啟隱私瀏覽器」與「AI Agent 低 Token 觀測」。"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import threading
from pathlib import Path
from typing import List, Optional

from veilbrowser.agent.client import VeilBrowserClient
from veilbrowser.config.models import EngineBackend, PrivacyMode, ProxyMode, VeilConfig
from veilbrowser.ui.startpage import render_startpage_html


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veilbrowser",
        description="VeilBrowser — 低成本 AI Agent 與人工雙用隱私瀏覽器",
    )
    parser.add_argument(
        "--config",
        type=str,
        default=None,
        help="YAML 設定檔路徑（預設使用 config/default.yaml 或內建預設值）",
    )
    parser.add_argument(
        "--backend",
        choices=[b.value for b in EngineBackend],
        default=None,
        help="覆蓋瀏覽器核心引擎（auto / firefox / chromium / camoufox）",
    )
    parser.add_argument(
        "--proxy-mode",
        choices=[m.value for m in ProxyMode],
        default=None,
        help="覆蓋代理出口模式（direct / pool / tor / gateway）",
    )
    parser.add_argument(
        "--headed",
        action="store_true",
        help="開啟可見瀏覽器視窗以供人工觀察",
    )
    parser.add_argument(
        "--ignore-https-errors",
        action="store_true",
        help="忽略 HTTPS 憑證錯誤（僅限企業 MITM Proxy 或自簽 CA 測試環境使用）",
    )

    sub = parser.add_subparsers(dest="command", required=False)

    p_launch = sub.add_parser(
        "launch",
        help="直接開啟一個全新無痕隱私瀏覽器視窗，關閉視窗後自動徹底銷毀所有痕跡",
    )
    p_launch.add_argument(
        "url",
        nargs="?",
        default=None,
        help="選填起始網址（留空則顯示離線隱私起始頁）",
    )
    p_launch.add_argument(
        "--profile",
        type=str,
        default=None,
        help="開啟具名持久空間（如 daily / work，自動記住書籤與登入於本機 AppData；留空為一次性無痕新訪客）",
    )
    p_launch.add_argument(
        "--managed",
        action="store_true",
        help="持久空間也強制使用 Playwright 託管模式（預設為原生正統瀏覽器，零 webdriver 以安全登入 Google 等帳號）",
    )
    p_launch.add_argument(
        "--native-browser",
        choices=["chrome", "firefox", "edge"],
        default=None,
        help="指定原生日常空間使用的正統瀏覽器（預設自動偵測 Chrome -> Firefox -> Edge）",
    )
    p_launch.add_argument(
        "--bandwidth-saver",
        action="store_true",
        help="人工瀏覽時也強制啟用省流模式（封鎖圖片／影音／字型）",
    )
    p_launch.add_argument(
        "--proxy-saver",
        action="store_true",
        help="高相容省流模式（專為按量住宅代理設計：僅擋圖片與影音、保留所有 JS/CSS/字型與驗證腳本）",
    )
    p_launch.add_argument(
        "--no-adblock",
        action="store_true",
        help="暫時停用廣告與追蹤攔截（遇到嚴格網站要求關閉廣告攔截時使用，仍維持完全無痕隔離）",
    )
    p_launch.add_argument(
        "--strict",
        action="store_true",
        help="改用 strict 極致防追蹤模式（停用 WebRTC 與 Service Worker）",
    )
    p_launch.add_argument(
        "--log-blocked",
        action="store_true",
        help="在終端機即時印出被攔截的第三方網址，方便排查誤殺",
    )
    p_launch.add_argument(
        "--no-feedback-log",
        action="store_true",
        help="關閉視窗時不寫入本機 logs/feedback_latest.json 診斷報告（純記憶體無痕）",
    )

    p_observe = sub.add_parser("observe", help="以全新訪客開啟網址並輸出低 Token 語意快照")
    p_observe.add_argument("url", help="目標網址 (http:// 或 https://)")
    p_observe.add_argument("--json", action="store_true", dest="as_json", help="輸出 JSON 格式")

    p_check = sub.add_parser("doctor", help="檢查本機設定、追蹤規則數與引擎可用狀態")
    p_check.add_argument("--json", action="store_true", dest="as_json", help="輸出 JSON 格式")

    p_proxy = sub.add_parser("proxy", help="出口代理健檢與 IP 防撞歷史管理")
    proxy_sub = p_proxy.add_subparsers(dest="proxy_action", required=True)
    p_proxy_chk = proxy_sub.add_parser(
        "check", help="實測目前出口 IP、延遲、國家地區與是否成功隔離家庭 IP"
    )
    p_proxy_chk.add_argument("--json", action="store_true", dest="as_json", help="輸出 JSON 格式")
    proxy_sub.add_parser("clear-history", help="清除本機近期已使用出口 IP 雜湊紀錄")

    p_profiles = sub.add_parser("profiles", help="管理本機具名持久空間（日常／工作空間分類管理）")
    prof_sub = p_profiles.add_subparsers(dest="profile_action", required=True)
    p_prof_list = prof_sub.add_parser("list", help="列出所有已建立之日常／工作持久空間")
    p_prof_list.add_argument("--json", action="store_true", dest="as_json", help="輸出 JSON 格式")
    p_prof_del = prof_sub.add_parser("delete", help="徹底刪除指定空間及其書籤與登入資料")
    p_prof_del.add_argument("name", help="要刪除的空間名稱")

    p_mcp = sub.add_parser(
        "mcp",
        help="啟動標準 MCP (Model Context Protocol) stdio Server 供 AI Agent 連接",
    )
    p_mcp.add_argument(
        "--max-sessions",
        type=int,
        default=5,
        help="同時允許活躍的無痕訪客會話上限（預設 5）",
    )
    p_mcp.add_argument(
        "--idle-timeout",
        type=float,
        default=300.0,
        help="閒置會話自動回收秒數（預設 300 秒）",
    )

    return parser


def _load_config(args: argparse.Namespace) -> VeilConfig:
    if args.config:
        cfg = VeilConfig.from_yaml(args.config)
    elif Path("config/default.yaml").exists():
        cfg = VeilConfig.from_yaml("config/default.yaml")
    else:
        cfg = VeilConfig()

    if args.backend:
        cfg.engine.backend = EngineBackend(args.backend)
    if args.proxy_mode:
        cfg.proxy.mode = ProxyMode(args.proxy_mode)
    if args.headed:
        cfg.engine.headless = False
    if getattr(args, "ignore_https_errors", False):
        cfg.engine.ignore_https_errors = True
    return cfg


def _normalize_target_url(raw_url: str) -> str:
    trimmed = raw_url.strip()
    if "://" not in trimmed:
        return f"https://{trimmed}"
    return trimmed


async def _cmd_launch_native_profile(
    cfg: VeilConfig,
    url: Optional[str],
    *,
    profile_name: str,
    native_browser: Optional[str] = None,
) -> int:
    """以原生正統瀏覽器啟動獨立持久空間（零自動化驅動，安全登入 Google／銀行等帳號）。"""
    from veilbrowser.profiles import (
        ProfileManager,
        detect_native_browser,
        launch_native_profile_and_wait,
    )
    from veilbrowser.proxy.manager import ProxyManager

    binary = detect_native_browser(preferred=native_browser)
    pm = ProfileManager()
    ws = pm.get_or_create(profile_name, backend=f"native:{binary.kind}")
    # 依瀏覽器核心分開目錄，絕不混用 Chrome 與 Firefox 的設定檔格式
    native_data_dir = ws.data_dir.parent / f"native_{binary.kind}"
    native_data_dir.mkdir(parents=True, exist_ok=True)

    proxy_mgr = ProxyManager(cfg.proxy)
    proxy, exit_ip_info = await proxy_mgr.acquire_with_dedup(session_id=f"prof_{ws.name}")
    proxy_display = proxy.masked_url() if proxy is not None else "direct（直連）"
    if exit_ip_info is not None:
        loc_parts = [p for p in (exit_ip_info.country, exit_ip_info.city) if p]
        loc_tag = f" [{' / '.join(loc_parts)}]" if loc_parts else ""
        proxy_display = f"{proxy_display} -> {exit_ip_info.ip}{loc_tag}"

    if url:
        start_target = _normalize_target_url(url)
    else:
        start_file = ws.data_dir.parent / "startpage.html"
        start_html = render_startpage_html(
            session_id=f"prof_{ws.name}",
            backend=f"原生正統 {binary.kind.capitalize()}（零自動化驅動）",
            viewport="自由縮放桌面視窗",
            locale="zh-TW",
            timezone_id="Asia/Taipei",
            proxy_display=proxy_display,
            tracker_rules_count=0,
            webrtc_protected=cfg.privacy.enforce_webrtc_protection,
            bandwidth_saver=False,
            profile_name=ws.name,
        )
        start_file.write_text(start_html, encoding="utf-8")
        start_target = start_file.resolve().as_uri()

    print("========================================")
    print(f"  VeilBrowser 原生日常空間【{ws.name}】（零自動化驅動・支援 Google 安全登入）")
    print("========================================")
    print(f"  瀏覽器核心 : {binary.kind.capitalize()} ({binary.executable})")
    print(f"  獨立資料夾 : {native_data_dir}")
    print(f"  出口模式   : {proxy_display}")
    print("----------------------------------------")
    print("  此空間與你電腦原本的瀏覽器完全隔離，且無任何自動化標記。")
    print(f"  關閉視窗後，空間【{ws.name}】的書籤與登入將安全保留供下次使用。")

    code = await asyncio.to_thread(
        launch_native_profile_and_wait,
        binary,
        user_data_dir=native_data_dir,
        start_target=start_target,
        proxy=proxy,
        enforce_webrtc_protection=cfg.privacy.enforce_webrtc_protection,
    )
    print("\n----------------------------------------")
    print(f"  空間【{ws.name}】已安全關閉，所有書籤與登入皆已保留。")
    print("----------------------------------------")
    return code


async def _cmd_launch(
    cfg: VeilConfig,
    url: Optional[str],
    *,
    profile_name: Optional[str] = None,
    explicit_backend: bool = False,
    managed: bool = False,
    native_browser: Optional[str] = None,
    bandwidth_saver: bool = False,
    proxy_saver: bool = False,
    no_adblock: bool = False,
    strict_mode: bool = False,
    log_blocked: bool = False,
    save_feedback_log: bool = True,
) -> int:
    # 日常持久空間預設採用「原生正統瀏覽器（零 webdriver）」，安全登入 Google 等帳號不跳警告
    if profile_name and not managed and not explicit_backend:
        return await _cmd_launch_native_profile(
            cfg,
            url,
            profile_name=profile_name,
            native_browser=native_browser,
        )

    # 人工直接開啟模式：一律開啟可見視窗，預設保留圖片／字型讓瀏覽體驗自然
    cfg.engine.headless = False
    if profile_name and not explicit_backend:
        cfg.engine.backend = EngineBackend.FIREFOX
    if proxy_saver:
        cfg.privacy.bandwidth_saver = True
        cfg.privacy.blocked_resource_types = ["media", "image"]
    else:
        cfg.privacy.bandwidth_saver = bandwidth_saver
    if no_adblock:
        cfg.privacy.block_trackers = False
    if strict_mode:
        cfg.privacy.mode = PrivacyMode.STRICT
    if log_blocked:
        cfg.privacy.log_blocked = True

    async with VeilBrowserClient(cfg) as client:
        session_cm = (
            client.open_profile_session(profile_name)
            if profile_name
            else client.new_fresh_session()
        )
        async with session_cm as session:
            # 開啟終端機即時反饋監聽（網站發生 4xx/5xx、請求失敗、JS 報錯立即印出）
            session.set_live_feedback(True)
            proxy_display = (
                session.proxy.masked_url()
                if session.proxy is not None
                else "direct（直連）"
            )
            if session.exit_ip_info is not None:
                loc_parts = [
                    p
                    for p in (
                        session.exit_ip_info.country,
                        session.exit_ip_info.city,
                    )
                    if p
                ]
                loc_tag = f" [{' / '.join(loc_parts)}]" if loc_parts else ""
                proxy_display = f"{proxy_display} -> {session.exit_ip_info.ip}{loc_tag}"
            tracker_info = (
                f"{client.tracker_rule_count} 條規則啟用中"
                if cfg.privacy.block_trackers
                else "已關閉（純無痕模式）"
            )
            mode_banner = (
                f"VeilBrowser 持久空間【{profile_name}】（記住書籤與登入，存於本機 AppData）"
                if profile_name
                else "VeilBrowser 全新隱私訪客視窗已啟動（關窗即物理全毀）"
            )
            print("========================================")
            print(f"  {mode_banner}")
            print("========================================")
            print(f"  會話編號   : {session.session_id}")
            print(f"  核心引擎   : {session.backend_used}")
            print(f"  隱私模式   : {cfg.privacy.mode.value}")
            print(
                f"  日常裝置   : {session.profile.viewport_width}x{session.profile.viewport_height} "
                f"({session.profile.locale} / {session.profile.timezone_id})"
            )
            print(f"  出口模式   : {proxy_display}")
            print(f"  追蹤攔截   : {tracker_info}")
            print(f"  WebRTC防護 : {'開啟' if cfg.privacy.enforce_webrtc_protection else '關閉'}")
            print("  即時反饋   : 已開啟（HTTP 4xx/5xx、HTTP 200 業務錯誤、失敗請求與 JS 錯誤即時顯示）")
            print("----------------------------------------")
            print("  操作說明：")
            print("   1. 直接在彈出的瀏覽器視窗自由瀏覽網頁。")
            print("   2. 若畫面跳出「發生錯誤」或任何異常，不用關視窗，直接在此黑窗輸入一句描述按 Enter")
            print("      （或直接按 Enter），立即抓拍當下畫面紅字、URL 與最近 15 支 API 寫入反饋報告！")
            if profile_name:
                print(f"   3. 關閉瀏覽器視窗後，空間【{profile_name}】的書籤與登入將保留供下次使用。")
            else:
                print("   3. 關閉瀏覽器視窗（或按 Ctrl+C）後自動徹底銷毀所有痕跡。")

            if url:
                target = _normalize_target_url(url)
                await session.goto(target)
            else:
                start_html = render_startpage_html(
                    session_id=session.session_id,
                    backend=session.backend_used,
                    viewport=(
                        "自由縮放桌面視窗"
                        if profile_name
                        else f"{session.profile.viewport_width}x{session.profile.viewport_height}"
                    ),
                    locale=session.profile.locale,
                    timezone_id=session.profile.timezone_id,
                    proxy_display=proxy_display,
                    tracker_rules_count=(
                        client.tracker_rule_count if cfg.privacy.block_trackers else 0
                    ),
                    webrtc_protected=cfg.privacy.enforce_webrtc_protection,
                    bandwidth_saver=cfg.privacy.bandwidth_saver,
                    profile_name=profile_name,
                )
                await session.load_html(start_html)

            async def _stdin_feedback_loop() -> None:
                if not sys.stdin or not sys.stdin.isatty():
                    return
                loop = asyncio.get_running_loop()
                queue: asyncio.Queue[Optional[str]] = asyncio.Queue()

                def _reader_thread() -> None:
                    try:
                        while True:
                            line = sys.stdin.readline()
                            loop.call_soon_threadsafe(queue.put_nowait, line)
                            if line == "":
                                return
                    except Exception:  # noqa: BLE001
                        loop.call_soon_threadsafe(queue.put_nowait, None)

                # 使用 daemon 執行緒，避免使用者關閉瀏覽器視窗時卡在 stdin.readline
                threading.Thread(target=_reader_thread, daemon=True).start()

                while True:
                    line = await queue.get()
                    if line is None or line == "":
                        return
                    note = line.strip()
                    snap = await session.record_feedback(note=note)
                    # 主動按 Enter 抓拍反饋時，只要沒明示 --no-feedback-log 就立即落地
                    if save_feedback_log:
                        await session.save_feedback_report("logs")
                    print(
                        f"  [已封存現場反饋] 頁內提示={len(snap['ui_alerts'])} 筆 | "
                        f"最近 API={len(snap['recent_api_calls'])} 筆"
                        + ("（已同步寫入 logs/feedback_latest.json）" if save_feedback_log else ""),
                        flush=True,
                    )

            close_task = asyncio.create_task(session.wait_until_closed())
            stdin_task = asyncio.create_task(_stdin_feedback_loop())
            try:
                await close_task
            except KeyboardInterrupt:
                print("\n收到中斷訊號，正在安全關閉並清除暫存痕跡...")
            finally:
                if not stdin_task.done():
                    stdin_task.cancel()
                if not close_task.done():
                    close_task.cancel()

            stats = session.traffic_stats
            report = await session.get_feedback_report()
            saved_path: Optional[Path] = None
            # 日常持久空間關閉時不主動寫垃圾 log，僅於一次性除錯或使用者曾主動抓拍反饋時落地
            should_persist_on_exit = save_feedback_log and (
                (not profile_name) or bool(report.get("manual_snapshots"))
            )
            if should_persist_on_exit:
                saved_path = await session.save_feedback_report("logs")

        # 離開 session context 後已自動銷毀 Cookie 與暫存目錄
        print("\n----------------------------------------")
        print(
            f"  本次共攔截 {stats['blocked_trackers']} 個追蹤請求、"
            f"{stats['blocked_bandwidth_saver']} 個省流項目（總請求 {stats['total_requests']}）。"
        )
        print(
            f"  收到網站錯誤反饋：{report['total_feedback_events']} 筆"
            f"（分布：{report['event_counts'] or '無異常'}）。"
        )
        if saved_path is not None:
            print(f"  詳細去敏反饋報告已存至：{saved_path.resolve()}")
        if profile_name:
            if session.context_close_failed:
                print(
                    f"  [警告] 空間【{profile_name}】瀏覽器視窗關閉時回報異常，請確認背景無殘留瀏覽器行程。"
                )
            else:
                print(
                    f"  空間【{profile_name}】的書籤與登入狀態已保存於本機 AppData（不污染專案目錄）。"
                )
        elif session.cleanup_ok:
            print("  所有 Cookie、儲存資料與暫存目錄已徹底清除，下次開啟將是全新訪客。")
        else:
            reasons: list[str] = []
            if session.context_close_failed:
                reasons.append("瀏覽器上下文關閉回報異常（背景可能仍有殘留行程）")
            if session.cleanup_failed:
                reasons.append(f"暫存目錄無法刪除（請手動檢查：{session.temp_dir}）")
            print(f"  [警告] 資源未完全清除：{'；'.join(reasons) or '請檢查日誌'}。")
        print("----------------------------------------")
    exit_ok = (
        (not session.context_close_failed)
        if profile_name
        else session.cleanup_ok
    )
    return 0 if exit_ok else 1


async def _cmd_observe(cfg: VeilConfig, url: str, as_json: bool) -> int:
    async with VeilBrowserClient(cfg) as client:
        async with client.new_fresh_session() as session:
            snapshot = await session.goto(_normalize_target_url(url))
            if as_json:
                payload = {
                    "session_id": session.session_id,
                    "backend": session.backend_used,
                    "profile": {
                        "viewport": f"{session.profile.viewport_width}x{session.profile.viewport_height}",
                        "locale": session.profile.locale,
                        "timezone": session.profile.timezone_id,
                    },
                    "url": snapshot.url,
                    "title": snapshot.title,
                    "compression_ratio": snapshot.compression_ratio,
                    "raw_html_chars": snapshot.raw_html_chars,
                    "snapshot_chars": snapshot.snapshot_chars,
                    "traffic_stats": session.traffic_stats,
                    "elements": [
                        {
                            "ref": el.ref,
                            "role": el.role,
                            "name": el.name,
                            "disabled": el.disabled,
                        }
                        for el in snapshot.elements
                    ],
                    "text_summary": snapshot.text_summary,
                }
                print(json.dumps(payload, ensure_ascii=False, indent=2))
            else:
                print(snapshot.to_prompt_text())
                print("\n--- METRICS ---")
                print(
                    f"Session={session.session_id} | Engine={session.backend_used} | "
                    f"Token/Char Saved={snapshot.compression_ratio * 100:.1f}% "
                    f"({snapshot.raw_html_chars} -> {snapshot.snapshot_chars} chars) | "
                    f"Blocked={session.traffic_stats['blocked_total']}/{session.traffic_stats['total_requests']}"
                )
    return 0


def _cmd_doctor(cfg: VeilConfig, as_json: bool) -> int:
    from veilbrowser.engines.camoufox_engine import check_camoufox_status
    from veilbrowser.engines.factory import resolve_effective_backend

    client = VeilBrowserClient(cfg)
    cfx = check_camoufox_status()

    report = {
        "configured_backend": cfg.engine.backend.value,
        "effective_backend": resolve_effective_backend(cfg.engine.backend).value,
        "fallback_to_standard": cfg.engine.fallback_to_standard,
        "ignore_https_errors": cfg.engine.ignore_https_errors,
        "camoufox_installed": bool(cfx["package_installed"] and cfx["binary_ready"]),
        "camoufox_package_installed": cfx["package_installed"],
        "camoufox_binary_ready": cfx["binary_ready"],
        "camoufox_reason": cfx["reason"],
        "proxy_mode": cfg.proxy.mode.value,
        "tracker_rules_loaded": client.tracker_rule_count,
        "bandwidth_saver": cfg.privacy.bandwidth_saver,
        "webrtc_protection": cfg.privacy.enforce_webrtc_protection,
    }
    if as_json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        for k, v in report.items():
            print(f"{k}: {v}")
    return 0


async def _cmd_proxy(cfg: VeilConfig, action: str, as_json: bool) -> int:
    from veilbrowser.proxy.manager import ProxyManager

    mgr = ProxyManager(cfg.proxy)
    if action == "clear-history":
        mgr.ip_guard.clear()
        print("已清除本機近期出口 IP 雜湊紀錄。")
        return 0

    if action == "check":
        result = await mgr.check_current_exit()
        if as_json:
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return 0 if result["ok"] else 1

        print("========================================")
        print("  VeilBrowser 出口 IP 與代理健檢報告")
        print("========================================")
        print(f"  代理模式   : {result['mode']}")
        print(f"  出口端點   : {result['endpoint']}")
        direct = result.get("direct_ip")
        exit_ip = result.get("exit_ip")
        if isinstance(direct, dict):
            print(f"  家庭直連IP : {direct.get('ip')} ({direct.get('country')} / {direct.get('city')})")
        if isinstance(exit_ip, dict):
            print(
                f"  瀏覽器出口 : {exit_ip.get('ip')} ({exit_ip.get('country')} / {exit_ip.get('city')} | "
                f"時區 {exit_ip.get('timezone') or '未知'} | 延遲 {exit_ip.get('latency_ms')}ms)"
            )
            if exit_ip.get("isp"):
                print(f"  出口 ISP   : {exit_ip.get('isp')}")
        else:
            print("  瀏覽器出口 : 探測失敗（請確認代理已啟動且網路可連線）")
        print(f"  已隔離家網 : {'是（成功切換獨立出口 IP）' if result['ip_changed'] else '否（目前仍使用家庭直連 IP）'}")
        print(f"  近期碰撞   : {'是（最近已用過，開視窗時會自動重抽）' if result['recently_used'] else '否（全新未使用 IP）'}")
        print(f"  去重紀錄數 : {result['history_count']} 筆（僅存本機雜湊）")
        print("========================================")
        return 0 if result["ok"] else 1
    return 1


def _cmd_profiles(action: str, *, name: Optional[str], as_json: bool) -> int:
    from veilbrowser.profiles.manager import ProfileManager

    pm = ProfileManager()
    if action == "list":
        profiles = pm.list_profiles()
        if as_json:
            print(
                json.dumps(
                    {
                        "root": str(pm.base_dir),
                        "profiles": [p.to_summary_dict() for p in profiles],
                    },
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 0
        print(f"本機持久空間根目錄：{pm.base_dir}")
        if not profiles:
            print("（尚未建立任何持久空間，執行 veilbrowser launch --profile daily 即可自動建立）")
            return 0
        for p in profiles:
            print(
                f"  - {p.name} | 分類={p.category} | 引擎={p.backend} | 最後使用={p.last_used_at}"
            )
        return 0

    if action == "delete" and name:
        deleted = pm.delete_profile(name)
        if deleted:
            print(f"已徹底刪除空間【{name}】及其所有書籤與登入紀錄。")
            return 0
        print(f"找不到空間：{name}")
        return 1
    return 1


def main(argv: Optional[List[str]] = None) -> int:
    # 防止 Windows 舊式終端機（CP950 等）在印出非預期字元時觸發 UnicodeEncodeError
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(errors="replace")
        except Exception:  # noqa: BLE001
            pass
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(errors="replace")
        except Exception:  # noqa: BLE001
            pass

    parser = _build_parser()
    args = parser.parse_args(argv)
    cfg = _load_config(args)

    command = args.command or "launch"
    if command == "doctor":
        return _cmd_doctor(cfg, getattr(args, "as_json", False))
    if command == "proxy":
        return asyncio.run(
            _cmd_proxy(cfg, args.proxy_action, getattr(args, "as_json", False))
        )
    if command == "profiles":
        return _cmd_profiles(
            args.profile_action,
            name=getattr(args, "name", None),
            as_json=getattr(args, "as_json", False),
        )
    if command == "mcp":
        from veilbrowser.mcp.server import serve_stdio

        return asyncio.run(
            serve_stdio(
                cfg,
                max_sessions=getattr(args, "max_sessions", 5),
                idle_timeout_sec=getattr(args, "idle_timeout", 300.0),
            )
        )
    if command == "observe":
        return asyncio.run(_cmd_observe(cfg, args.url, args.as_json))
    if command == "launch":
        return asyncio.run(
            _cmd_launch(
                cfg,
                getattr(args, "url", None),
                profile_name=getattr(args, "profile", None),
                explicit_backend=bool(args.backend),
                managed=getattr(args, "managed", False),
                native_browser=getattr(args, "native_browser", None),
                bandwidth_saver=getattr(args, "bandwidth_saver", False),
                proxy_saver=getattr(args, "proxy_saver", False),
                no_adblock=getattr(args, "no_adblock", False),
                strict_mode=getattr(args, "strict", False),
                log_blocked=getattr(args, "log_blocked", False),
                save_feedback_log=not getattr(args, "no_feedback_log", False),
            )
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
