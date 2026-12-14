"""離線隱私瀏覽器起始頁產生器（零外部連線、零資料回傳）。"""

from __future__ import annotations

from html import escape
from typing import Optional


def render_startpage_html(
    *,
    session_id: str,
    backend: str,
    viewport: str,
    locale: str,
    timezone_id: str,
    proxy_display: str,
    tracker_rules_count: int,
    webrtc_protected: bool,
    bandwidth_saver: bool,
    profile_name: Optional[str] = None,
) -> str:
    """產生內建於記憶體的離線起始頁，依一次性訪客或持久空間呈現不同視覺與提示。"""
    s_id = escape(session_id)
    s_backend = escape(backend)
    s_vp = escape(viewport)
    s_locale = escape(locale)
    s_tz = escape(timezone_id)
    s_proxy = escape(proxy_display)
    s_webrtc = "已封鎖洩漏" if webrtc_protected else "未啟用"
    s_bw = "開啟（已攔截圖片／影音）" if bandwidth_saver else "關閉（完整圖片模式）"

    if profile_name:
        s_prof = escape(profile_name)
        page_title = f"VeilBrowser — 持久空間【{s_prof}】"
        badge_text = f"● 持久空間【{s_prof}】（保留書籤與登入・獨立隔離）"
        badge_bg = "rgba(88, 166, 255, 0.14)"
        badge_color = "#58a6ff"
        badge_border = "rgba(88, 166, 255, 0.4)"
        sub_text = (
            f"目前位於獨立持久空間「{s_prof}」，關閉視窗後會完整保留你的書籤、登入狀態與設定"
            "（隔離保存於系統本機 AppData，不污染專案資料夾），並持續啟用追蹤器攔截與代理防護。"
        )
        id_label = "目前持久空間"
        id_value = s_prof
        foot_tip = "提示：關閉視窗會安全保留本空間的書籤與登入；需要用完即毀請執行 `veilbrowser launch`。"
    else:
        page_title = "VeilBrowser — 全新隱私訪客工作階段"
        badge_text = "● 全新無痕訪客工作階段（關視窗即自動全毀）"
        badge_bg = "rgba(63, 185, 80, 0.14)"
        badge_color = "#3fb950"
        badge_border = "rgba(63, 185, 80, 0.35)"
        sub_text = (
            "此次工作階段無任何歷史 Cookie、LocalStorage 與快取。直接在上方瀏覽器網址列或下方輸入網址／關鍵字即可開始安全瀏覽；"
            "關閉視窗後，所有暫存痕跡將自動徹底清除。"
        )
        id_label = "訪客會話編號"
        id_value = s_id
        foot_tip = "提示：直接開啟多個分頁不受影響，關閉全部視窗後自動銷毀所有痕跡。"

    return f"""<!DOCTYPE html>
<html lang="zh-TW">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{page_title}</title>
  <style>
    :root {{
      color-scheme: dark;
      --bg: #0f1419;
      --card: #161d26;
      --border: #263241;
      --text: #e6edf3;
      --muted: #8b9bb0;
      --accent: #3fb950;
      --accent-blue: #58a6ff;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft JhengHei", sans-serif;
      background: radial-gradient(circle at top, #182230 0%, var(--bg) 60%);
      color: var(--text);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
    }}
    .wrap {{
      width: 100%;
      max-width: 760px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 16px;
      padding: 32px;
      box-shadow: 0 20px 50px rgba(0, 0, 0, 0.45);
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      background: {badge_bg};
      color: {badge_color};
      border: 1px solid {badge_border};
      border-radius: 999px;
      padding: 5px 14px;
      font-size: 13px;
      font-weight: 600;
    }}
    h1 {{
      margin: 16px 0 8px;
      font-size: 28px;
      letter-spacing: -0.3px;
    }}
    .sub {{
      margin: 0 0 24px;
      color: var(--muted);
      font-size: 14px;
      line-height: 1.6;
    }}
    .nav-box {{
      display: flex;
      gap: 10px;
      margin-bottom: 24px;
    }}
    .nav-box input {{
      flex: 1;
      padding: 13px 16px;
      border-radius: 10px;
      border: 1px solid var(--border);
      background: #0d1218;
      color: var(--text);
      font-size: 15px;
      outline: none;
    }}
    .nav-box input:focus {{
      border-color: var(--accent-blue);
    }}
    .nav-box button {{
      padding: 0 22px;
      border: none;
      border-radius: 10px;
      background: var(--accent-blue);
      color: #081018;
      font-size: 15px;
      font-weight: 700;
      cursor: pointer;
    }}
    .nav-box button:hover {{ opacity: 0.92; }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 12px;
    }}
    .item {{
      background: #10161e;
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 12px 14px;
    }}
    .label {{
      color: var(--muted);
      font-size: 12px;
      margin-bottom: 4px;
    }}
    .val {{
      font-size: 14px;
      font-weight: 600;
      word-break: break-all;
    }}
    .foot {{
      margin-top: 20px;
      font-size: 12px;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
    }}
  </style>
</head>
<body>
  <main class="wrap">
    <span class="badge">{badge_text}</span>
    <h1>VeilBrowser</h1>
    <p class="sub">{sub_text}</p>

    <form class="nav-box" onsubmit="return goTarget(event)">
      <input id="target" type="text" placeholder="輸入網址（例如 example.com）或搜尋關鍵字..." autofocus />
      <button type="submit">前往</button>
    </form>

    <section class="grid">
      <div class="item"><div class="label">{id_label}</div><div class="val">{id_value}</div></div>
      <div class="item"><div class="label">瀏覽器引擎</div><div class="val">{s_backend}</div></div>
      <div class="item"><div class="label">日常裝置視窗</div><div class="val">{s_vp}</div></div>
      <div class="item"><div class="label">語系 / 時區</div><div class="val">{s_locale} · {s_tz}</div></div>
      <div class="item"><div class="label">出口代理模式</div><div class="val">{s_proxy}</div></div>
      <div class="item"><div class="label">追蹤攔截規則</div><div class="val">{tracker_rules_count} 條規則啟用中</div></div>
      <div class="item"><div class="label">WebRTC 防洩漏</div><div class="val">{s_webrtc}</div></div>
      <div class="item"><div class="label">省流模式</div><div class="val">{s_bw}</div></div>
    </section>

    <div class="foot">
      <span>{foot_tip}</span>
      <span>Zero Telemetry · Offline Startpage</span>
    </div>
  </main>

  <script>
    function goTarget(ev) {{
      ev.preventDefault();
      const raw = (document.getElementById('target').value || '').trim();
      if (!raw) return false;
      if (/^https?:\\/\\//i.test(raw)) {{
        window.location.href = raw;
      }} else if (raw.includes('.') && !raw.includes(' ')) {{
        window.location.href = 'https://' + raw;
      }} else {{
        window.location.href = 'https://duckduckgo.com/?q=' + encodeURIComponent(raw);
      }}
      return false;
    }}
  </script>
</body>
</html>"""
