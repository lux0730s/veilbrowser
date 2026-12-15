"""低 Token 語意快照器：以原生無障礙樹壓縮頁面，達成零 DOM 污染與高壓縮率。"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from veilbrowser.config.models import SemanticConfig
from veilbrowser.semantic.models import PageSnapshot, SemanticElement

# 可供 AI Agent 直接互動的標準 ARIA 角色清單
INTERACTIVE_ROLES = frozenset(
    {
        "button",
        "link",
        "textbox",
        "searchbox",
        "combobox",
        "checkbox",
        "radio",
        "switch",
        "tab",
        "menuitem",
        "option",
        "slider",
        "spinbutton",
    }
)

# 解析 Playwright aria_snapshot YAML 單行格式，例如：
#   - button "送出" [disabled]
#   - checkbox "同意條款" [checked]
#   - textbox "搜尋": hello
_ARIA_LINE_RE = re.compile(
    r'^\s*-\s+(?P<role>[a-zA-Z]+)'
    r'(?:\s+"(?P<name>(?:\\.|[^"\\])*)")?'
    r'(?P<attrs>(?:\s+\[[^\]]+\])*)'
    r'(?::\s*(?P<tail>.*))?$'
)


def _unescape_aria_name(raw: str) -> str:
    return raw.replace('\\"', '"').replace("\\\\", "\\").strip()


_FORM_CONTROL_ROLES = frozenset(
    {
        "textbox",
        "searchbox",
        "combobox",
        "spinbutton",
        "checkbox",
        "radio",
        "switch",
    }
)

_LABEL_CONTEXT_ROLES = frozenset(
    {
        "text",
        "paragraph",
        "heading",
        "generic",
        "strong",
        "emphasis",
        "term",
        "caption",
        "label",
    }
)


def _extract_nearby_label_hint(raw_lines: List[str], current_idx: int) -> Optional[str]:
    """為無 accessible name 的表單元件往前回溯鄰近純文字標籤（零 DOM 污染、通用無特化）。"""
    checked = 0
    for back_idx in range(current_idx - 1, max(-1, current_idx - 6), -1):
        prev_line = raw_lines[back_idx]
        if not prev_line.strip():
            continue
        checked += 1
        if checked > 4:
            break
        m = _ARIA_LINE_RE.match(prev_line)
        if not m:
            continue
        prev_role = m.group("role").lower()
        if prev_role in INTERACTIVE_ROLES:
            # 碰到前一個互動元件就停止，絕不誤借別人的標籤
            break
        if prev_role not in _LABEL_CONTEXT_ROLES:
            continue

        raw_label = (m.group("name") or "").strip()
        if not raw_label:
            tail = (m.group("tail") or "").strip()
            if tail and not tail.startswith("/"):
                raw_label = tail.strip('"').strip("'")

        if not raw_label:
            # 純容器節點（例如 `- generic:`），繼續往上一行找
            continue

        cleaned = _unescape_aria_name(raw_label)
        if 1 <= len(cleaned) <= 64:
            escaped = cleaned.replace('"', "'")
            return f'near="{escaped}"'
        # 超過 64 字屬於長說明段落，非欄位標籤，停止回溯
        break
    return None


def _shorten_url_hint(raw_url: str) -> Optional[str]:
    """為無名連結萃取去參數之精簡網址線索，避免洩漏 query token。"""
    cleaned = raw_url.strip().strip('"').strip("'")
    if not cleaned:
        return None
    parsed = urlparse(cleaned)
    if parsed.hostname:
        path = parsed.path if parsed.path and parsed.path != "/" else ""
        short = f"{parsed.hostname}{path}"
    else:
        short = cleaned.split("?", 1)[0]
    if len(short) > 48:
        short = short[:45] + "..."
    return f"href={short}" if short else None


def parse_aria_snapshot_yaml(
    aria_yaml: str,
    *,
    max_elements: int = 120,
) -> Tuple[List[SemanticElement], bool]:
    """將 Playwright aria_snapshot YAML 壓縮為精簡的 @e1..@eN 可互動元件清單。"""
    elements: List[SemanticElement] = []
    seen_counts: Dict[Tuple[str, str], int] = {}
    truncated = False
    raw_lines = aria_yaml.splitlines()

    for idx, line in enumerate(raw_lines):
        match = _ARIA_LINE_RE.match(line)
        if not match:
            continue
        role = match.group("role").lower()
        if role not in INTERACTIVE_ROLES:
            continue

        raw_name = match.group("name") or ""
        name = _unescape_aria_name(raw_name)
        attrs = (match.group("attrs") or "").lower()
        tail = (match.group("tail") or "").strip()

        # 若該行尾部有純文字內容且未標註 name（如無標籤按鈕），取作參考值
        value: str | None = None
        if tail and not tail.startswith("/"):
            if role in ("textbox", "searchbox", "combobox", "spinbutton"):
                value = tail.strip('"')
            elif not name:
                name = tail.strip('"')

        # 針對無名連結，偷看縮排子行是否含 `- /url: ...` 補上短網址線索（零 DOM 污染）
        hint: Optional[str] = None
        if not name and role == "link":
            base_indent = len(line) - len(line.lstrip(" "))
            for sub_line in raw_lines[idx + 1 : idx + 5]:
                if not sub_line.strip():
                    continue
                sub_indent = len(sub_line) - len(sub_line.lstrip(" "))
                if sub_indent <= base_indent:
                    break
                stripped_sub = sub_line.strip()
                if stripped_sub.startswith("- /url:"):
                    hint = _shorten_url_hint(stripped_sub[len("- /url:") :])
                    break
        elif not name and role in _FORM_CONTROL_ROLES:
            # 針對未綁定 <label for=...> 的表單輸入框／選單，回溯鄰近文字補上 near="..." 提示
            # 同時保持 element.name="" 以確保底層仍以 get_by_role(role).nth(occurrence) 精準定位
            hint = _extract_nearby_label_hint(raw_lines, idx)

        checked: bool | None = None
        if "[checked]" in attrs:
            checked = True
        elif "[unchecked]" in attrs or role in ("checkbox", "radio", "switch"):
            checked = False

        disabled = "[disabled]" in attrs

        key = (role, name)
        occurrence = seen_counts.get(key, 0)
        seen_counts[key] = occurrence + 1

        if len(elements) >= max_elements:
            truncated = True
            break

        ref = f"@e{len(elements) + 1}"
        elements.append(
            SemanticElement(
                ref=ref,
                role=role,
                name=name,
                occurrence=occurrence,
                value=value,
                checked=checked,
                disabled=disabled,
                hint=hint,
            )
        )

    return elements, truncated


def compact_plain_text(raw_text: str, *, max_chars: int = 6000) -> Tuple[str, bool]:
    """清理多餘空行與重複空白並截斷至設定字元上限。"""
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in raw_text.splitlines()]
    cleaned = "\n".join(ln for ln in lines if ln)
    if len(cleaned) <= max_chars:
        return cleaned, False
    return cleaned[:max_chars].rstrip(), True


class SemanticSnapshotter:
    """從 Playwright Page 擷取零 DOM 污染的低 Token 語意快照。"""

    def __init__(self, config: SemanticConfig) -> None:
        self._config = config

    async def capture(self, page: Any) -> PageSnapshot:
        """擷取目標頁面的語意元素索引、精簡正文與壓縮率統計。"""
        # 若剛觸發點擊導覽，等待新頁面 DOM 就緒，避免 aria_snapshot 撞上頁面切換瞬間
        try:
            await page.wait_for_load_state("domcontentloaded", timeout=5000)
        except Exception:  # noqa: BLE001
            pass

        url: str = page.url
        title: str = await page.title()

        # 1. 優先透過原生 aria_snapshot（不對網頁 DOM 寫入任何標記），遇切換瞬間自動重試一次
        aria_yaml = ""
        for _attempt in range(2):
            try:
                aria_yaml = await page.locator("body").aria_snapshot(
                    mode="default",
                    timeout=8000,
                )
                break
            except TypeError:
                aria_yaml = await page.locator("body").aria_snapshot(timeout=8000)
                break
            except Exception:  # noqa: BLE001
                try:
                    await page.wait_for_load_state("domcontentloaded", timeout=3000)
                except Exception:  # noqa: BLE001
                    pass
                aria_yaml = ""

        elements, truncated_elements = parse_aria_snapshot_yaml(
            aria_yaml,
            max_elements=self._config.max_interactive_elements,
        )

        # 2. 只讀萃取純文字摘要與原始 HTML 長度（優先鎖定 <article>/<main> 濾掉導覽列，低於門檻安全退回 body）
        metrics = await page.evaluate(
            """() => {
                const htmlLen = document.documentElement ? document.documentElement.outerHTML.length : 0;
                const MIN_MAIN_CHARS = 120;
                const selectors = ['article', 'main', '[role="main"]'];
                for (const sel of selectors) {
                    const el = document.querySelector(sel);
                    if (el) {
                        const t = (el.innerText || '').trim();
                        if (t.length >= MIN_MAIN_CHARS) {
                            return { htmlLen, text: t, contentSource: sel };
                        }
                    }
                }
                const text = document.body ? (document.body.innerText || '') : '';
                return { htmlLen, text, contentSource: 'body' };
            }"""
        )
        raw_html_chars = int(metrics.get("htmlLen", 0))
        content_source = str(metrics.get("contentSource", "body") or "body")
        text_summary, truncated_text = compact_plain_text(
            str(metrics.get("text", "")),
            max_chars=self._config.max_text_chars,
        )

        snapshot = PageSnapshot(
            url=url,
            title=title,
            elements=elements,
            text_summary=text_summary,
            raw_html_chars=raw_html_chars,
            truncated_elements=truncated_elements,
            truncated_text=truncated_text,
            content_source=content_source,
        )
        snapshot.snapshot_chars = len(snapshot.to_prompt_text())
        return snapshot
