"""低 Token 語意快照與 Agent 操作結果資料模型。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass(frozen=True)
class SemanticElement:
    """網頁中可供 AI Agent 精準互動的語意元素（@e1, @e2 ...）。"""

    ref: str
    role: str
    name: str
    occurrence: int = 0
    value: Optional[str] = None
    checked: Optional[bool] = None
    disabled: bool = False
    hint: Optional[str] = None

    def to_compact_line(self) -> str:
        """輸出極簡單行格式，大幅節省 LLM Token。"""
        parts = [f"[{self.ref}]", self.role]
        if self.name:
            escaped = self.name.replace("\n", " ").strip()
            parts.append(f'"{escaped}"')
        elif self.hint:
            parts.append(f"({self.hint})")
        if self.value:
            parts.append(f"val={self.value!r}")
        if self.checked is not None:
            parts.append(f"checked={str(self.checked).lower()}")
        if self.disabled:
            parts.append("(disabled)")
        return " ".join(parts)


@dataclass
class PageSnapshot:
    """單頁低 Token 語意觀測結果。"""

    url: str
    title: str
    elements: List[SemanticElement] = field(default_factory=list)
    text_summary: str = ""
    raw_html_chars: int = 0
    snapshot_chars: int = 0
    truncated_elements: bool = False
    truncated_text: bool = False
    content_source: str = "body"

    @property
    def ref_map(self) -> Dict[str, SemanticElement]:
        return {el.ref: el for el in self.elements}

    @property
    def compression_ratio(self) -> float:
        """與原始 HTML 字元數相比的壓縮節省比例（0.0 ~ 1.0）。"""
        if self.raw_html_chars <= 0:
            return 0.0
        saved = max(0, self.raw_html_chars - self.snapshot_chars)
        return round(saved / self.raw_html_chars, 4)

    def to_prompt_text(self) -> str:
        """輸出直接餵給 LLM 的極簡結構化純文字（無多餘 HTML/CSS 雜訊）。"""
        lines = [
            f"URL: {self.url}",
            f"TITLE: {self.title}",
            "INTERACTIVE_ELEMENTS:",
        ]
        if self.elements:
            for el in self.elements:
                lines.append(f"  {el.to_compact_line()}")
            if self.truncated_elements:
                lines.append("  ... (more elements truncated)")
        else:
            lines.append("  (none)")

        if self.text_summary:
            lines.append("CONTENT:")
            lines.append(self.text_summary)
            if self.truncated_text:
                lines.append("... (content truncated)")

        return "\n".join(lines)

    def to_diff_prompt_text(self, previous: Optional["PageSnapshot"]) -> str:
        """與前一次快照比較，僅輸出同頁變更部分；無變動時回傳極簡 NO_CHANGE，跨頁或大幅改版自動回完整快照。"""
        if previous is None or previous.url != self.url:
            return self.to_prompt_text()

        def _sig(el: SemanticElement) -> tuple:
            return (el.role, el.name, el.occurrence, el.value, el.checked, el.disabled, el.hint)

        prev_sigs = {_sig(el) for el in previous.elements}
        curr_sigs = {_sig(el) for el in self.elements}
        added_or_changed = [el for el in self.elements if _sig(el) not in prev_sigs]
        removed_count = len(prev_sigs - curr_sigs)

        prev_lines = previous.text_summary.splitlines() if previous.text_summary else []
        curr_lines = self.text_summary.splitlines() if self.text_summary else []
        prev_line_set = set(prev_lines)
        curr_line_set = set(curr_lines)
        added_lines = [ln for ln in curr_lines if ln not in prev_line_set]
        removed_lines_count = sum(1 for ln in prev_lines if ln not in curr_line_set)

        if (
            not added_or_changed
            and removed_count == 0
            and not added_lines
            and removed_lines_count == 0
            and previous.title == self.title
        ):
            return (
                f"URL: {self.url}\n"
                f"TITLE: {self.title}\n"
                f"STATUS: NO_CHANGE (elements={len(self.elements)}, identical to previous snapshot)"
            )

        # 若超過 60% 元素變動（例如未換網址的 SPA 大切頁），自動回完整快照避免 AI 遺失上下文
        base_total = max(1, len(previous.elements), len(self.elements))
        if (len(added_or_changed) + removed_count) / base_total > 0.6:
            return self.to_prompt_text()

        lines = [
            f"URL: {self.url}",
            f"TITLE: {self.title}",
            f"DIFF_FROM_PREVIOUS: +{len(added_or_changed)} / -{removed_count} elements",
        ]
        if added_or_changed:
            lines.append("ADDED_OR_UPDATED_ELEMENTS:")
            for el in added_or_changed:
                lines.append(f"  {el.to_compact_line()}")
        if added_lines:
            lines.append("ADDED_CONTENT:")
            lines.extend(added_lines[:80])
            if len(added_lines) > 80:
                lines.append("... (more diff lines truncated)")
        elif removed_lines_count > 0:
            lines.append(f"CONTENT_NOTE: {removed_lines_count} lines removed")

        return "\n".join(lines)


@dataclass
class ActionResult:
    """Agent 執行單次互動指令後的回傳契約。"""

    ok: bool
    action: str
    target_ref: Optional[str] = None
    url: str = ""
    message: str = ""
