"""透過語意短編號 (@e1) 驅動頁面互動，零 DOM 污染定位。"""

from __future__ import annotations

from typing import Any

from veilbrowser.core.exceptions import ElementNotFoundError
from veilbrowser.semantic.models import ActionResult, PageSnapshot, SemanticElement


def _resolve_locator(page: Any, element: SemanticElement) -> Any:
    """依 ARIA role、名稱與出現次序精準定位 Playwright Locator。"""
    if element.name:
        base = page.get_by_role(element.role, name=element.name, exact=True)
    else:
        base = page.get_by_role(element.role)
    return base.nth(element.occurrence)


class SemanticActionExecutor:
    """將 Agent 的高階指令（click/fill/press/scroll）安全轉譯為瀏覽器操作。"""

    @staticmethod
    def _lookup(snapshot: PageSnapshot, ref: str) -> SemanticElement:
        normalized = ref.strip()
        if not normalized.startswith("@"):
            normalized = f"@{normalized}"
        element = snapshot.ref_map.get(normalized)
        if element is None:
            raise ElementNotFoundError(
                f"在目前語意快照中找不到目標元素：{normalized}",
                module="semantic.actions",
                stage="lookup",
                context={"ref": normalized, "available_count": len(snapshot.elements)},
            )
        return element

    async def click(
        self,
        page: Any,
        snapshot: PageSnapshot,
        ref: str,
        *,
        timeout_ms: int = 10000,
    ) -> ActionResult:
        element = self._lookup(snapshot, ref)
        locator = _resolve_locator(page, element)
        await locator.click(timeout=timeout_ms)
        return ActionResult(
            ok=True,
            action="click",
            target_ref=element.ref,
            url=page.url,
            message=f"已點擊 {element.to_compact_line()}",
        )

    async def fill(
        self,
        page: Any,
        snapshot: PageSnapshot,
        ref: str,
        text: str,
        *,
        timeout_ms: int = 10000,
    ) -> ActionResult:
        element = self._lookup(snapshot, ref)
        locator = _resolve_locator(page, element)
        await locator.fill(text, timeout=timeout_ms)
        return ActionResult(
            ok=True,
            action="fill",
            target_ref=element.ref,
            url=page.url,
            message=f"已於 {element.to_compact_line()} 填入 {len(text)} 字元",
        )

    async def select(
        self,
        page: Any,
        snapshot: PageSnapshot,
        ref: str,
        option: str,
        *,
        timeout_ms: int = 10000,
    ) -> ActionResult:
        """於原生 <select> 下拉選單依選項文字（label）或值（value）選取目標項目。"""
        element = self._lookup(snapshot, ref)
        locator = _resolve_locator(page, element)
        selected = await locator.select_option(option, timeout=timeout_ms)
        return ActionResult(
            ok=True,
            action="select",
            target_ref=element.ref,
            url=page.url,
            message=f"已於 {element.to_compact_line()} 選取 {option!r} (values={selected})",
        )

    async def press(self, page: Any, key: str) -> ActionResult:
        await page.keyboard.press(key)
        return ActionResult(
            ok=True,
            action="press",
            url=page.url,
            message=f"已送出按鍵 {key}",
        )

    async def scroll(
        self,
        page: Any,
        *,
        direction: str = "down",
        pixels: int = 600,
    ) -> ActionResult:
        delta = abs(int(pixels))
        if direction.lower() == "up":
            delta = -delta
        await page.mouse.wheel(0, delta)
        return ActionResult(
            ok=True,
            action="scroll",
            url=page.url,
            message=f"已向 {direction} 捲動 {abs(delta)}px",
        )
