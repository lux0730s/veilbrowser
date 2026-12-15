"""透過語意短編號 (@e1) 驅動頁面互動，零 DOM 污染定位。"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Sequence

from veilbrowser.core.exceptions import (
    ElementNotFoundError,
    FatalError,
    SecurityViolationError,
)
from veilbrowser.semantic.models import ActionResult, PageSnapshot, SemanticElement

_SENSITIVE_UPLOAD_EXACT = frozenset(
    {
        ".env",
        "id_rsa",
        "id_ed25519",
        "id_dsa",
        "id_ecdsa",
        ".netrc",
        "_netrc",
        "credentials.json",
        "secrets.json",
        ".npmrc",
        ".pypirc",
        "passwd",
        "shadow",
    }
)

_SENSITIVE_UPLOAD_SUFFIXES = frozenset(
    {
        ".pem",
        ".key",
        ".p12",
        ".pfx",
        ".jks",
        ".kdbx",
        ".ppk",
    }
)


def validate_upload_path(
    file_path: str | Path,
    *,
    allowed_dirs: Sequence[str] = (),
) -> Path:
    """驗證上傳檔案存在、不屬於常見機密憑證，且符合選填白名單目錄限制。"""
    raw = str(file_path).strip()
    if not raw:
        raise FatalError(
            "上傳檔案路徑不得為空",
            module="semantic.actions",
            stage="validate_upload",
        )
    resolved = Path(raw).expanduser().resolve()
    name_lower = resolved.name.lower()

    if (
        name_lower in _SENSITIVE_UPLOAD_EXACT
        or name_lower.startswith(".env.")
        or name_lower.startswith("id_rsa.")
        or name_lower.startswith("id_ed25519.")
        or resolved.suffix.lower() in _SENSITIVE_UPLOAD_SUFFIXES
    ):
        raise SecurityViolationError(
            f"基於安全防護拒絕上傳敏感機密檔案：{resolved.name}",
            module="semantic.actions",
            stage="validate_upload",
            context={"filename": resolved.name},
        )

    if not resolved.exists() or not resolved.is_file():
        raise FatalError(
            f"找不到要上傳的檔案（或非一般檔案）：{resolved}",
            module="semantic.actions",
            stage="validate_upload",
        )

    if allowed_dirs:
        permitted = False
        for d in allowed_dirs:
            try:
                allowed_root = Path(d).expanduser().resolve()
                resolved.relative_to(allowed_root)
                permitted = True
                break
            except ValueError:
                continue
        if not permitted:
            raise SecurityViolationError(
                f"拒絕上傳非允許目錄內的檔案：{resolved.name}",
                module="semantic.actions",
                stage="validate_upload",
                context={"filename": resolved.name},
            )

    return resolved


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

    async def upload_file(
        self,
        page: Any,
        snapshot: PageSnapshot,
        ref: str,
        file_path: str | Path,
        *,
        allowed_dirs: Sequence[str] = (),
        timeout_ms: int = 10000,
    ) -> ActionResult:
        """安全驗證檔案後，透過 Playwright set_input_files 上傳至目標元件（不彈系統對話框）。"""
        safe_path = validate_upload_path(file_path, allowed_dirs=allowed_dirs)
        element = self._lookup(snapshot, ref)
        locator = _resolve_locator(page, element)
        await locator.set_input_files(str(safe_path), timeout=timeout_ms)
        return ActionResult(
            ok=True,
            action="upload_file",
            target_ref=element.ref,
            url=page.url,
            message=f"已上傳檔案 {safe_path.name} 至 {element.to_compact_line()}",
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
