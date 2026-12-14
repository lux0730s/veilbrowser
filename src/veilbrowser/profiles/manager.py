"""具名持久空間（Workspace Profile）管理器：將個人日常資料集中隔離於本機 AppData，保持專案零污染。"""

from __future__ import annotations

import datetime
import json
import os
import re
import shutil
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import List, Optional

from veilbrowser.core.exceptions import SecurityViolationError

_SAFE_PROFILE_NAME_RE = re.compile(r"^[A-Za-z0-9_\-\u4e00-\u9fff]{1,40}$")


def get_default_profiles_root() -> Path:
    """回傳系統專屬本機空間目錄（不放在專案資料夾內，避免個人資料隨專案外洩）。"""
    if os.name == "nt":
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            return Path(local_app) / "VeilBrowser" / "profiles"
    return Path.home() / ".local" / "share" / "veilbrowser" / "profiles"


def validate_profile_name(name: str) -> str:
    """嚴格驗證空間名稱，杜絕路徑穿越字元。"""
    cleaned = name.strip()
    if not _SAFE_PROFILE_NAME_RE.match(cleaned):
        raise SecurityViolationError(
            f"無效的空間名稱：{name!r}（僅允許 1~40 字之中英文、數字、底線與連字號）",
            module="profiles.manager",
            stage="validate_name",
        )
    return cleaned


@dataclass
class WorkspaceProfile:
    """單一具名持久空間的元資料與專屬資料目錄。"""

    name: str
    category: str
    backend: str
    data_dir: Path
    created_at: str
    last_used_at: str

    def to_summary_dict(self) -> dict:
        return {
            "name": self.name,
            "category": self.category,
            "backend": self.backend,
            "data_dir": str(self.data_dir),
            "created_at": self.created_at,
            "last_used_at": self.last_used_at,
        }


class ProfileManager:
    """管理彼此完全物理隔離的具名日常／工作空間（支援書籤與登入保存）。"""

    def __init__(self, base_dir: Optional[str | Path] = None) -> None:
        self._base_dir = Path(base_dir) if base_dir is not None else get_default_profiles_root()

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    @staticmethod
    def _now_iso() -> str:
        return datetime.datetime.now().astimezone().isoformat(timespec="seconds")

    def get_or_create(
        self,
        name: str,
        *,
        category: Optional[str] = None,
        backend: str = "firefox",
    ) -> WorkspaceProfile:
        """取得既有空間或建立新空間，並更新最後使用時間。"""
        safe_name = validate_profile_name(name)
        profile_root = self._base_dir / safe_name
        data_dir = profile_root / "browser_data"
        meta_path = profile_root / "profile.json"

        data_dir.mkdir(parents=True, exist_ok=True)
        now = self._now_iso()

        if meta_path.is_file():
            try:
                raw = json.loads(meta_path.read_text(encoding="utf-8"))
                created_at = str(raw.get("created_at") or now)
                saved_category = str(raw.get("category") or category or self._infer_category(safe_name))
                saved_backend = str(raw.get("backend") or backend)
            except Exception:  # noqa: BLE001
                created_at = now
                saved_category = category or self._infer_category(safe_name)
                saved_backend = backend
        else:
            created_at = now
            saved_category = category or self._infer_category(safe_name)
            saved_backend = backend

        profile = WorkspaceProfile(
            name=safe_name,
            category=saved_category,
            backend=saved_backend,
            data_dir=data_dir,
            created_at=created_at,
            last_used_at=now,
        )
        meta_payload = asdict(profile)
        meta_payload["data_dir"] = str(data_dir)
        meta_path.write_text(
            json.dumps(meta_payload, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return profile

    def list_profiles(self) -> List[WorkspaceProfile]:
        """列出所有已建立之持久空間，依最後使用時間排序。"""
        if not self._base_dir.is_dir():
            return []
        items: List[WorkspaceProfile] = []
        for entry in sorted(self._base_dir.iterdir()):
            if not entry.is_dir():
                continue
            meta_path = entry / "profile.json"
            data_dir = entry / "browser_data"
            if not meta_path.is_file():
                continue
            try:
                raw = json.loads(meta_path.read_text(encoding="utf-8"))
                items.append(
                    WorkspaceProfile(
                        name=str(raw.get("name") or entry.name),
                        category=str(raw.get("category") or "personal"),
                        backend=str(raw.get("backend") or "firefox"),
                        data_dir=data_dir,
                        created_at=str(raw.get("created_at") or ""),
                        last_used_at=str(raw.get("last_used_at") or ""),
                    )
                )
            except Exception:  # noqa: BLE001
                continue
        items.sort(key=lambda p: p.last_used_at, reverse=True)
        return items

    def delete_profile(self, name: str) -> bool:
        """徹底刪除指定持久空間及其所有書籤與儲存資料。"""
        safe_name = validate_profile_name(name)
        profile_root = self._base_dir / safe_name
        if not profile_root.exists():
            return False
        shutil.rmtree(profile_root, ignore_errors=False)
        return True

    @staticmethod
    def _infer_category(name: str) -> str:
        low = name.lower()
        if any(k in low for k in ("work", "office", "dev", "工作")):
            return "work"
        if any(k in low for k in ("shop", "buy", "購物")):
            return "shopping"
        if any(k in low for k in ("agent", "bot", "test", "測試")):
            return "agent"
        return "personal"
