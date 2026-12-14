"""具名持久空間管理模組公開匯出。"""

from .manager import (
    ProfileManager,
    WorkspaceProfile,
    get_default_profiles_root,
    validate_profile_name,
)
from .native_launcher import (
    NativeBrowserBinary,
    build_native_launch_command,
    detect_native_browser,
    launch_native_profile_and_wait,
)

__all__ = [
    "NativeBrowserBinary",
    "ProfileManager",
    "WorkspaceProfile",
    "build_native_launch_command",
    "detect_native_browser",
    "get_default_profiles_root",
    "launch_native_profile_and_wait",
    "validate_profile_name",
]
