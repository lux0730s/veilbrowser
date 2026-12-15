"""VeilBrowser 設定契約、安全 YAML 載入與 .env 環境變數展開器。"""

from __future__ import annotations

import os
import re
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from pydantic import BaseModel, Field, field_validator

_ENV_VAR_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def load_dotenv_file(path: str | Path = ".env") -> Dict[str, str]:
    """輕量零依賴解析 .env 檔，僅回傳鍵值對，不覆蓋已存在之系統環境變數。"""
    env_path = Path(path)
    loaded: Dict[str, str] = {}
    if not env_path.is_file():
        return loaded

    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
            value = value[1:-1]
        if key:
            loaded[key] = value
    return loaded


def _expand_env_placeholders(obj: Any, env_map: Dict[str, str]) -> Any:
    """遞迴展開設定樹中的 ${VAR} 與 ${VAR:-default}。"""
    if isinstance(obj, str):
        if "${" not in obj:
            return obj

        def _replace(match: re.Match[str]) -> str:
            var_name = match.group(1)
            default_val = match.group(2)
            val = os.environ.get(var_name)
            if val is None or val == "":
                val = env_map.get(var_name)
            if val is None or val == "":
                return default_val if default_val is not None else ""
            return val

        expanded = _ENV_VAR_RE.sub(_replace, obj)
        return expanded if expanded != "" else None
    if isinstance(obj, list):
        items = [_expand_env_placeholders(item, env_map) for item in obj]
        return [item for item in items if item is not None and item != ""]
    if isinstance(obj, dict):
        return {k: _expand_env_placeholders(v, env_map) for k, v in obj.items()}
    return obj


class EngineBackend(str, Enum):
    """支援的瀏覽器引擎類型。"""

    AUTO = "auto"
    CAMOUFOX = "camoufox"
    FIREFOX = "firefox"
    CHROMIUM = "chromium"


class ProxyMode(str, Enum):
    """支援的 Proxy 出口調度模式。"""

    DIRECT = "direct"
    POOL = "pool"
    TOR = "tor"
    WARP = "warp"
    GATEWAY = "gateway"


class ProfileStrategy(str, Enum):
    """日常裝置環境參數配置策略。"""

    MATCH_HOST = "match_host"
    RANDOM_COMMON = "random_common"
    FIXED_STANDARD = "fixed_standard"


class PrivacyMode(str, Enum):
    """隱私與網站相容性分級。"""

    BALANCED = "balanced"
    STRICT = "strict"


class EngineConfig(BaseModel):
    """瀏覽器引擎設定。"""

    backend: EngineBackend = Field(default=EngineBackend.AUTO)
    fallback_to_standard: bool = Field(default=True)
    headless: bool = Field(default=True)
    ignore_https_errors: bool = Field(default=False)
    navigation_timeout_ms: int = Field(default=30000, ge=1000, le=180000)
    action_timeout_ms: int = Field(default=10000, ge=500, le=120000)


class PrivacyConfig(BaseModel):
    """隱私隔離、防追蹤與省流設定。"""

    mode: PrivacyMode = Field(default=PrivacyMode.BALANCED)
    ephemeral_storage: bool = Field(default=True)
    block_trackers: bool = Field(default=True)
    tracker_rules_path: Optional[str] = Field(default="config/tracker_rules.txt")
    allowlist_domains: List[str] = Field(default_factory=list)
    log_blocked: bool = Field(default=False)
    bandwidth_saver: bool = Field(default=True)
    blocked_resource_types: List[str] = Field(
        default_factory=lambda: ["media", "font", "image"]
    )
    enforce_webrtc_protection: bool = Field(default=True)
    allow_downloads: bool = Field(default=False)
    max_download_mb: int = Field(default=50, ge=1, le=500)
    allowed_upload_dirs: List[str] = Field(default_factory=list)
    profile_strategy: ProfileStrategy = Field(default=ProfileStrategy.MATCH_HOST)
    locale: Optional[str] = Field(default=None)
    timezone_id: Optional[str] = Field(default=None)

    @field_validator("blocked_resource_types", "allowlist_domains")
    @classmethod
    def _normalize_lowercase_list(cls, values: List[str]) -> List[str]:
        return [v.strip().lower() for v in values if v and v.strip()]


class TorConfig(BaseModel):
    """本機 Tor 出口與控制埠設定（支援系統 Tor 9050 與 Tor Browser 9150）。"""

    socks_host: str = Field(default="127.0.0.1")
    socks_port: int = Field(default=9050, ge=1, le=65535)
    fallback_socks_ports: List[int] = Field(default_factory=lambda: [9050, 9150])
    control_host: str = Field(default="127.0.0.1")
    control_port: int = Field(default=9051, ge=1, le=65535)
    control_password: Optional[str] = Field(default=None)
    rotate_circuit_per_session: bool = Field(default=True)
    control_timeout_sec: float = Field(default=3.0, ge=0.5, le=30.0)


class WarpConfig(BaseModel):
    """本機 Cloudflare WARP 本地代理模式設定（warp-cli proxy port 預設 40000）。"""

    socks_host: str = Field(default="127.0.0.1")
    socks_port: int = Field(default=40000, ge=1, le=65535)
    timeout_sec: float = Field(default=3.0, ge=0.5, le=30.0)


class ProxyConfig(BaseModel):
    """Proxy 出口調度與 IP 防撞去重設定。"""

    mode: ProxyMode = Field(default=ProxyMode.DIRECT)
    health_check_on_acquire: bool = Field(default=True)
    health_check_timeout_sec: float = Field(default=5.0, ge=0.5, le=30.0)
    failure_cooldown_sec: float = Field(default=60.0, ge=1.0, le=3600.0)
    enforce_remote_dns: bool = Field(default=True)
    dedup_recent_ips: bool = Field(default=True)
    strict_ip_dedup: bool = Field(default=False)
    ip_history_path: str = Field(default="logs/ip_history.json")
    ip_cooldown_hours: float = Field(default=24.0, ge=0.1, le=720.0)
    max_unique_ip_attempts: int = Field(default=3, ge=1, le=10)
    pool_endpoints: List[str] = Field(default_factory=list)
    tor: TorConfig = Field(default_factory=TorConfig)
    warp: WarpConfig = Field(default_factory=WarpConfig)
    gateway_url_template: Optional[str] = Field(default=None)

    @field_validator("pool_endpoints", mode="before")
    @classmethod
    def _parse_pool_endpoints(cls, value: Any) -> List[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return [u.strip() for u in value.split(",") if u.strip()]
        if isinstance(value, list):
            result: List[str] = []
            for item in value:
                if isinstance(item, str):
                    for part in item.split(","):
                        if part.strip():
                            result.append(part.strip())
            return result
        return []


class SemanticConfig(BaseModel):
    """低 Token 語意快照壓縮設定。"""

    max_interactive_elements: int = Field(default=120, ge=10, le=1000)
    max_text_chars: int = Field(default=6000, ge=200, le=100000)
    zero_dom_pollution: bool = Field(default=True)


class VeilConfig(BaseModel):
    """VeilBrowser 全域設定根模型。"""

    engine: EngineConfig = Field(default_factory=EngineConfig)
    privacy: PrivacyConfig = Field(default_factory=PrivacyConfig)
    proxy: ProxyConfig = Field(default_factory=ProxyConfig)
    semantic: SemanticConfig = Field(default_factory=SemanticConfig)

    @classmethod
    def from_yaml(
        cls,
        path: str | Path,
        *,
        dotenv_path: Optional[str | Path] = ".env",
    ) -> "VeilConfig":
        """安全載入 YAML 設定檔，並自動展開 .env 與系統環境變數佔位符。"""
        config_path = Path(path)
        if not config_path.exists():
            raise FileNotFoundError(f"找不到設定檔：{config_path}")
        raw_text = config_path.read_text(encoding="utf-8")
        parsed: Any = yaml.safe_load(raw_text) or {}
        if not isinstance(parsed, dict):
            raise ValueError(f"設定檔根節點必須為物件映射：{config_path}")

        env_map: Dict[str, str] = {}
        if dotenv_path is not None:
            env_map = load_dotenv_file(dotenv_path)
            if not env_map:
                # 若從子目錄執行，也嘗試設定檔的上一層（專案根目錄）尋找 .env
                root_env = config_path.resolve().parent.parent / ".env"
                if root_env.is_file():
                    env_map = load_dotenv_file(root_env)

        expanded = _expand_env_placeholders(parsed, env_map)
        return cls.model_validate(expanded)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VeilConfig":
        """從字典建立並驗證設定模型。"""
        return cls.model_validate(data)
