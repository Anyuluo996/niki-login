from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        case_sensitive=False,
        env_file_encoding="utf-8",
        extra="ignore",
    )

    host: str = "0.0.0.0"
    port: int = 7862
    log_level: str = "INFO"

    # 与 NIKIUID 后台 NikiLoginSecret 一致。为空且 allow_unsigned=False 时拒绝启动:
    # start 是唯一的会话创建入口, 无签名时任何人都能伪造 user_id 刷短信配额、撞密码
    shared_secret: str = ""
    allow_unsigned: bool = False
    session_ttl_s: int = 600
    sig_ttl_s: int = 300
    # 信任的反代跳数: 0 = 直接取连接对端 IP;>0 = 取 X-Forwarded-From 右起第 N 跳
    # (nginx $proxy_add_x_forwarded_for 追加模式, 右起是可信代理写入的真实来源)
    trust_proxy_hops: int = 0

    # 外置抽卡页面: payload 缓存 TTL 与资产磁盘目录(多 bot 共享, 按内容文件名去重)
    gacha_ttl_s: int = 600
    gacha_asset_dir: str = "./gacha_assets"


settings = Settings()
