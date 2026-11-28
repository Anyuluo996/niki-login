from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

LoginStatus = Literal["pending", "success", "failed", "expired"]


class _ProtocolModel(BaseModel):
    """niki-login ↔ NIKIUID 协议层模型基类。允许 snake_case / camelCase 兼容入参。"""

    model_config = ConfigDict(populate_by_name=True, extra="ignore")


class StartPayload(_ProtocolModel):
    auth: str = Field(
        min_length=16, max_length=64, description="登录会话 token,由 NIKIUID 端用 secrets.token_urlsafe(16) 生成"
    )
    user_id: str = Field(min_length=1, max_length=64, description="发起登录的用户 ID")
    bot_id: str = Field(default="", max_length=64, description="发起登录的 bot 平台 ID")
    group_id: str | None = Field(default=None, max_length=64, description="群聊场景的 group ID,私聊场景为 None")
    ts: int = Field(description="UNIX 秒级时间戳,用于防重放")
    sig: str = Field(default="", description='HMAC-SHA256("start|auth|user_id|ts"),空表示未启用签名')


class StartResponse(_ProtocolModel):
    auth: str = Field(description="原样回写的会话 token")
    expires_in_s: int = Field(description="会话存活秒数")


class SendSmsPayload(_ProtocolModel):
    auth: str = Field(min_length=4, max_length=64, description="会话 token")
    mobile: str = Field(min_length=11, max_length=11, description="11 位中国大陆手机号")


class LoginPayload(_ProtocolModel):
    auth: str = Field(min_length=4, max_length=64, description="会话 token")
    mobile: str = Field(min_length=11, max_length=11, description="11 位中国大陆手机号")
    code: str = Field(min_length=4, max_length=8, description="短信验证码")


class PasswordLoginPayload(_ProtocolModel):
    auth: str = Field(min_length=4, max_length=64, description="会话 token")
    account: str = Field(min_length=4, max_length=128, description="账号(手机号/邮箱)")
    password: str = Field(min_length=1, max_length=128, description="密码")
    # 外置模式下不支持记住密码:密码不回传 bot,插件无法入库供自动登录。
    # 字段保留是为了与插件本地登录页请求体兼容,收到即忽略。
    remember: bool = Field(default=False, description="外置模式忽略此字段")


class LoginResultModel(_ProtocolModel):
    """浏览器表单回执,不带敏感凭据。"""

    ok: bool = Field(description="本次操作是否成功")
    msg: str = Field(default="", description="给用户看的展示文案")


class NikiCredential(_ProtocolModel):
    """登录成功后回传给 NIKIUID 的凭据;NIKIUID 拿到后走 refresh_user_data。"""

    kind: Literal["niki"] = "niki"
    token: str = Field(min_length=1, description="passport 登录 token")
    openid: str = Field(min_length=1, description="passport 用户 nid")
    client_id: int = Field(default=1106, description="MYL client_id")
    area_id: int = Field(default=1, description="MYL area_id")
    device_id: str = Field(default="", description="passport 设备 ID,供后续刷新链路复用")


class StatusResponse(_ProtocolModel):
    """transport 通用事件结构(HTTP 轮询、SSE、WS 共用)。"""

    status: LoginStatus = Field(description="会话当前状态")
    msg: str = Field(default="", description="给用户看的展示文案")
    credential: NikiCredential | None = Field(default=None, description="终态为 success 时的凭据,否则为 None")
