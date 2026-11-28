from __future__ import annotations

from fastapi import HTTPException, Request

from ..schemas import StartPayload
from ..settings import settings
from ..state import LoginSession, get_session
from ..utils.logger import logger
from ..utils.signature import verify


def client_ip(request: Request) -> str:
    """取真实客户端 IP,按 trust_proxy_hops 解析。

    hops=0(默认):直接取连接对端,完全不信 XFF —— compose 直曝公网时 XFF
    由请求方随意填写,按首段解析等于频控形同虚设。
    hops=N>0:反代(nginx $proxy_add_x_forwarded_for 追加模式)链上有 N 跳可信代理,
    真实客户端在 XFF 右起第 N 段;段数不足时退回连接对端。
    """
    hops = max(int(settings.trust_proxy_hops), 0)
    if hops > 0:
        forwarded = request.headers.get("x-forwarded-for", "")
        parts = [p.strip() for p in forwarded.split(",") if p.strip()]
        if len(parts) >= hops:
            return parts[-hops]
    return request.client.host if request.client else "unknown"


def require_session(auth: str) -> LoginSession:
    session = get_session(auth)
    if session is None:
        raise HTTPException(status_code=404, detail="session_expired")
    return session


def _verify(parts: list[str], sig: str, ts: int) -> None:
    if not verify(settings.shared_secret, parts, sig, ts=ts, ttl_s=settings.sig_ttl_s):
        raise HTTPException(status_code=401, detail="bad_signature")


def verify_start(payload: StartPayload) -> None:
    """`POST /niki/start` 的签名校验:sig = HMAC(secret, "start|auth|user_id|ts")。"""
    _verify(["start", payload.auth, payload.user_id, str(payload.ts)], payload.sig, payload.ts)


def verify_listen(auth: str, ts: int, sig: str) -> None:
    """transport 订阅类接口的签名校验:sig = HMAC(secret, "listen|auth|ts")。"""
    _verify(["listen", auth, str(ts)], sig, ts)


def verify_listen_ws(auth: str, ts: int, sig: str) -> None:
    """WS 握手前校验,失败由调用方以 1008 关闭。"""
    try:
        verify_listen(auth, ts, sig)
    except HTTPException as err:
        logger.debug(f"[NIKI-LOGIN] ws 鉴权失败 auth={auth[:6]}***: {err.detail}")
        raise
