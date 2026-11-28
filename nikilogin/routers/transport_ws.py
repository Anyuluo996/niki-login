from __future__ import annotations

import asyncio

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, status

from ..schemas import StatusResponse
from ..settings import settings
from ..state import get_session
from ..utils.logger import logger
from ._helpers import verify_listen_ws

router = APIRouter()

_PING_S = 20.0
_TERMINAL = {"success", "failed", "expired"}


def _listen_max_s() -> float:
    """监听循环硬上限 = 会话 TTL + 宽限(与 SSE 一致)。"""
    return float(settings.session_ttl_s) + 60.0


@router.websocket("/niki/ws/{auth_token}")
async def login_ws(websocket: WebSocket, auth_token: str, ts: int, sig: str) -> None:
    try:
        verify_listen_ws(auth_token, ts, sig)
    except Exception:
        # 没握手就关:1008 表示协议层鉴权失败,靠近 HTTP 401 语义
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await websocket.accept()
    session = get_session(auth_token)
    if session is None:
        await websocket.send_json(StatusResponse(status="expired").model_dump())
        await websocket.close()
        return

    queue = session.add_listener()
    deadline = asyncio.get_running_loop().time() + _listen_max_s()
    try:
        while True:
            try:
                snap = await asyncio.wait_for(queue.get(), timeout=_PING_S)
            except TimeoutError:
                if asyncio.get_running_loop().time() >= deadline:
                    logger.info(f"[NIKI-LOGIN] WS 监听超过会话上限,断开 auth={auth_token[:6]}***")
                    break
                # WebSocket 协议自带 ping,但很多反代不透传:手动塞个轻量 JSON 当 keepalive
                await websocket.send_json({"status": "heartbeat"})
                continue

            await websocket.send_json(snap.model_dump())
            if snap.status in _TERMINAL:
                # 凭据一次性:推送后置空,会话保留到 TTL 供完成页轮询 done
                if snap.credential is not None:
                    session.credential = None
                await websocket.close()
                return
    except WebSocketDisconnect:
        return
    finally:
        session.remove_listener(queue)
        logger.debug(f"[NIKI-LOGIN] WS 连接结束 auth={auth_token[:6]}***")
