from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator

from fastapi import APIRouter, Request
from starlette.responses import StreamingResponse

from ..schemas import StatusResponse
from ..settings import settings
from ..state import get_session
from ..utils.logger import logger
from ._helpers import verify_listen

router = APIRouter()

_HEARTBEAT_S = 15.0
_TERMINAL = {"success", "failed", "expired"}


def _listen_max_s() -> float:
    """监听循环硬上限 = 会话 TTL + 宽限:会话过期后没必要为一个死会话续心跳钉内存。"""
    return float(settings.session_ttl_s) + 60.0


def _format_event(snap: StatusResponse) -> str:
    return f"event: status\ndata: {snap.model_dump_json()}\n\n"


@router.get("/niki/events/{auth_token}")
async def login_events(auth_token: str, ts: int, sig: str, request: Request) -> StreamingResponse:
    verify_listen(auth_token, ts, sig)

    async def stream() -> AsyncIterator[str]:
        session = get_session(auth_token)
        if session is None:
            yield _format_event(StatusResponse(status="expired"))
            return

        queue = session.add_listener()
        deadline = asyncio.get_running_loop().time() + _listen_max_s()
        try:
            while True:
                if await request.is_disconnected():
                    return
                try:
                    snap = await asyncio.wait_for(queue.get(), timeout=_HEARTBEAT_S)
                except TimeoutError:
                    if asyncio.get_running_loop().time() >= deadline:
                        logger.info(f"[NIKI-LOGIN] SSE 监听超过会话上限,断开 auth={auth_token[:6]}***")
                        return
                    yield ": ping\n\n"  # SSE 注释行作心跳,浏览器/httpx 都会忽略但能保持连接
                    continue

                yield _format_event(snap)
                if snap.status in _TERMINAL:
                    # 凭据一次性:推送后置空,会话保留到 TTL 供完成页轮询 done
                    if snap.credential is not None:
                        session.credential = None
                    return
        finally:
            session.remove_listener(queue)
            logger.debug(f"[NIKI-LOGIN] SSE 连接结束 auth={auth_token[:6]}***")

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",  # 关掉 nginx 缓冲
        },
    )
