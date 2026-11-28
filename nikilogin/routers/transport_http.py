from __future__ import annotations

from fastapi import APIRouter

from ..schemas import StatusResponse
from ..state import get_session
from ._helpers import verify_listen

router = APIRouter()


@router.get("/niki/status/{auth_token}", response_model=StatusResponse)
async def login_status(auth_token: str, ts: int, sig: str) -> StatusResponse:
    verify_listen(auth_token, ts, sig)
    session = get_session(auth_token)
    if session is None:
        return StatusResponse(status="expired")
    # deliver(): 凭据只随第一次终态返回, 之后 credential=None;会话保留到 TTL 供完成页轮询
    return session.deliver()
