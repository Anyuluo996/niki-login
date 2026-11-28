from __future__ import annotations

import re

from fastapi import APIRouter, HTTPException, Request
from starlette.responses import JSONResponse

from ..schemas import (
    LoginPayload,
    LoginResultModel,
    PasswordLoginPayload,
    SendSmsPayload,
    StartPayload,
    StartResponse,
)
from ..sdk.crypto import generate_device_id
from ..service import perform_login, perform_password_login, send_sms
from ..settings import settings
from ..state import create_session
from ._helpers import client_ip, require_session, verify_start

router = APIRouter()

_MOBILE_RE = re.compile(r"^1\d{10}$")
_CODE_RE = re.compile(r"^\d{4,8}$")


def _result(model: LoginResultModel) -> JSONResponse:
    return JSONResponse(model.model_dump(), status_code=200 if model.ok else 400)


@router.post("/niki/start", response_model=StartResponse)
async def niki_start(payload: StartPayload) -> StartResponse:
    verify_start(payload)
    # device_id 由服务端生成:凭据最终从服务端登录产出,设备指纹全程不出服务侧
    create_session(payload.auth, payload.user_id, payload.bot_id, payload.group_id, generate_device_id())
    return StartResponse(auth=payload.auth, expires_in_s=settings.session_ttl_s)


@router.post("/niki/sendSmsCode")
async def niki_send_sms(payload: SendSmsPayload, request: Request) -> JSONResponse:
    if not _MOBILE_RE.match(payload.mobile):
        return _result(LoginResultModel(ok=False, msg="手机号格式错误"))
    session = require_session(payload.auth)
    if session.status == "success":
        return _result(LoginResultModel(ok=False, msg="本会话已完成登录"))
    return _result(await send_sms(session, client_ip(request), payload.mobile))


@router.post("/niki/login")
async def niki_login(payload: LoginPayload) -> JSONResponse:
    if not _MOBILE_RE.match(payload.mobile):
        return _result(LoginResultModel(ok=False, msg="手机号格式错误"))
    if not _CODE_RE.match(payload.code):
        return _result(LoginResultModel(ok=False, msg="验证码格式错误"))
    session = require_session(payload.auth)
    if session.status == "success":
        # 已完成的会话不重跑 passport:验证码已被消费必然失败,
        # 还会把已完成状态误改为失败文案。插件端拿过结果再来就让它走完成页
        raise HTTPException(status_code=409, detail="already_finished")
    return _result(await perform_login(session, payload.mobile, payload.code))


@router.post("/niki/loginPassword")
async def niki_login_password(payload: PasswordLoginPayload) -> JSONResponse:
    session = require_session(payload.auth)
    if session.status == "success":
        raise HTTPException(status_code=409, detail="already_finished")
    account = payload.account.strip()
    # 密码不做 strip:游戏密码可能包含首尾空格,剥掉会永远登不上
    if len(account) < 4 or not payload.password:
        return _result(LoginResultModel(ok=False, msg="请输入正确的账号和密码"))
    return _result(await perform_password_login(session, account, payload.password))
