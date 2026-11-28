from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter
from jinja2 import Environment, FileSystemLoader
from pydantic import BaseModel, Field
from starlette.responses import HTMLResponse, JSONResponse

from ..settings import settings
from ..state import get_session

router = APIRouter()

_TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"
_env = Environment(loader=FileSystemLoader(str(_TEMPLATE_DIR)), autoescape=True)
_login_template = _env.get_template("login.html")
_done_template = _env.get_template("done.html")

# 登录页/状态接口都带会话 token,一律不许浏览器或中间缓存留存
_NO_STORE = {"cache-control": "no-store"}


def _ttl_label(ttl_s: int) -> str:
    if ttl_s >= 60 and ttl_s % 60 == 0:
        return f"{ttl_s // 60} 分钟内有效"
    return f"{ttl_s} 秒内有效"


_EXPIRED_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>链接已失效 · 无限暖暖</title>
<style>
html,body{height:100%;margin:0;background:#efeadb;color:#2e2a22;
font-family:"MiSans",-apple-system,"Segoe UI",sans-serif;
display:flex;align-items:center;justify-content:center;}
.box{padding:34px 40px;border:1px solid #d9cfb4;background:#f9f6ec;max-width:420px;text-align:center;}
h1{font-size:20px;margin:0 0 10px;color:#c2185b;}
p{font-size:13px;color:#8d7f5a;line-height:1.8;margin:6px 0;}
code{background:#ece5d2;padding:2px 8px;border-radius:4px;}
</style></head>
<body><div class="box"><h1>登录链接已失效</h1>
<p>链接仅在有效期内可用,超时或登录完成后即作废。</p>
<p>请回到聊天窗口重新发送 <code>niki登录</code> 获取新链接。</p></div></body></html>"""


class _AuthPayload(BaseModel):
    auth: str = Field(default="", max_length=64)


@router.get("/niki/i/{auth_token}")
async def login_entry(auth_token: str) -> HTMLResponse:
    """登录页:校验 auth token 有效后渲染 login.html。"""
    session = get_session(auth_token)
    if session is None:
        return HTMLResponse(_EXPIRED_HTML, status_code=404, headers=_NO_STORE)
    if session.status == "success":
        # 已完成:直接去完成页,由页面轮询展示结果
        return HTMLResponse(
            _done_template.render(auth=auth_token),
            headers=_NO_STORE,
            status_code=200,
        )
    return HTMLResponse(
        _login_template.render(
            auth=auth_token,
            user_id=session.user_id,
            ttl_label=_ttl_label(settings.session_ttl_s),
        ),
        headers=_NO_STORE,
    )


@router.get("/niki/done")
async def login_done(auth: str = "") -> HTMLResponse:
    """登录完成页:页面轮询 /niki/session 展示结果。"""
    return HTMLResponse(_done_template.render(auth=auth), headers=_NO_STORE)


@router.post("/niki/session")
async def login_session(payload: _AuthPayload) -> JSONResponse:
    # POST 而非 GET query:CDN 对 POST 一律回源,避免会话状态被边缘缓存;
    # auth 也不进 query(会被反代/日志留存)。仅完成页 JS 调用
    return await _login_session(payload.auth)


async def _login_session(auth: str) -> JSONResponse:
    session = get_session(auth)
    if session is None:
        return JSONResponse({"ok": False}, status_code=404, headers=_NO_STORE)
    return JSONResponse(
        {
            "ok": True,
            "user_id": session.user_id,
            "ttl_label": _ttl_label(settings.session_ttl_s),
            "done": session.status == "success",
            "msg": session.msg if session.status == "success" else "",
        },
        headers=_NO_STORE,
    )
