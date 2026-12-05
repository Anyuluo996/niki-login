"""外置抽卡页面路由。

读路径(浏览器, 公开): 页面壳 / 数据 / 资产 —— 与 core 本地版同形, 页面模板不变。
写路径(bot, HMAC 签名): push 推 payload 并返回缺失资产清单, asset/assetBatch 补传资产。
多 bot 共享:token 由各 bot 随机生成, 全局唯一;资产按内容文件名跨 bot 去重。
"""

from __future__ import annotations

import asyncio
import base64
import gzip
import json
import re
from pathlib import Path

from fastapi import APIRouter, Request
from jinja2 import Environment, FileSystemLoader
from pydantic import BaseModel, ConfigDict, Field
from starlette.responses import FileResponse, HTMLResponse, JSONResponse, Response

from .. import gacha, gacha_pull
from ..settings import settings
from ..utils.logger import logger
from ..utils.signature import verify as _verify_sig

router = APIRouter()

_TEMPLATE_DIR = Path(__file__).resolve().parent.parent / "templates"
_env = Environment(loader=FileSystemLoader(str(_TEMPLATE_DIR)), autoescape=True)
_gacha_template = _env.get_template("niki_gacha_page.html")

_NO_STORE = {"cache-control": "no-store"}

_FOLDER_RE = re.compile(r"^(cloth|suit|avatar)$")
# 内容文件名: webp_name 产物(webp/png) + avatar 的 uid.png;拒绝路径穿越与盘符。
# \Z 而非 $: $ 会匹配尾部换行前, 放过 "x.webp\n"
_FNAME_RE = re.compile(r"^[\w.\-]{1,120}\Z")
_MAX_PAYLOAD_BYTES = 4 * 1024 * 1024


_EXPIRED_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>页面已过期</title>
<style>
html,body{height:100%;margin:0;background:#efeadb;color:#2e2a22;
font-family:"Noto Serif SC","Source Han Serif SC","STSong","SimSun",serif;
display:flex;align-items:center;justify-content:center;}
.box{padding:34px 40px;border:1px solid #d9cfb4;background:#f9f6ec;max-width:420px;text-align:center;}
h1{font-size:20px;margin:0 0 10px;letter-spacing:4px;}
p{font-size:13px;color:#9a8c6a;line-height:1.8;margin:6px 0;}
code{background:#ece5d2;padding:2px 8px;border-radius:4px;}
</style></head>
<body><div class="box"><h1>页面已过期或不存在</h1>
<p>抽卡页面链接仅在 10 分钟内有效。</p>
<p>请重新发送 <code>nk抽卡页面</code> 获取新链接。</p></div></body></html>"""


def _sig_ok(scope: str, token: str, ts: int, sig: str) -> bool:
    """push / asset 上传共用签名: HMAC(secret, "{scope}|{token}|{ts}")。"""
    return _verify_sig(settings.shared_secret, [scope, token, str(ts)], sig, ts=ts, ttl_s=settings.sig_ttl_s)


def _asset_key_list(payload: dict, details: dict | None = None) -> list[str]:
    """从 payload + 明细提取全部资产 key(folder/fname),供服务端算缺失清单。

    对畸形 payload 做类型防御(签名方是可信 bot, 但防御成本为零);
    同一资产复用去重, 避免 missing 清单重复上传。未抽取套装的明细
    不在 payload 里, 它们的图标 key 从 details 补齐(push 时一并拉取)。
    """
    keys: list[str] = []

    def _key(folder: str, url: str) -> str | None:
        fname = url.rsplit("/", 1)[-1] if isinstance(url, str) and url else ""
        return f"{folder}/{fname}" if fname else None

    pools = payload.get("pools")
    if isinstance(pools, list):
        for pool in pools:
            if not isinstance(pool, dict):
                continue
            suits = pool.get("suits")
            if not isinstance(suits, list):
                continue
            for suit in suits:
                if not isinstance(suit, dict):
                    continue
                k = _key("suit", suit.get("preview") or "")
                if k:
                    keys.append(k)
                cloths = suit.get("cloths")
                if not isinstance(cloths, list):
                    continue
                for cloth in cloths:
                    if isinstance(cloth, dict):
                        k = _key("cloth", cloth.get("image") or "")
                        if k:
                            keys.append(k)
    if isinstance(details, dict):
        for cloths in details.values():
            if not isinstance(cloths, list):
                continue
            for cloth in cloths:
                if isinstance(cloth, dict):
                    k = _key("cloth", cloth.get("image") or "")
                    if k:
                        keys.append(k)
    base = payload.get("base")
    if isinstance(base, dict):
        k = _key("avatar", base.get("avatar") or "")
        if k:
            keys.append(k)
    return list(dict.fromkeys(keys))


class _PushPayload(BaseModel):
    model_config = ConfigDict(extra="ignore")

    token: str = Field(min_length=16, max_length=64, pattern=r"^[A-Za-z0-9_\-]{16,64}$")
    payload: dict = Field(description="页面数据(资产 URL 用相对路径 /niki/gacha/asset/...)")
    # 资产清单: key("cloth/xxx_128.webp") → 官方 CDN 源 URL;缺失项由服务端后台自拉取
    assets: dict[str, str] = Field(default_factory=dict, description="资产清单, ≤2000 项")
    # 用户头像(单个小文件, bot 直传字节 —— 服务端无从拉取)
    avatar_b64: str = Field(default="", max_length=4 * 1024 * 1024)
    # 未抽取套装的逐件明细(suit id → cloths), /suit/{id} 惰性下发
    details: dict = Field(default_factory=dict)
    ts: int
    sig: str = Field(default="")


@router.post("/niki/gacha/push")
async def gacha_push(request: Request) -> JSONResponse:
    # 手动读 body 并预检大小: pydantic 参数绑定会先吞掉整个 body,
    # 那时再 413 已经晚了;同时省掉为测长而做的二次全量序列化
    if not settings.shared_secret:
        # 写路由不吃 ALLOW_UNSIGNED 豁免: 无签名 = 任何人可塞满页面缓存/磁盘/借域名分发图片
        return JSONResponse({"ok": False, "msg": "signature_required"}, status_code=403, headers=_NO_STORE)
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > _MAX_PAYLOAD_BYTES:
        return JSONResponse({"ok": False, "msg": "payload_too_large"}, status_code=413, headers=_NO_STORE)
    body = await request.body()
    if len(body) > _MAX_PAYLOAD_BYTES:
        return JSONResponse({"ok": False, "msg": "payload_too_large"}, status_code=413, headers=_NO_STORE)
    try:
        item = _PushPayload.model_validate_json(body)
    except ValueError:
        return JSONResponse({"ok": False, "msg": "bad_payload"}, status_code=400, headers=_NO_STORE)

    if not _sig_ok("gacha", item.token, item.ts, item.sig):
        return JSONResponse({"ok": False, "msg": "bad_signature"}, status_code=401, headers=_NO_STORE)
    if len(item.assets) > 2000:
        return JSONResponse({"ok": False, "msg": "too_many_assets"}, status_code=413, headers=_NO_STORE)

    # 头像: bot 直传, 立即覆盖落盘(内容会变, store_asset 对 avatar 恒覆盖)
    if item.avatar_b64:
        try:
            avatar = base64.b64decode(item.avatar_b64, validate=True)
        except Exception:
            avatar = b""
        if avatar:
            key = (item.payload.get("base", {}) or {}).get("avatar", "")
            fname = key.rsplit("/", 1)[-1] if isinstance(key, str) else ""
            if fname and _FNAME_RE.match(fname):
                gacha.store_asset("avatar", fname, avatar)

    gacha.save_page(item.token, item.payload)
    gacha.save_details(item.token, item.details)
    keys = _asset_key_list(item.payload, item.details)
    missing = gacha.missing_assets(keys)
    # 有源 URL 且源在白名单的缺失项 → 后台自拉取;其余(无清单/源非法)回给插件
    pullable = [(k, item.assets[k]) for k in missing if k in item.assets and gacha_pull.source_allowed(item.assets[k])]
    if pullable:
        queued = gacha_pull.queue_asset_downloads(pullable)
        if queued:
            asyncio.create_task(gacha_pull.download_assets(queued, gacha.store_asset))
    pulled_keys = {k for k, _ in pullable}
    leftover = [k for k in missing if k not in pulled_keys]
    logger.info(
        f"[NIKI-LOGIN] gacha push token={item.token[:6]}*** pools={len(item.payload.get('pools', []))} "
        f"assets_missing={len(missing)} pull_queued={len(pullable)} leftover={len(leftover)}"
    )
    return JSONResponse(
        {"ok": True, "missing": leftover, "pull_queued": len(pullable), "ttl_s": gacha.GACHA_TTL_S},
        headers=_NO_STORE,
    )


@router.post("/niki/gacha/asset")
async def gacha_asset_upload(request: Request, folder: str, fname: str, ts: int, sig: str) -> JSONResponse:
    if not settings.shared_secret:
        return JSONResponse({"ok": False, "msg": "signature_required"}, status_code=403, headers=_NO_STORE)
    if not _FOLDER_RE.match(folder):
        return JSONResponse({"ok": False, "msg": "bad_folder"}, status_code=400, headers=_NO_STORE)
    if not _FNAME_RE.match(fname) or ".." in fname:
        return JSONResponse({"ok": False, "msg": "bad_fname"}, status_code=400, headers=_NO_STORE)
    if not _sig_ok("gasset", f"{folder}/{fname}", ts, sig):
        return JSONResponse({"ok": False, "msg": "bad_signature"}, status_code=401, headers=_NO_STORE)

    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > gacha.MAX_ASSET_BYTES:
        return JSONResponse({"ok": False, "msg": "bad_size"}, status_code=413, headers=_NO_STORE)
    data = await request.body()
    if not data or len(data) > gacha.MAX_ASSET_BYTES:
        return JSONResponse({"ok": False, "msg": "bad_size"}, status_code=413, headers=_NO_STORE)
    if not gacha.store_asset(folder, fname, data):
        return JSONResponse({"ok": False, "msg": "store_failed"}, status_code=500, headers=_NO_STORE)
    return JSONResponse({"ok": True}, headers=_NO_STORE)


# 批量上传: 每文件一次 EdgeOne→openresty 往返(~0.2s)在冷启动引导(数百文件)时是主要耗时,
# 合批把 N 次往返压成 ceil(N/32) 次。单批 ≤ 32 文件 / 解码后总量 ≤ 12MB, 超限拆批发。
class _BatchFile(BaseModel):
    folder: str
    fname: str
    data_b64: str


class _BatchBody(BaseModel):
    files: list[_BatchFile] = Field(max_length=64)
    ts: int
    sig: str = Field(default="")


_MAX_BATCH_BYTES = 12 * 1024 * 1024


@router.post("/niki/gacha/assetBatch")
async def gacha_asset_batch(request: Request) -> JSONResponse:
    if not settings.shared_secret:
        return JSONResponse({"ok": False, "msg": "signature_required"}, status_code=403, headers=_NO_STORE)
    cl = request.headers.get("content-length")
    if cl and cl.isdigit() and int(cl) > _MAX_BATCH_BYTES * 2:  # b64 膨胀 ~1.37x + JSON 壳
        return JSONResponse({"ok": False, "msg": "batch_too_large"}, status_code=413, headers=_NO_STORE)
    body = await request.body()
    if len(body) > _MAX_BATCH_BYTES * 2:
        return JSONResponse({"ok": False, "msg": "batch_too_large"}, status_code=413, headers=_NO_STORE)
    try:
        item = _BatchBody.model_validate_json(body)
    except ValueError:
        return JSONResponse({"ok": False, "msg": "bad_payload"}, status_code=400, headers=_NO_STORE)
    # 批量签名只有两段: HMAC(secret, "gbatch|ts")(复用 _sig_ok 会多拼一段 token)
    if not _verify_sig(
        settings.shared_secret, ["gbatch", str(item.ts)], item.sig, ts=item.ts, ttl_s=settings.sig_ttl_s
    ):
        return JSONResponse({"ok": False, "msg": "bad_signature"}, status_code=401, headers=_NO_STORE)

    stored, failed, total_bytes = 0, [], 0
    for f in item.files:
        if not _FOLDER_RE.match(f.folder):
            failed.append(f"{f.folder}/{f.fname}:bad_folder")
            continue
        if not _FNAME_RE.match(f.fname) or ".." in f.fname:
            failed.append(f"{f.folder}/{f.fname}:bad_fname")
            continue
        try:
            data = base64.b64decode(f.data_b64, validate=True)
        except Exception:
            failed.append(f"{f.folder}/{f.fname}:bad_b64")
            continue
        if not data or len(data) > gacha.MAX_ASSET_BYTES:
            failed.append(f"{f.folder}/{f.fname}:bad_size")
            continue
        total_bytes += len(data)
        if total_bytes > _MAX_BATCH_BYTES:
            failed.append(f"{f.folder}/{f.fname}:batch_overflow")
            continue
        if gacha.store_asset(f.folder, f.fname, data):
            stored += 1
        else:
            failed.append(f"{f.folder}/{f.fname}:store_failed")
    logger.info(
        f"[NIKI-LOGIN] gacha 资产批传: {stored}/{len(item.files)} 失败={len(failed)} 共 {total_bytes // 1024}KB"
    )
    return JSONResponse({"ok": True, "stored": stored, "failed": failed}, headers=_NO_STORE)


_ICON_DIR = _TEMPLATE_DIR / "images" / "icon"


@router.get("/niki/gacha/asset/icon/{fname}")
async def gacha_asset_icon(fname: str):
    """星级等模板内置图标(随镜像分发的只读静态文件, 固定路径长缓存)。"""
    if not _FNAME_RE.match(fname) or ".." in fname or not fname.lower().endswith((".webp", ".png")):
        return JSONResponse({"error": "bad_request"}, status_code=400, headers=_NO_STORE)
    path = _ICON_DIR / fname
    if not path.is_file():
        return JSONResponse({"error": "not_found"}, status_code=404, headers=_NO_STORE)
    media = "image/webp" if fname.lower().endswith(".webp") else "image/png"
    return FileResponse(path, media_type=media, headers={"cache-control": "public, max-age=604800"})


@router.get("/niki/gacha/asset/{folder}/{fname}")
async def gacha_asset(folder: str, fname: str):
    if not _FOLDER_RE.match(folder) or not _FNAME_RE.match(fname) or ".." in fname:
        return JSONResponse({"error": "bad_request"}, status_code=400, headers=_NO_STORE)
    path = gacha.asset_path(folder, fname)
    if path is None or not path.is_file():
        return JSONResponse({"error": "not_found"}, status_code=404, headers=_NO_STORE)
    media = "image/webp" if fname.endswith(".webp") else "image/png"
    # 头像会换内容而文件名不变(uid 固定), 只给 1 天;套装/单件内容寻址, 7 天
    cache_hours = 86400 if folder == "avatar" else 604800
    return FileResponse(path, media_type=media, headers={"cache-control": f"public, max-age={cache_hours}"})


def _json_maybe_gzip(request: Request, payload: dict, status_code: int = 200) -> Response:
    """大 JSON 紧凑序列化 + 按协商压缩; 只用于 /data /suit 两读路径。"""
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = dict(_NO_STORE)
    headers["vary"] = "Accept-Encoding"
    if len(body) > 1024 and "gzip" in request.headers.get("accept-encoding", "").lower():
        body = gzip.compress(body)
        headers["content-encoding"] = "gzip"
    return Response(body, media_type="application/json", headers=headers, status_code=status_code)


@router.get("/niki/gacha/{token}/data")
async def gacha_page_data(token: str, request: Request):
    payload = gacha.get_page(token)
    if payload is None:
        return JSONResponse({"error": "expired"}, status_code=404, headers=_NO_STORE)
    return _json_maybe_gzip(request, payload)


@router.get("/niki/gacha/{token}/suit/{sid}")
async def gacha_page_suit(token: str, sid: str, request: Request):
    """未抽取套装的逐件明细(payload 里省略, 按需下发)。"""
    if not sid.isdigit() or gacha.get_page(token) is None:
        return JSONResponse({"error": "expired"}, status_code=404, headers=_NO_STORE)
    cloths = gacha.get_detail(token, sid)
    if cloths is None:
        return JSONResponse({"error": "not_found"}, status_code=404, headers=_NO_STORE)
    return _json_maybe_gzip(request, {"cloths": cloths})


@router.get("/niki/gacha/{token}")
async def gacha_page_index(token: str):
    if gacha.get_page(token) is None:
        return HTMLResponse(_EXPIRED_HTML, status_code=404, headers=_NO_STORE)
    return HTMLResponse(_gacha_template.render(), headers=_NO_STORE)
