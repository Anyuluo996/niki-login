"""资产自拉取: 按内容文件名从官方 CDN 下载原图并转 webp 落盘。

push 请求带资产清单(key → 源 URL),服务端对缺失项后台拉取 ——
bot 侧不再下载/转换/上传任何资产文件,冷引导成本挪到服务端并异步化。
文件名的 `_w数字` 尾段即目标边长(与插件页面资产名同约定),按段缩放;
裸 `_数字` 结尾的官方旧名不做尺寸解析。
"""

from __future__ import annotations

import asyncio
import io
import re
from collections.abc import Callable

import aiohttp
from PIL import Image

from .constants import ASSET_SOURCE_ALLOWLIST
from .utils.logger import logger

_DOWNLOAD_TIMEOUT_S = 30.0
_DOWNLOAD_CONCURRENCY = 16
_DEFAULT_MAX_SIDE = 256

_SIZE_SUFFIX_RE = re.compile(r"_w(\d+)\.webp\Z")

# 进行中的拉取 key: 重叠推送去重;失败移除, 下一次 push 的清单会再次列入(自然重试)
_PENDING: set[str] = set()


def fname_max_side(fname: str) -> int:
    m = _SIZE_SUFFIX_RE.search(fname)
    if not m:
        return _DEFAULT_MAX_SIDE
    return min(512, max(32, int(m.group(1))))


def _convert_png_bytes_to_webp(data: bytes, max_side: int = 256, quality: int = 80) -> bytes | None:
    """原图字节 → webp 字节(与插件 image_service 同参数: 长边 256 / q80)。"""
    try:
        with Image.open(io.BytesIO(data)) as im:
            im = im.convert("RGBA")
            width, height = im.size
            if max(width, height) > max_side:
                scale = max_side / max(width, height)
                im = im.resize((max(1, round(width * scale)), max(1, round(height * scale))), Image.LANCZOS)
            out = io.BytesIO()
            im.save(out, format="WEBP", quality=quality)
            return out.getvalue()
    except Exception as err:
        logger.warning(f"[NIKI-LOGIN] 资产转 webp 失败: {err!r}")
        return None


async def download_assets(items: list[tuple[str, str]], store_fn: Callable[[str, str, bytes], bool]) -> int:
    """并发拉取 [(key, 源URL)] → 下载 → 转 webp → store_fn(folder, fname, bytes)。

    key 形如 "cloth/xxx.webp";无论成败都移出 _PENDING —— 失败项在下一次
    push 的缺失清单里会自然重试。store_fn 的 folder/fname 拆分在此完成。
    """
    ok = 0
    sem = asyncio.Semaphore(_DOWNLOAD_CONCURRENCY)

    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=_DOWNLOAD_TIMEOUT_S)) as session:

        async def one(key: str, url: str) -> bool:
            if not source_allowed(url):
                # 路由入队时已过滤, 双保险
                logger.warning(f"[NIKI-LOGIN] 资产源不在白名单, 跳过 {key}")
                return False
            try:
                async with sem:
                    async with session.get(url) as resp:
                        if resp.status != 200:
                            logger.debug(f"[NIKI-LOGIN] 资产下载 HTTP {resp.status}: {key}")
                            return False
                        raw = await resp.read()
            except Exception as err:
                logger.debug(f"[NIKI-LOGIN] 资产下载失败 {key}: {err!r}")
                return False
            loop = asyncio.get_running_loop()
            folder, _, fname = key.partition("/")
            webp = await loop.run_in_executor(None, _convert_png_bytes_to_webp, raw, fname_max_side(fname))
            if webp is None:
                return False
            return bool(await loop.run_in_executor(None, store_fn, folder, fname, webp))

        try:
            results = await asyncio.gather(*(one(k, u) for k, u in items), return_exceptions=True)
            ok = sum(1 for r in results if r is True)
        finally:
            _PENDING.difference_update(k for k, _ in items)
    logger.info(f"[NIKI-LOGIN] 资产自拉取完成: {ok}/{len(items)}")
    return ok


async def _download_guarded(items: list[tuple[str, str]], store_fn: Callable[[str, str, bytes], bool]) -> None:
    try:
        await download_assets(items, store_fn)
    except Exception:
        logger.exception("[NIKI-LOGIN] 资产自拉取任务异常终止, 剩余项待下次 push 重试")


def spawn_download(items: list[tuple[str, str]], store_fn: Callable[[str, str, bytes], bool]) -> None:
    """后台自拉取;裸 create_task 的异常没人 await 会被静默吞掉, 必须兜底记日志。"""
    asyncio.create_task(_download_guarded(items, store_fn))


def source_allowed(url: str) -> bool:
    """源 URL 是否在白名单(入队前过滤, 防止把任意 URL 塞给服务端拉取)。"""
    parts = url.split("/")
    host = parts[2] if len(parts) > 2 and "://" in url else ""
    return host in ASSET_SOURCE_ALLOWLIST


def queue_asset_downloads(items: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """登记待拉取项(重叠推送去重), 返回实际新入队的子集;调用方 create_task(download_assets(...))."""
    todo = [(k, u) for k, u in items if k not in _PENDING]
    for k, _ in todo:
        _PENDING.add(k)
    return todo
