"""外置抽卡页面:共享 payload 缓存 + 资产磁盘缓存。

多 bot 共享本服务:各 bot 把页面 payload 推上来(HMAC 签名),token 全局唯一
(secrets.token_urlsafe),页面/数据路由按 token 取,与登录会话同一套无前缀模型。
资产按内容文件名去重存盘(所有 bot 共享,同 suits 秒传),服务端长缓存供浏览器拉取。
"""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from .settings import settings
from .utils.cache import TimedCache
from .utils.logger import logger

GACHA_TTL_S = settings.gacha_ttl_s  # 与插件侧口径一致
_PAGES: TimedCache = TimedCache(timeout_s=GACHA_TTL_S, maxsize=500)
_DETAILS: TimedCache = TimedCache(timeout_s=GACHA_TTL_S, maxsize=500)

_FOLDERS = ("cloth", "suit", "avatar")

# 已落盘资产索引(folder/fname),启动时扫盘重建,上传后追加 —— 推送时据此返回缺失清单
_KNOWN_ASSETS: set[str] = set()
# 分 folder 计数(启动扫盘与新增时增量维护)——并发放大下遍历 set 统计会被
# 并发 add 打出 "Set changed size during iteration", 曾让整批自拉取任务死亡
_FOLDER_COUNTS: dict[str, int] = {}

_ASSET_INIT = False


def _asset_dir(folder: str) -> Path:
    """运行时求值: settings 可被测试/部署配置改, 不能在 import 时固化路径。"""
    return Path(settings.gacha_asset_dir) / folder


def _init_asset_dirs() -> None:
    global _ASSET_INIT
    if _ASSET_INIT:
        return
    for folder in _FOLDERS:
        path = _asset_dir(folder)
        path.mkdir(parents=True, exist_ok=True)
        n = 0
        for f in path.iterdir():
            if f.is_file():
                _KNOWN_ASSETS.add(f"{folder}/{f.name}")
                n += 1
        _FOLDER_COUNTS[folder] = n
    _ASSET_INIT = True
    logger.info(f"[NIKI-LOGIN] gacha 资产索引就绪, 共 {len(_KNOWN_ASSETS)} 个文件 dir={settings.gacha_asset_dir}")


def ensure_asset_dirs() -> None:
    _init_asset_dirs()


# 单实例资产总量上限: 防磁盘被塞满(签名上传才能写, 仍留兜底)
MAX_ASSET_FILES = 50000
MAX_ASSET_BYTES = 3 * 1024 * 1024  # 单文件上限(webp 实测最大 ~1MB)


def save_page(token: str, payload: dict) -> None:
    _PAGES.set(token, payload)


def get_page(token: str) -> dict | None:
    return _PAGES.get(token)


def save_details(token: str, details: dict) -> None:
    if details:
        _DETAILS.set(token, details)


def get_detail(token: str, sid: str) -> list | None:
    return (_DETAILS.get(token) or {}).get(sid)


def known_assets() -> set[str]:
    _init_asset_dirs()
    return _KNOWN_ASSETS


def missing_assets(keys: list[str]) -> list[str]:
    """算缺失清单(内容寻址正常去重)。

    头像新鲜度不在清单层处理:头像由 bot 每次 push 直传字节(avatar_b64),
    路由在算缺失前就已覆盖落盘 —— 这里的去重对 avatar 一视同仁。
    图标/套装是内容寻址(URL 派生名);游戏侧同 URL 换图的极端场景
    依赖 core 本地版 mtime 自愈, 外置端接受冻结(成本远小于全量哈希)。
    """
    known = known_assets()
    return list(dict.fromkeys(k for k in keys if k not in known))


def asset_path(folder: str, fname: str) -> Path | None:
    _init_asset_dirs()
    if folder not in _FOLDERS:
        return None
    return _asset_dir(folder) / fname


def store_asset(folder: str, fname: str, data: bytes) -> bool:
    """原子写盘 + 更新索引。avatar 覆盖写(内容会变);其余内容寻址幂等。"""
    _init_asset_dirs()
    key = f"{folder}/{fname}"
    if key in _KNOWN_ASSETS and folder != "avatar":
        return True
    if _FOLDER_COUNTS.get(folder, 0) >= MAX_ASSET_FILES:
        logger.warning(f"[NIKI-LOGIN] gacha 资产数达上限 {MAX_ASSET_FILES}, 拒绝新增 folder={folder}")
        return False
    base = _asset_dir(folder)
    target = base / fname
    try:
        fd, tmp = tempfile.mkstemp(dir=str(base), suffix=".tmp")
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, target)  # 同目录原子替换, 并发写同名互不撕裂
    except OSError as err:
        logger.warning(f"[NIKI-LOGIN] gacha 资产落盘失败 folder={folder} fname={fname}: {err!r}")
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return False
    if key not in _KNOWN_ASSETS:
        _KNOWN_ASSETS.add(key)
        _FOLDER_COUNTS[folder] = _FOLDER_COUNTS.get(folder, 0) + 1
    return True
