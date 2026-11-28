from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI

from .settings import settings
from .utils.logger import logger, setup_logging


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncGenerator[None]:
    if not settings.shared_secret and not settings.allow_unsigned:
        # 公网服务无签名 = 任何人可伪造 start 刷短信/撞库, 宁可不启动
        raise RuntimeError(
            "SHARED_SECRET 未设置。设置 SHARED_SECRET 与 NIKIUID 后台 NikiLoginSecret 一致;"
            "如需临时无签名调试, 显式设置 ALLOW_UNSIGNED=1"
        )
    logger.success(f"niki-login 启动,监听 http://{settings.host}:{settings.port}")
    if not settings.shared_secret:
        logger.warning("ALLOW_UNSIGNED=1:跨服务调用不会校验签名,仅限调试环境使用")
    from . import gacha

    gacha.ensure_asset_dirs()
    yield


def create_app() -> FastAPI:
    setup_logging(settings.log_level)
    # openapi_url 一并关掉: docs/redoc 关了 /openapi.json 仍会暴露路由结构
    app = FastAPI(
        title="niki-login",
        version="0.1.0",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    from .routers import router

    app.include_router(router)
    return app


app = create_app()


def main() -> None:
    # access_log 关闭: 访问日志会把 /niki/i/{auth} 与 /niki/status/{auth}?sig 全文写进
    # 持久化的 docker logs, auth token 单独即可调用会话接口, 等于拉长凭据有效期
    uvicorn.run(app, host=settings.host, port=settings.port, log_level=settings.log_level.lower(), access_log=False)


if __name__ == "__main__":
    main()
