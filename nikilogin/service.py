"""登录业务逻辑:短信下发 / 短信登录 / 密码登录,成功即 publish 终态凭证。

会话状态机: pending → success / failed。
与 nte-login 的差异: 插件侧拿到凭证后还要做数据刷新(奇想手账下载),
所以这里 passport 验证通过就立刻终态,刷新进度由 bot 侧通知,完成页只提示回聊天窗口看结果。
"""

from __future__ import annotations

from .constants import AREA_ID, CLIENT_ID
from .schemas import LoginResultModel, NikiCredential
from .sdk.passport import passport_login, send_sms_code, sms_login
from .state import LoginSession, publish
from .utils.logger import logger

SMS_SENT = "验证码已发送"
SMS_SEND_FAILED = "验证码发送失败，请稍后再试"
SMS_LOGIN_FAILED = "验证码错误或已过期，请重新获取"
PASSWORD_LOGIN_FAILED = "账号密码登录失败，请检查账号密码是否正确"
SUCCESS = "登录成功"


def _credential(result: dict) -> NikiCredential:
    return NikiCredential(
        token=result.get("token", ""),
        openid=str(result.get("openid", "")),
        client_id=int(result.get("client_id", CLIENT_ID) or CLIENT_ID),
        area_id=int(result.get("area_id", AREA_ID) or AREA_ID),
        device_id=str(result.get("device_id", "")),
    )


async def send_sms(session: LoginSession, ip: str, mobile: str) -> LoginResultModel:
    from .state import bind_sms_mobile, reserve_sms, sms_block_reason

    reason = sms_block_reason(session, ip, mobile)
    if reason:
        return LoginResultModel(ok=False, msg=reason)

    # 频控占位必须在 await 前:并发提交在 passport 返回前重入会绕过冷却
    reserve_sms(session)
    result = await send_sms_code(mobile, device_id=session.device_id)
    if result.get("success"):
        # 本会话此后只认这个手机号;passport 可能回传新的 device_id,更新到会话
        bind_sms_mobile(session, mobile)
        new_device = result.get("device_id")
        if new_device:
            session.device_id = new_device
        return LoginResultModel(ok=True, msg=SMS_SENT)
    # 上游拒绝的原始原因(风控文案/内部细节)只进日志,对用户固定文案,避免泄漏内部信息
    logger.info(
        f"[NIKI-LOGIN] sms 上游拒绝 auth={session.auth[:6]}*** mobile={mobile[:3]}****{mobile[-4:]}: {result.get('message')}"
    )
    return LoginResultModel(ok=False, msg=SMS_SEND_FAILED)


async def perform_login(session: LoginSession, mobile: str, code: str) -> LoginResultModel:
    from .state import login_block_reason, record_login_fail

    reason = login_block_reason(session, mobile)
    if reason:
        return LoginResultModel(ok=False, msg=reason)

    result = await sms_login(mobile, code, device_id=session.device_id)
    if not result or not result.get("token") or not result.get("openid"):
        # 失败不 publish 终态:会话保持 pending,用户可换验证码重试,bot 侧继续等
        record_login_fail(session, mobile)
        return LoginResultModel(ok=False, msg=SMS_LOGIN_FAILED)

    publish(session, "success", msg=SUCCESS, credential=_credential(result))
    logger.info(
        f"[NIKI-LOGIN] 短信登录成功 auth={session.auth[:6]}*** user_id={session.user_id} "
        f"openid={str(result.get('openid', ''))[:8]}***"
    )
    return LoginResultModel(ok=True, msg=SUCCESS)


async def perform_password_login(session: LoginSession, account: str, password: str) -> LoginResultModel:
    from .state import login_block_reason, record_login_fail

    reason = login_block_reason(session)
    if reason:
        return LoginResultModel(ok=False, msg=reason)

    result = await passport_login(account, password)
    if not result or not result.get("token") or not result.get("openid"):
        # 同 perform_login:失败保持 pending,不污染 bot 侧等待
        record_login_fail(session)
        return LoginResultModel(ok=False, msg=PASSWORD_LOGIN_FAILED)

    publish(session, "success", msg=SUCCESS, credential=_credential(result))
    logger.info(
        f"[NIKI-LOGIN] 密码登录成功 auth={session.auth[:6]}*** user_id={session.user_id} "
        f"openid={str(result.get('openid', ''))[:8]}***"
    )
    return LoginResultModel(ok=True, msg=SUCCESS)
