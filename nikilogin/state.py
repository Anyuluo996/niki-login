from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field

from .schemas import LoginStatus, NikiCredential, StatusResponse
from .settings import settings
from .utils.cache import TimedCache
from .utils.logger import logger


@dataclass(slots=True, kw_only=True)
class LoginSession:
    auth: str
    user_id: str
    bot_id: str
    group_id: str | None
    device_id: str
    status: LoginStatus = "pending"
    msg: str = ""
    credential: NikiCredential | None = None
    # 防滥用: 一个会话只服务一个手机号, 记下发短信与登录失败的次数(与插件本地口径一致)
    sms_mobile: str = ""
    # None = 本会话还没发过。不能用 0.0 当哨兵: monotonic() 是开机以来的秒数,
    # 刚开机的机器上前 60 秒内 now - 0 < 冷却间隔 恒成立, 所有短信都会被误拦
    sms_last_at: float | None = None
    sms_count: int = 0
    fail_count: int = 0
    listeners: list[asyncio.Queue[StatusResponse]] = field(default_factory=list)

    def snapshot(self) -> StatusResponse:
        return StatusResponse(status=self.status, msg=self.msg, credential=self.credential)

    def deliver(self) -> StatusResponse:
        """读取快照并把凭证置空(凭据一次性, 二次拉取拿不到)。

        会话本身保留到 TTL:完成页 /niki/session 还要轮询 done 标记,
        若在 bot 侧消费终态时立刻删会话, 完成页会竞速失败误报「会话已结束」。
        """
        snap = self.snapshot()
        if snap.status in {"success", "failed", "expired"} and snap.credential is not None:
            self.credential = None
        return snap

    def add_listener(self) -> asyncio.Queue[StatusResponse]:
        """SSE / WS 订阅者注册一条队列;当前快照立刻塞进去,避免错过已 push 的终态。"""
        queue: asyncio.Queue[StatusResponse] = asyncio.Queue(maxsize=8)
        queue.put_nowait(self.snapshot())
        self.listeners.append(queue)
        return queue

    def remove_listener(self, queue: asyncio.Queue[StatusResponse]) -> None:
        try:
            self.listeners.remove(queue)
        except ValueError:
            pass


_SESSIONS: TimedCache = TimedCache(timeout_s=settings.session_ttl_s, maxsize=4096)


def create_session(auth: str, user_id: str, bot_id: str, group_id: str | None, device_id: str) -> LoginSession:
    existing: LoginSession | None = _SESSIONS.get(auth)
    if existing is not None:
        return existing

    session = LoginSession(
        auth=auth,
        user_id=user_id,
        bot_id=bot_id,
        group_id=group_id,
        device_id=device_id,
    )
    _SESSIONS.set(auth, session)
    logger.info(f"[NIKI-LOGIN] 新会话 auth={auth[:6]}*** user_id={user_id} bot_id={bot_id}")
    return session


def get_session(auth: str) -> LoginSession | None:
    return _SESSIONS.get(auth)


def drop_session(auth: str) -> None:
    _SESSIONS.pop(auth)


def publish(
    session: LoginSession,
    status: LoginStatus,
    msg: str = "",
    credential: NikiCredential | None = None,
) -> None:
    """更新会话状态并广播给所有 listener。终态(success/failed/expired)触发后 listener 应自行退出循环。"""
    session.status = status
    session.msg = msg
    session.credential = credential
    snap = session.snapshot()
    for queue in list(session.listeners):
        try:
            queue.put_nowait(snap)
        except asyncio.QueueFull:
            logger.warning(f"[NIKI-LOGIN] listener 队列已满 auth={session.auth[:6]}***,丢弃事件")


# ----------------------------- 频控 -----------------------------
# 与 NIKIUID 插件本地登录的口径一致(start 带来 user_id,按聊天用户限):
# 任何人发「niki登录」都能拿到一个合法会话 token,服务在公网上,
# 没有频控等于把服务器 IP 拿去刷短信 / 撞密码和验证码。

_SMS_MIN_INTERVAL_S = 60.0  # 同一会话两次发短信的最小间隔(与页面按钮冷却一致)
_SMS_MAX_PER_SESSION = 5  # 同一会话最多发几条短信
_SMS_MAX_PER_USER_HOUR = 10  # 同一聊天用户每小时最多几条(换会话也绕不过)
_SMS_MAX_PER_IP_HOUR = 30  # 同一来源 IP 每小时最多几条(无签名部署时的最后防线)
_LOGIN_MAX_FAIL_PER_SESSION = 5  # 同一会话最多失败几次(验证码 / 密码)
_LOGIN_MAX_FAIL_PER_USER_HOUR = 20  # 同一聊天用户每小时最多失败几次
_QUOTA_WINDOW_S = 3600.0
_QUOTA_TRACK_MAX_KEYS = 4096  # 计数表上限,超了先清掉已全部过期的 key

_sms_marks: dict[str, list[float]] = {}  # 发短信, key = user 或 ip:<ip>
_sms_fail_marks: dict[str, list[float]] = {}  # 验证码登录失败
_pwd_fail_marks: dict[str, list[float]] = {}  # 账号密码登录失败


def _recent(marks: dict[str, list[float]], key: str) -> list[float]:
    now = time.monotonic()
    recent = [t for t in marks.get(key, []) if now - t < _QUOTA_WINDOW_S]
    if recent:
        marks[key] = recent
    else:
        marks.pop(key, None)
    return recent


_LAST_SWEEP = [0.0]  # 上次全表清理的 monotonic 时间(可变容器避开 global)
_SWEEP_MIN_INTERVAL_S = 60.0


def _take_quota(marks: dict[str, list[float]], key: str, limit: int) -> bool:
    """占用一个名额: 最近一小时已用满返回 False, 否则记一笔返回 True。

    超容量时的全表清理加 60s 节流: 请求路径上的 O(n) 扫描被攻击者
    持续注 key 时会退化为每请求一次全扫, 节流后最多每分钟一次。
    """
    recent = _recent(marks, key)
    if len(recent) >= limit:
        return False
    recent.append(time.monotonic())
    marks[key] = recent
    now = time.monotonic()
    if len(marks) > _QUOTA_TRACK_MAX_KEYS and now - _LAST_SWEEP[0] >= _SWEEP_MIN_INTERVAL_S:
        _LAST_SWEEP[0] = now
        for stale in [k for k in list(marks) if not _recent(marks, k)]:
            marks.pop(stale, None)
    return True


def sms_block_reason(session: LoginSession, ip: str, mobile: str) -> str:
    """发短信前的频控,返回拦截原因(空串 = 放行,放行即占用配额)。

    IP 配额先查:共享出口 IP 被打满时,被拒的尝试不应烧掉用户自己的小时额度。
    """
    now = time.monotonic()
    if session.sms_mobile and session.sms_mobile != mobile:
        return "一个登录会话只能验证一个手机号，请重新发送登录指令获取新链接"
    if session.sms_last_at is not None and now - session.sms_last_at < _SMS_MIN_INTERVAL_S:
        wait = int(_SMS_MIN_INTERVAL_S - (now - session.sms_last_at)) + 1
        return f"发送过于频繁，请 {wait} 秒后再试"
    if session.sms_count >= _SMS_MAX_PER_SESSION:
        return "本会话短信发送次数已达上限，请重新发送登录指令获取新链接"
    ip_key = f"ip:{ip}"
    if len(_recent(_sms_marks, ip_key)) >= _SMS_MAX_PER_IP_HOUR:
        return "短信发送过于频繁，请稍后再试"
    if len(_recent(_sms_marks, session.user_id)) >= _SMS_MAX_PER_USER_HOUR:
        return "短信发送过于频繁，请稍后再试"
    _take_quota(_sms_marks, ip_key, _SMS_MAX_PER_IP_HOUR)
    _take_quota(_sms_marks, session.user_id, _SMS_MAX_PER_USER_HOUR)
    return ""


def reserve_sms(session: LoginSession) -> None:
    """下发生前先占冷却与计数:await passport 的窗口内并发提交不能再过频控(防一会话双发)。

    成败都占:上游拒绝也不能被拿来无限打接口。手机号绑定在成功后单独做 ——
    失败时换号重试是正常路径,提前绑定会把用户锁死在没收到验证码的号码上。
    """
    session.sms_last_at = time.monotonic()
    session.sms_count += 1


def bind_sms_mobile(session: LoginSession, mobile: str) -> None:
    """短信下发成功后绑定本会话唯一手机号。"""
    session.sms_mobile = mobile


def login_block_reason(session: LoginSession, mobile: str = "") -> str:
    """提交登录前的频控(验证码 / 密码共用前两条),返回拦截原因(空串 = 放行)。"""
    if mobile and session.sms_mobile and mobile != session.sms_mobile:
        return "手机号与本会话接收验证码的号码不一致"
    if session.fail_count >= _LOGIN_MAX_FAIL_PER_SESSION:
        return "尝试次数过多，请重新发送登录指令获取新链接"
    marks = _sms_fail_marks if mobile else _pwd_fail_marks
    if len(_recent(marks, session.user_id)) >= _LOGIN_MAX_FAIL_PER_USER_HOUR:
        return "尝试次数过于频繁，请稍后再试"
    return ""


def record_login_fail(session: LoginSession, mobile: str = "") -> None:
    """记一次登录失败: 会话内计数 + 用户级小时配额。"""
    session.fail_count += 1
    _take_quota(_sms_fail_marks if mobile else _pwd_fail_marks, session.user_id, _LOGIN_MAX_FAIL_PER_USER_HOUR)


def clear_quotas() -> None:
    """测试用: 清空频控计数。"""
    _sms_marks.clear()
    _sms_fail_marks.clear()
    _pwd_fail_marks.clear()
    _LAST_SWEEP[0] = 0.0
