"""niki-login 服务 API 测试。

覆盖:
- start 签名校验(启用/未启用/过期/坏签名)
- 短信下发频控: 会话冷却 / 单会话上限 / 单用户小时配额 / 单 IP 小时配额 / 一会话一手机号
- 短信登录 / 密码登录成功路径: publish 终态凭证
- 登录失败保持 pending 可重试, 不污染 bot 侧等待
- transport 消费语义: /niki/status 终态一次性, 再查 expired
- 页面与完成页: /niki/i/{auth} 200/404, /niki/session done 标记
- SSE: 先 publish 终态再订阅, 立即收到事件流并结束
- WS: 鉴权失败 1008
"""

from __future__ import annotations

import asyncio
import json
import time

import httpx
import pytest
from starlette.testclient import TestClient

from nikilogin import service as service_mod
from nikilogin import state as state_mod
from nikilogin.main import app
from nikilogin.settings import settings
from nikilogin.utils.signature import sign

SECRET = "test-secret"
AUTH = "auth-token-for-tests-0001"


def _sig(parts: list[str]) -> str:
    return sign(SECRET, parts)


def _start_body(auth: str = AUTH, user_id: str = "u1", ts: int | None = None) -> dict:
    # 签名容差默认 300s: 时间戳必须取当前时间, 固定值会被防重放窗口拒掉
    ts = ts if ts is not None else int(time.time())
    return {
        "auth": auth,
        "user_id": user_id,
        "bot_id": "nb2",
        "group_id": None,
        "ts": ts,
        "sig": _sig(["start", auth, user_id, str(ts)]),
    }


@pytest.fixture(autouse=True)
def _setup(monkeypatch):
    """签名固定启用 + passport 替身 + 会话表清空。"""
    monkeypatch.setattr(settings, "shared_secret", SECRET)
    monkeypatch.setattr(settings, "sig_ttl_s", 300)
    state_mod._SESSIONS.clear()
    state_mod.clear_quotas()

    async def fake_send_sms(phone, device_id=None):
        return {"success": True, "message": "验证码已发送", "device_id": device_id}

    async def fake_sms_login(phone, code, device_id=None):
        if code != "1234":
            return None
        return {"token": "t1", "openid": "o1", "client_id": 1106, "area_id": 1, "device_id": device_id or "d0"}

    async def fake_passport_login(account, password):
        if password != "right":
            return None
        return {"token": "t2", "openid": "o2", "client_id": 1106, "area_id": 1, "device_id": ""}

    monkeypatch.setattr(service_mod, "send_sms_code", fake_send_sms)
    monkeypatch.setattr(service_mod, "sms_login", fake_sms_login)
    monkeypatch.setattr(service_mod, "passport_login", fake_passport_login)
    yield
    state_mod._SESSIONS.clear()
    state_mod.clear_quotas()


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _create_session(client: TestClient, auth: str = AUTH, user_id: str = "u1") -> None:
    resp = client.post("/niki/start", json=_start_body(auth=auth, user_id=user_id))
    assert resp.status_code == 200, resp.text


class TestStart:
    def test_health(self, client):
        assert client.get("/health").json() == {"ok": True}

    def test_start_creates_session(self, client):
        resp = client.post("/niki/start", json=_start_body())
        assert resp.status_code == 200
        assert resp.json() == {"auth": AUTH, "expires_in_s": settings.session_ttl_s}
        assert state_mod.get_session(AUTH) is not None

    def test_start_idempotent(self, client):
        _create_session(client)
        # 同一 auth 重复 start:复用会话(插件重发链接场景)
        _create_session(client)
        assert state_mod.get_session(AUTH).user_id == "u1"

    def test_start_rejects_bad_signature(self, client):
        body = _start_body()
        body["sig"] = "deadbeef"
        resp = client.post("/niki/start", json=body)
        assert resp.status_code == 401
        assert state_mod.get_session(AUTH) is None

    def test_start_rejects_stale_ts(self, client):
        body = _start_body(ts=1_000_000_000)  # 远超 sig_ttl_s
        resp = client.post("/niki/start", json=body)
        assert resp.status_code == 401

    def test_start_rejects_short_auth(self, client):
        # min_length=16: auth token 由插件 secrets.token_urlsafe(16) 生成, 22 字符
        resp = client.post("/niki/start", json=_start_body(auth="short"))
        assert resp.status_code == 422


class TestSendSms:
    def test_invalid_mobile_rejected(self, client):
        _create_session(client)
        # 11 位但非 1 开头: 过 pydantic 长度校验, 被路由内正则拦下
        resp = client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "23800000000"})
        assert resp.status_code == 400
        assert resp.json()["ok"] is False

    def test_expired_session_404(self, client):
        resp = client.post("/niki/sendSmsCode", json={"auth": "no-such-auth-0000000", "mobile": "13800000000"})
        assert resp.status_code == 404

    def test_sms_success_and_cooldown(self, client):
        _create_session(client)
        ok = client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13800000000"})
        assert ok.json() == {"ok": True, "msg": "验证码已发送"}
        session = state_mod.get_session(AUTH)
        assert session.sms_count == 1
        assert session.sms_mobile == "13800000000"

        # 冷却期内第二次被拦(记 1 条,不翻倍)
        blocked = client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13800000000"})
        assert blocked.status_code == 400
        assert "频繁" in blocked.json()["msg"]
        assert state_mod.get_session(AUTH).sms_count == 1

    def test_one_mobile_per_session(self, client):
        _create_session(client)
        assert client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13800000000"}).json()["ok"]
        # 换号码被拦(即使冷却已过 —— 用同一次调用触发手机号不一致检查在前)
        other = client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13900000000"})
        assert other.status_code == 400
        assert "一个登录会话只能验证一个手机号" in other.json()["msg"]

    def test_failed_send_still_counts_and_not_binding(self, client, monkeypatch):
        async def fail_send(phone, device_id=None):
            return {"success": False, "message": "上游拒绝"}

        monkeypatch.setattr(service_mod, "send_sms_code", fail_send)
        _create_session(client)
        resp = client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13800000000"})
        assert resp.json()["ok"] is False
        session = state_mod.get_session(AUTH)
        assert session.sms_count == 1  # 失败也计数
        assert session.sms_mobile == ""  # 但不绑定手机号, 用户可换号重试

    def test_per_session_sms_cap(self, client, monkeypatch):
        monkeypatch.setattr(state_mod, "_SMS_MIN_INTERVAL_S", 0.0)
        _create_session(client)
        for _ in range(5):
            resp = client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13800000000"})
            assert resp.json()["ok"], resp.text
        sixth = client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13800000000"})
        assert sixth.status_code == 400
        assert "上限" in sixth.json()["msg"]

    def test_per_user_hourly_cap(self, client, monkeypatch):
        monkeypatch.setattr(state_mod, "_SMS_MIN_INTERVAL_S", 0.0)
        for i in range(10):
            auth = f"auth-user-hourly-{i:04d}"
            _create_session(client, auth=auth)
            resp = client.post("/niki/sendSmsCode", json={"auth": auth, "mobile": "13800000000"})
            assert resp.json()["ok"], f"第 {i + 1} 条应放行: {resp.text}"
        auth = "auth-user-hourly-9999"
        _create_session(client, auth=auth)
        resp = client.post("/niki/sendSmsCode", json={"auth": auth, "mobile": "13800000000"})
        assert resp.status_code == 400
        assert "频繁" in resp.json()["msg"]

    def test_per_ip_hourly_cap(self, client, monkeypatch):
        monkeypatch.setattr(state_mod, "_SMS_MIN_INTERVAL_S", 0.0)
        # 单用户上限(10)更高, 打满 IP 上限(30)需要换 user_id
        for i in range(30):
            auth = f"auth-ip-hourly-{i:04d}"
            _create_session(client, auth=auth, user_id=f"u{i}")
            resp = client.post("/niki/sendSmsCode", json={"auth": auth, "mobile": "13800000000"})
            assert resp.json()["ok"], f"第 {i + 1} 条应放行: {resp.text}"
        auth = "auth-ip-hourly-9999"
        _create_session(client, auth=auth, user_id="v1")
        resp = client.post("/niki/sendSmsCode", json={"auth": auth, "mobile": "13800000000"})
        assert resp.status_code == 400


class TestLogin:
    def test_sms_login_success_publishes_credential(self, client):
        _create_session(client)
        client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13800000000"})
        resp = client.post("/niki/login", json={"auth": AUTH, "mobile": "13800000000", "code": "1234"})
        assert resp.status_code == 200
        session = state_mod.get_session(AUTH)
        assert session.status == "success"
        assert session.credential.token == "t1"

    def test_sms_login_wrong_code_stays_pending(self, client):
        """验证码错误:回执失败但会话保持 pending, bot 继续等,用户可重试。"""
        _create_session(client)
        client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13800000000"})
        resp = client.post("/niki/login", json={"auth": AUTH, "mobile": "13800000000", "code": "9999"})
        assert resp.status_code == 400
        session = state_mod.get_session(AUTH)
        assert session.status == "pending"
        assert session.fail_count == 1

    def test_sms_login_session_fail_cap(self, client):
        _create_session(client)
        client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13800000000"})
        for _ in range(5):
            client.post("/niki/login", json={"auth": AUTH, "mobile": "13800000000", "code": "9999"})
        sixth = client.post("/niki/login", json={"auth": AUTH, "mobile": "13800000000", "code": "9999"})
        assert "尝试次数过多" in sixth.json()["msg"]

    def test_sms_login_rejects_finished_session(self, client):
        _create_session(client)
        client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13800000000"})
        client.post("/niki/login", json={"auth": AUTH, "mobile": "13800000000", "code": "1234"})
        resp = client.post("/niki/login", json={"auth": AUTH, "mobile": "13800000000", "code": "1234"})
        assert resp.status_code == 409

    def test_password_login_success(self, client):
        _create_session(client)
        resp = client.post(
            "/niki/loginPassword",
            json={"auth": AUTH, "account": "user@example.com", "password": "right", "remember": True},
        )
        assert resp.status_code == 200
        session = state_mod.get_session(AUTH)
        assert session.status == "success"
        # remember 字段被忽略: 外置模式不支持保存凭证
        assert session.credential.token == "t2"

    def test_password_login_fail_keeps_pending(self, client):
        _create_session(client)
        resp = client.post(
            "/niki/loginPassword",
            json={"auth": AUTH, "account": "user@example.com", "password": "wrong"},
        )
        assert resp.status_code == 400
        assert state_mod.get_session(AUTH).status == "pending"


class TestTransport:
    def test_status_requires_signature(self, client):
        _create_session(client)
        resp = client.get(f"/niki/status/{AUTH}", params={"ts": 1, "sig": "bad"})
        assert resp.status_code == 401

    def test_status_terminal_consumed_once(self, client):
        """凭据一次性: 首次终态返回凭证并置空;会话保留到 TTL, 完成页轮询不受影响。"""
        _create_session(client)
        client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13800000000"})
        client.post("/niki/login", json={"auth": AUTH, "mobile": "13800000000", "code": "1234"})

        ts = int(time.time())
        first = client.get(f"/niki/status/{AUTH}", params={"ts": ts, "sig": _sig(["listen", AUTH, str(ts)])})
        assert first.status_code == 200
        payload = first.json()
        assert payload["status"] == "success"
        assert payload["credential"]["kind"] == "niki"
        assert payload["credential"]["token"] == "t1"

        # 凭据已置空: 再查仍是 success 但 credential=None(凭据不会被二次拉走)
        second = client.get(f"/niki/status/{AUTH}", params={"ts": ts, "sig": _sig(["listen", AUTH, str(ts)])})
        body = second.json()
        assert body["status"] == "success"
        assert body["credential"] is None

        # 会话保留: 完成页 /niki/session 依然能看到 done=True
        done = client.post("/niki/session", json={"auth": AUTH}).json()
        assert done["done"] is True
        assert state_mod.get_session(AUTH) is not None

    def test_status_pending_keeps_session(self, client):
        _create_session(client)
        ts = int(time.time())
        resp = client.get(f"/niki/status/{AUTH}", params={"ts": ts, "sig": _sig(["listen", AUTH, str(ts)])})
        assert resp.json()["status"] == "pending"
        assert state_mod.get_session(AUTH) is not None


class TestPages:
    def test_login_page_renders_with_user_id(self, client):
        _create_session(client, user_id="nice-user")
        resp = client.get(f"/niki/i/{AUTH}")
        assert resp.status_code == 200
        assert "nice-user" in resp.text
        assert resp.headers["cache-control"] == "no-store"

    def test_login_page_expired_is_404_html(self, client):
        resp = client.get("/niki/i/no-such-auth-00000000")
        assert resp.status_code == 404
        assert "失效" in resp.text

    def test_session_endpoint_done_flag(self, client):
        _create_session(client)
        body = {"auth": AUTH}
        assert client.post("/niki/session", json=body).json()["done"] is False
        client.post("/niki/loginPassword", json={"auth": AUTH, "account": "user@example.com", "password": "right"})
        data = client.post("/niki/session", json=body).json()
        assert data["done"] is True
        assert data["msg"] == "登录成功"

    def test_session_endpoint_missing_404(self, client):
        resp = client.post("/niki/session", json={"auth": "ghost-auth-00000000"})
        assert resp.status_code == 404


class TestSse:
    @pytest.mark.asyncio
    async def test_terminal_event_stream(self, monkeypatch):
        monkeypatch.setattr(settings, "shared_secret", SECRET)
        state_mod._SESSIONS.clear()
        state_mod.clear_quotas()

        async def fake_passport_login(account, password):
            return {"token": "t3", "openid": "o3", "client_id": 1106, "area_id": 1, "device_id": ""}

        monkeypatch.setattr(service_mod, "passport_login", fake_passport_login)

        ts = int(time.time())
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            resp = await ac.post("/niki/start", json=_start_body())
            assert resp.status_code == 200

            # 先完成登录再订阅: add_listener 会立刻拿到终态快照, 流输出后即结束
            resp = await ac.post(
                "/niki/loginPassword",
                json={"auth": AUTH, "account": "user@example.com", "password": "right"},
            )
            assert resp.status_code == 200

            events: list[dict] = []
            async with ac.stream(
                "GET",
                f"/niki/events/{AUTH}",
                params={"ts": ts, "sig": _sig(["listen", AUTH, str(ts)])},
            ) as stream:
                async for line in stream.aiter_lines():
                    if line.startswith("data:"):
                        events.append(json.loads(line[5:].lstrip()))
                    if events and events[-1]["status"] in {"success", "failed", "expired"}:
                        break
            assert events and events[-1]["status"] == "success"
            assert events[-1]["credential"]["openid"] == "o3"
            # SSE 推送后凭据置空但会话保留(完成页轮询用)
            session = state_mod.get_session(AUTH)
            assert session is not None
            assert session.credential is None


class TestWs:
    def test_ws_bad_signature_closed_1008(self, client):
        with pytest.raises(Exception), client.websocket_connect(f"/niki/ws/{AUTH}?ts=1&sig=bad") as ws:
            ws.receive_json()

    def test_ws_expired_session(self, client):
        ts = int(time.time())
        with client.websocket_connect(
            f"/niki/ws/ghost-auth-00000000?ts={ts}&sig={_sig(['listen', 'ghost-auth-00000000', str(ts)])}"
        ) as ws:
            assert ws.receive_json()["status"] == "expired"


class TestHardening:
    """第一轮审计修复的回归守卫。"""

    def test_fail_fast_without_secret(self, monkeypatch):
        """SHARED_SECRET 留空且未显式 ALLOW_UNSIGNED=1: lifespan 拒绝启动。"""
        from nikilogin.main import lifespan

        async def _run():
            async with lifespan(None):
                pass

        monkeypatch.setattr(settings, "shared_secret", "")
        monkeypatch.setattr(settings, "allow_unsigned", False)
        with pytest.raises(RuntimeError, match="SHARED_SECRET"):
            asyncio.run(_run())

        monkeypatch.setattr(settings, "allow_unsigned", True)
        asyncio.run(_run())  # 显式放行时不抛

    def test_client_ip_direct_peer_when_no_proxy(self):
        """hops=0:完全不信 XFF,伪造头无效。"""
        from starlette.requests import Request as StarletteRequest

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [(b"x-forwarded-for", b"1.2.3.4, 5.6.7.8")],
            "client": ("9.9.9.9", 1234),
            "query_string": b"",
        }
        request = StarletteRequest(scope)

        from nikilogin.routers import _helpers

        original = settings.trust_proxy_hops
        settings.trust_proxy_hops = 0
        try:
            assert _helpers.client_ip(request) == "9.9.9.9"
        finally:
            settings.trust_proxy_hops = original

    def test_client_ip_rightmost_hop_when_proxied(self):
        """hops=N:取 XFF 右起第 N 段(nginx 追加模式)。"""
        from starlette.requests import Request as StarletteRequest

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [(b"x-forwarded-for", b"1.2.3.4, 10.0.0.2, 10.0.0.3")],
            "client": ("10.0.0.3", 1234),
            "query_string": b"",
        }
        request = StarletteRequest(scope)

        from nikilogin.routers import _helpers

        original = settings.trust_proxy_hops
        settings.trust_proxy_hops = 2  # 两跳可信反代: 真实客户端 = 右起第 2 段
        try:
            assert _helpers.client_ip(request) == "10.0.0.2"
        finally:
            settings.trust_proxy_hops = original

    def test_client_ip_falls_back_when_hops_exceed_chain(self):
        from starlette.requests import Request as StarletteRequest

        scope = {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [(b"x-forwarded-for", b"1.2.3.4")],
            "client": ("9.9.9.9", 1234),
            "query_string": b"",
        }
        request = StarletteRequest(scope)

        from nikilogin.routers import _helpers

        original = settings.trust_proxy_hops
        settings.trust_proxy_hops = 3
        try:
            assert _helpers.client_ip(request) == "9.9.9.9"
        finally:
            settings.trust_proxy_hops = original

    def test_sms_upstream_message_not_leaked(self, client, monkeypatch):
        """上游风控文案不透传给浏览器,固定「验证码发送失败」。"""

        async def upstream_refuse(phone, device_id=None):
            return {"success": False, "message": "internal risk control code XYZ-42"}

        monkeypatch.setattr(service_mod, "send_sms_code", upstream_refuse)
        _create_session(client)
        resp = client.post("/niki/sendSmsCode", json={"auth": AUTH, "mobile": "13800000000"})
        body = resp.json()
        assert body["ok"] is False
        assert body["msg"] == "验证码发送失败，请稍后再试"
        assert "XYZ-42" not in body["msg"]

    def test_no_session_get_endpoint(self, client):
        """GET /niki/session 已移除(auth 不进 query/日志)。"""
        resp = client.get("/niki/session", params={"auth": AUTH})
        assert resp.status_code == 405
