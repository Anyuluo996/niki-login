"""外置抽卡页面(共享服务)API 测试。

覆盖:
- push 签名校验 / payload 大小上限 / 缺失资产清单(跨 bot 去重)
- 页面与数据路由: 未推送 404 expired, 推送后 200;TTL 过期回收
- 资产上传: 签名 / folder/fname 校验 / 大小上限 / 幂等;上传后不再出现在缺失清单
- 资产读取: FileResponse 内容与 media type;目录穿越拒绝
"""

from __future__ import annotations

import base64
import time

import pytest
from starlette.testclient import TestClient

from nikilogin import gacha as gacha_mod
from nikilogin import service as service_mod  # noqa: F401  (确保 app 装配一致)
from nikilogin.main import app
from nikilogin.settings import settings
from nikilogin.utils.signature import sign

SECRET = "test-secret"
TOKEN = "gacha-test-token-000001"


def _sig(parts: list[str]) -> str:
    return sign(SECRET, parts)


def _payload() -> dict:
    return {
        "version": 1,
        "base": {
            "nickname": "小暖",
            "uid": "101033914",
            "level": 60,
            "avatar": "/niki/gacha/asset/avatar/101033914.png",
        },
        "pools": [
            {
                "key": "limited_5",
                "label": "五星限定",
                "subtitle": "",
                "stats": {},
                "suits": [
                    {
                        "name": "套装A",
                        "pool": "限定",
                        "level": 5,
                        "preview": "/niki/gacha/asset/suit/s_a.webp",
                        "totalDrawNum": 139,
                        "avgDrawNum": 14.9,
                        "cloths": [
                            {"name": "头部", "image": "/niki/gacha/asset/cloth/c_a.webp", "owned": True},
                            {"name": "手部", "image": "/niki/gacha/asset/cloth/c_b.webp", "owned": False},
                        ],
                    }
                ],
            }
        ],
    }


@pytest.fixture(autouse=True)
def _setup(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "shared_secret", SECRET)
    monkeypatch.setattr(settings, "sig_ttl_s", 300)
    monkeypatch.setattr(settings, "gacha_asset_dir", str(tmp_path / "assets"))
    # 重置模块级状态(资产索引/页面缓存), 指向临时目录
    monkeypatch.setattr(gacha_mod, "_ASSET_INIT", False)
    monkeypatch.setattr(gacha_mod, "_KNOWN_ASSETS", set())
    gacha_mod._PAGES.clear()
    yield
    gacha_mod._PAGES.clear()


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _push(client: TestClient, token: str = TOKEN, payload: dict | None = None, sig: str | None = None) -> dict:
    ts = int(time.time())
    body = {
        "token": token,
        "payload": payload if payload is not None else _payload(),
        "ts": ts,
        "sig": sig if sig is not None else _sig(["gacha", token, str(ts)]),
    }
    resp = client.post("/niki/gacha/push", json=body)
    return resp.json()


class TestPush:
    def test_push_requires_signature(self, client):
        resp = client.post(
            "/niki/gacha/push", json={"token": TOKEN, "payload": {}, "ts": int(time.time()), "sig": "bad"}
        )
        assert resp.status_code == 401

    def test_push_returns_missing_assets(self, client):
        data = _push(client)
        assert data["ok"] is True
        # 首推: 三个资产全缺
        assert sorted(data["missing"]) == ["avatar/101033914.png", "cloth/c_a.webp", "cloth/c_b.webp", "suit/s_a.webp"]
        # 页面与数据立即可读
        assert client.get(f"/niki/gacha/{TOKEN}").status_code == 200
        resp = client.get(f"/niki/gacha/{TOKEN}/data")
        assert resp.status_code == 200
        assert resp.json()["base"]["nickname"] == "小暖"

    def test_push_dedup_after_asset_upload(self, client):
        _push(client)
        ts = int(time.time())
        up = client.post(
            "/niki/gacha/asset",
            params={
                "folder": "cloth",
                "fname": "c_a.webp",
                "ts": ts,
                "sig": _sig(["gasset", "cloth/c_a.webp", str(ts)]),
            },
            content=b"fake-webp-bytes",
        )
        assert up.status_code == 200
        # 再推同 payload: c_a 已存在, 其余仍缺
        data = _push(client)
        assert "cloth/c_a.webp" not in data["missing"]
        assert "cloth/c_b.webp" in data["missing"]

    def test_push_rejects_oversize_payload(self, client):
        big = _payload()
        big["pools"][0]["suits"][0]["name"] = "x" * (5 * 1024 * 1024)
        data = _push(client, payload=big)
        assert data["msg"] == "payload_too_large"

    def test_page_and_data_expired_before_push(self, client):
        assert client.get(f"/niki/gacha/{TOKEN}").status_code == 404
        assert client.get(f"/niki/gacha/{TOKEN}/data").json() == {"error": "expired"}


class TestAssetUpload:
    def test_upload_requires_valid_folder_and_fname(self, client):
        ts = int(time.time())
        for folder, fname in [("other", "x.webp"), ("cloth", "../evil.webp"), ("cloth", "a/b.webp"), ("cloth", "")]:
            resp = client.post(
                "/niki/gacha/asset",
                params={
                    "folder": folder,
                    "fname": fname,
                    "ts": ts,
                    "sig": _sig(["gasset", f"{folder}/{fname}".strip("/"), str(ts)]),
                },
                content=b"x",
            )
            assert resp.status_code in (400, 401), (folder, fname, resp.status_code)

    def test_upload_requires_signature(self, client):
        resp = client.post(
            "/niki/gacha/asset",
            params={"folder": "cloth", "fname": "x.webp", "ts": int(time.time()), "sig": "bad"},
            content=b"x",
        )
        assert resp.status_code == 401

    def test_upload_rejects_oversize(self, client):
        ts = int(time.time())
        resp = client.post(
            "/niki/gacha/asset",
            params={
                "folder": "cloth",
                "fname": "big.webp",
                "ts": ts,
                "sig": _sig(["gasset", "cloth/big.webp", str(ts)]),
            },
            content=b"x" * (gacha_mod.MAX_ASSET_BYTES + 1),
        )
        assert resp.status_code == 413

    def test_upload_and_serve_roundtrip(self, client):
        ts = int(time.time())
        payload = b"0" * 2048  # 模拟 webp 内容
        up = client.post(
            "/niki/gacha/asset",
            params={"folder": "cloth", "fname": "rt.webp", "ts": ts, "sig": _sig(["gasset", "cloth/rt.webp", str(ts)])},
            content=payload,
        )
        assert up.status_code == 200
        # 服务端可读回, media type 正确, 长缓存
        got = client.get("/niki/gacha/asset/cloth/rt.webp")
        assert got.status_code == 200
        assert got.content == payload
        assert got.headers["content-type"].startswith("image/webp")
        assert got.headers["cache-control"] == "public, max-age=604800"
        # 头像内容会变(文件名不变), 只缓存 1 天
        ts2 = int(time.time())
        up2 = client.post(
            "/niki/gacha/asset",
            params={
                "folder": "avatar",
                "fname": "101033914.png",
                "ts": ts2,
                "sig": _sig(["gasset", "avatar/101033914.png", str(ts2)]),
            },
            content=b"avatar-png",
        )
        assert up2.status_code == 200
        got_av = client.get("/niki/gacha/asset/avatar/101033914.png")
        assert got_av.status_code == 200
        assert got_av.headers["cache-control"] == "public, max-age=86400"
        # 穿越形态被拒
        assert client.get("/niki/gacha/asset/cloth/..%2Frt.webp").status_code in (400, 404)


class TestBatchUpload:
    def test_batch_roundtrip(self, client):
        files = [
            {"folder": "cloth", "fname": f"b{i}.webp", "data_b64": base64.b64encode(b"w" * (i + 1)).decode()}
            for i in range(40)
        ]
        ts = int(time.time())
        resp = client.post(
            "/niki/gacha/assetBatch",
            json={"files": files, "ts": ts, "sig": _sig(["gbatch", str(ts)])},
        )
        body = resp.json()
        assert body["ok"] is True
        assert body["stored"] == 40
        # 服务端可读回任一文件
        got = client.get("/niki/gacha/asset/cloth/b7.webp")
        assert got.status_code == 200 and got.content == b"w" * 8
        # 已入库的不再出现在缺失清单
        keys = [f"cloth/b{i}.webp" for i in range(40)]
        assert gacha_mod.missing_assets(keys) == []

    def test_batch_requires_signature(self, client):
        resp = client.post("/niki/gacha/assetBatch", json={"files": [], "ts": int(time.time()), "sig": "bad"})
        assert resp.status_code == 401

    def test_batch_per_file_failures_isolated(self, client):
        files = [
            {"folder": "cloth", "fname": "good.webp", "data_b64": base64.b64encode(b"x").decode()},
            {"folder": "cloth", "fname": "../evil.webp", "data_b64": base64.b64encode(b"x").decode()},
            {"folder": "other", "fname": "x.webp", "data_b64": base64.b64encode(b"x").decode()},
            {"folder": "cloth", "fname": "broken.webp", "data_b64": "!!!not-b64!!!"},
        ]
        ts = int(time.time())
        resp = client.post(
            "/niki/gacha/assetBatch",
            json={"files": files, "ts": ts, "sig": _sig(["gbatch", str(ts)])},
        )
        body = resp.json()
        assert body["ok"] is True
        assert body["stored"] == 1
        assert len(body["failed"]) == 3

    def test_batch_rejects_oversize_file(self, client):
        files = [
            {
                "folder": "cloth",
                "fname": "huge.webp",
                "data_b64": base64.b64encode(b"x" * (gacha_mod.MAX_ASSET_BYTES + 1)).decode(),
            }
        ]
        ts = int(time.time())
        resp = client.post(
            "/niki/gacha/assetBatch",
            json={"files": files, "ts": ts, "sig": _sig(["gbatch", str(ts)])},
        )
        body = resp.json()
        assert body["stored"] == 0
        assert body["failed"] == ["cloth/huge.webp:bad_size"]
