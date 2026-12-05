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
                        "ownedClothCount": 1,
                        "clothTotal": 2,
                        "evolutionCount": 1,
                        "evolutionTotal": 3,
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
    # 重置模块级状态(资产索引/页面缓存/明细缓存), 指向临时目录
    monkeypatch.setattr(gacha_mod, "_ASSET_INIT", False)
    monkeypatch.setattr(gacha_mod, "_KNOWN_ASSETS", set())
    gacha_mod._PAGES.clear()
    gacha_mod._DETAILS.clear()
    yield
    gacha_mod._PAGES.clear()
    gacha_mod._DETAILS.clear()


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def _push(
    client: TestClient,
    token: str = TOKEN,
    payload: dict | None = None,
    sig: str | None = None,
    assets: dict | None = None,
    avatar_b64: str = "",
    details: dict | None = None,
) -> dict:
    ts = int(time.time())
    body = {
        "token": token,
        "payload": payload if payload is not None else _payload(),
        "assets": assets or {},
        "avatar_b64": avatar_b64,
        "details": details or {},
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


class TestIconAssets:
    def test_icon_served_from_image_static(self, client):
        got = client.get("/niki/gacha/asset/icon/星冕.webp")
        assert got.status_code == 200
        assert got.headers["content-type"].startswith("image/webp")
        assert got.headers["cache-control"] == "public, max-age=604800"

    def test_icon_rejects_bad_name_and_missing(self, client):
        assert client.get("/niki/gacha/asset/icon/nope.webp").status_code == 404
        assert client.get("/niki/gacha/asset/icon/x.gif").status_code == 400
        assert client.get("/niki/gacha/asset/icon/..%2Fx.webp").status_code in (400, 404)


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


class TestPullModel:
    """资产清单自拉取: 缺失且有源 URL 的项由服务端后台拉取, bot 不再传文件。"""

    def _payload_with_manifest(self):
        payload = _payload()
        assets = {
            "avatar/101033914.png": "https://webstatic.papegames.com/avatar/101033914.png",
            "cloth/c_a.webp": "https://webstatic.papegames.com/c_a.png",
            "cloth/c_b.webp": "https://webstatic.papegames.com/c_b.png",
            "suit/s_a.webp": "https://webstatic.papegames.com/s_a.png",
        }
        return payload, assets

    def test_push_queues_missing_for_pull(self, client, monkeypatch):
        queued_items: list[list[tuple[str, str]]] = []

        async def fake_download(items, store_fn):
            queued_items.append(list(items))
            return len(items)

        from nikilogin import gacha_pull

        monkeypatch.setattr(gacha_pull, "download_assets", fake_download)
        payload, assets = self._payload_with_manifest()
        body = _push(client, payload=payload, assets=assets)
        assert body["ok"] is True
        assert body["pull_queued"] == 4  # 全部缺失且都有源 URL
        assert body["missing"] == []
        # 清单外的键不在拉取队列
        assert all(k in assets for batch in queued_items for k, _ in batch)

    def test_push_avatar_bytes_written(self, client):
        payload, assets = self._payload_with_manifest()
        ts = int(time.time())
        resp = client.post(
            "/niki/gacha/push",
            json={
                "token": TOKEN,
                "payload": payload,
                "assets": assets,
                "avatar_b64": base64.b64encode(b"avatar-bin").decode(),
                "ts": ts,
                "sig": _sig(["gacha", TOKEN, str(ts)]),
            },
        )
        assert resp.json()["ok"] is True
        got = client.get("/niki/gacha/asset/avatar/101033914.png")
        assert got.status_code == 200
        assert got.content == b"avatar-bin"

    def test_non_allowlisted_source_not_queued(self, client, monkeypatch):
        from nikilogin import gacha_pull

        async def fake_download(items, store_fn):
            raise AssertionError("白名单外不应触发拉取")

        monkeypatch.setattr(gacha_pull, "download_assets", fake_download)
        payload, assets = self._payload_with_manifest()
        assets["cloth/c_a.webp"] = "https://evil.example.com/c_a.png"
        body = _push(client, payload=payload, assets=assets)
        assert body["ok"] is True
        # 白名单外的键回给插件(leftover), 不入拉取队列
        assert "cloth/c_a.webp" in body["missing"]
        assert body["pull_queued"] == 3


class TestSuitDetails:
    """未抽取套装明细: push 随带存储, /suit/{id} 惰性下发, 图标 key 计入缺失清单。"""

    def test_push_stores_details_and_missing_includes_them(self, client):
        payload = _payload()
        payload["pools"][0]["suits"][0]["cloths"] = []
        details = {"1": [{"name": "头部", "image": "/niki/gacha/asset/cloth/c_a.webp", "owned": False}]}
        body = _push(client, payload=payload, details=details)
        assert body["ok"] is True
        # payload cloths 已空, c_a.webp 的 key 仍因明细被列入缺失清单
        assert "cloth/c_a.webp" in body["missing"]
        got = client.get(f"/niki/gacha/{TOKEN}/suit/1")
        assert got.status_code == 200
        assert got.json()["cloths"][0]["name"] == "头部"

    def test_suit_route_not_found_cases(self, client):
        _push(client)
        assert client.get(f"/niki/gacha/{TOKEN}/suit/999").status_code == 404
        assert client.get(f"/niki/gacha/{TOKEN}/suit/abc").status_code == 404
        assert client.get("/niki/gacha/nosuchtoken000000/suit/1").status_code == 404

    def test_data_gzip_negotiation(self, client):
        payload = _payload()
        suit = payload["pools"][0]["suits"][0]
        suit["cloths"] = [
            {"name": f"件{i}", "image": f"/niki/gacha/asset/cloth/big_{i}.webp", "owned": True} for i in range(60)
        ]
        _push(client, payload=payload)
        plain = client.get(f"/niki/gacha/{TOKEN}/data", headers={"accept-encoding": "identity"})
        assert plain.headers.get("content-encoding") is None
        gz = client.get(f"/niki/gacha/{TOKEN}/data", headers={"accept-encoding": "gzip"})
        assert gz.headers.get("content-encoding") == "gzip"
        assert gz.headers.get("vary") == "Accept-Encoding"


def test_fname_max_side():
    from nikilogin.gacha_pull import fname_max_side

    assert fname_max_side("c_1_w128.webp") == 128
    assert fname_max_side("s_1_w192.webp") == 192
    assert fname_max_side("c_1.webp") == 256
    assert fname_max_side("c_1_w9999.webp") == 512
    assert fname_max_side("c_1_w0.webp") == 32
    assert fname_max_side("c_201_0.webp") == 256


def test_store_asset_concurrent_no_set_race():
    """并发 store_asset 曾因遍历 _KNOWN_ASSETS 统计撞上并发 add 而炸整批拉取, 此为防回归。"""
    from concurrent.futures import ThreadPoolExecutor

    errors: list[Exception] = []

    def store(i: int) -> bool:
        try:
            return gacha_mod.store_asset("cloth", f"race_{i}.webp", b"x")
        except Exception as e:  # noqa: BLE001
            errors.append(e)
            return False

    with ThreadPoolExecutor(max_workers=16) as pool:
        results = list(pool.map(store, range(400)))

    assert not errors, errors[:3]
    assert all(results)
    assert gacha_mod._FOLDER_COUNTS["cloth"] >= 400


def test_page_html_includes_evolution_display(client):
    _push(client)
    resp = client.get(f"/niki/gacha/{TOKEN}")
    assert resp.status_code == 200
    html = resp.text
    assert "sanitizeEvo" in html
    assert "进化" in html
    assert "evoStr" in html


def test_page_html_share_engine_safety_contract(client):
    _push(client)
    resp = client.get(f"/niki/gacha/{TOKEN}")
    assert resp.status_code == 200
    html = resp.text
    # 隐私与零外链约束
    assert 'name="referrer" content="no-referrer"' in html
    assert "<script src=" not in html
    assert "html2canvas" not in html
    assert "__nikiShareStats" not in html
    # 关键健壮性守卫: 原生绘制 / DOM 图复用 / 资产同源化 / 跨域检查 / objectURL 释放 / 预览弹窗
    for marker in (
        "drawSharePage",
        "collectDomImages",
        "assetUrl",
        "isSameOriginUrl",
        "revokeShareUrls",
        "share-dialog",
    ):
        assert marker in html


