# niki-login

NIKIUID 外置登录服务。代理无限暖暖(passport)短信 / 账号密码登录,把游戏票据回传给 bot 端的 NIKIUID 插件,让 gsuid_core 无需对外暴露端口。

与同类外置登录服务(nte-login 模式)同一套传输协议(start / status / events / ws + HMAC 签名),凭证格式为 `{kind: "niki", token, openid, client_id, area_id, device_id}`。抽卡页面同样支持外置:bot 把页面 payload 与图标资产推到本服务,多 bot 共享、链接无实例前缀。

## 启动

```sh
uv sync && uv run start          # 本地
docker compose up -d --build     # docker compose(推荐,自动读 .env)
docker build -t niki-login . && docker run -d -p 7862:7862 niki-login   # 纯 docker
```

默认监听 `0.0.0.0:7862`,裸跑即可。

## 配置(环境变量 / `.env`)

```sh
cp .env.example .env             # 拷一份再按需改
```

| 变量               | 默认   | 说明                                                        |
| ------------------ | ------ | ----------------------------------------------------------- |
| `PORT`             | `7862` |                                                             |
| `SHARED_SECRET`    | 空     | HMAC 签名密钥,与 NIKIUID `NikiLoginSecret` 一致。**留空服务拒绝启动**(任何人可伪造 start 刷短信);临时调试设 `ALLOW_UNSIGNED=1` 可绕过 |
| `SESSION_TTL_S`    | `600`  | 会话存活秒数,与 NIKIUID `NikiLoginTTL` 同数量级(插件默认已对齐 600) |
| `SIG_TTL_S`        | `300`  | HMAC 时间戳容差(防重放窗口)                                  |
| `TRUST_PROXY_HOPS` | `0`    | 信任的反代跳数:0=取连接对端 IP;挂了 N 层追加 XFF 的反代设为 N,否则 IP 频控可被伪造头绕过 |
| `LOG_LEVEL`        | `INFO` |                                                             |

## NIKIUID 后台

| 字段                | 值                                                |
| ------------------- | ------------------------------------------------- |
| `NikiLoginTransport` | `http_poll` / `sse` / `ws`(三选一,`local` 为进程内嵌模式) |
| `NikiLoginUrl`       | 本服务对外地址,如 `https://niki-login.example.com` |
| `NikiLoginSecret`    | 同 `SHARED_SECRET`,留空则不签名(不推荐)          |

## 防滥用

服务在公网上,内置与插件本地一致的频控:

- 同一会话:60s 短信冷却、5 条上限、只认一个手机号、5 次登录失败上限
- 同一聊天用户(每小时):10 条短信、20 次登录失败
- 同一来源 IP(每小时):30 条短信(无签名部署时的最后防线)

## 与 NIKIUID 的行为差异

- 外置模式下登录页**不提供"记住密码"**:密码不回传 bot,插件无法入库供自动登录。需要自动登录请私聊机器人用 `niki登录 账号,密码`(该链路不经本服务)。
- 完成页只展示"验证通过";奇想手账数据刷新在 bot 侧进行,进度以聊天窗口 bot 通知为准。

## 反向代理

服务只占 `/niki/*`、`/health` 两个前缀,整域名反代或按路径分流均可;建议反代透传 `X-Forwarded-For`(追加模式)并把服务端 `TRUST_PROXY_HOPS` 设为可信层数。
