# DNS 值班解析系统（serve-stale 演练）

平台值班场景：内部服务的权威 DNS 失联时，解析器继续为已确认的地址提供解析，
但记录被删除（NXDOMAIN）后绝不把旧地址交给调用方。

## 组成

| 服务 | 模块 | 端口 | 说明 |
|---|---|---|---|
| `auth` | `app.auth_server` | UDP 5354 | 本地权威端，行为可由网页实时切换 |
| `resolver` | `app.resolver` | UDP 5353 | 缓存/serve-stale UDP 解析器 |
| `web` | `app.web` | HTTP 8000 | FastAPI 操作网页 |

三者通过共享卷上的 SQLite（WAL 模式）协作：`control` 表存权威端行为，
`cache` 表存解析器缓存（**绝对时间戳**），`query_log`/`auth_log` 表供网页展示，
`chain_event` 表存迟到应答等旁路证据。

## 单次查询关联编号（qid）

两侧日志原本没有关联标记，并发同名查询无法对应。现在：

- 解析器为**每一次真实 UDP 查询**分配编号（`q` + 12 位随机十六进制），
  与 DNS 事务 ID 无关，绝不复用；即使两个并发查询随机到同一事务 ID，
  也靠编号区分。
- 该编号放在回源查询的 additional 段（`_qid.<域名> TXT "qid=..."`），
  权威端把它连同实际收到的请求（名称/类型/DNS 事务 ID/来源地址）和实际
  发出的应答（RCODE/记录/延迟）写进 `auth_log`。
- 解析器在自己的答复 additional 段带回同一编号（`_qid`），同时用
  `_src` 说明 RCODE、来源与缓存/回源决策；调用方据此打开整条链路。
- 两侧均"两阶段"落库：收到即写 `received`，得出结论再写 `done`。
  任一侧缺失或停在 `received`，网页标为**证据不完整**，并明确说明
  "不能据此认定未发生"——缺失只代表没有证据。
- 回源超时后仍继续看守 `LATE_WATCH` 秒：迟到的权威端应答按编号记为
  `chain_event`（`late-answer-sent` / `late-answer-received`），
  **原答复结论与缓存保持不变**，页面单独展示迟到事件。

网页第 4 节按编号列出每条查询的解析器 RCODE、来源、回源决策、权威端证据与
完整性；点击编号查看两侧原始记录与迟到事件。第 2 节可一次发起多个并发
同名查询，各自编号互不相同。

| 决策（`decision`） | 含义 |
|---|---|
| `cache-fresh` | 新鲜缓存直接答复，不回源 |
| `upstream-fetch` | 回源并取回 A |
| `upstream-nxdomain` | 回源并确认 NXDOMAIN（同时清除旧 A） |
| `serve-stale` | 回源超时/应答不可用，沿用过期旧 A |
| `servfail` | 回源失败且无可用缓存 |
| `refused` / `nodata` | 名称越界 / 非 A 查询 |

## 运行

```bash
docker compose up --build
# 网页:  http://localhost:8000
# 查询:  dig @127.0.0.1 -p 5353 service.example A
```

无 Docker 的本地运行（等价三进程）：

```bash
pip install -r requirements.txt
DB_PATH=/tmp/dns/app.db AUTH_PORT=15354 python -m app.auth_server &
DB_PATH=/tmp/dns/app.db RESOLVER_PORT=15353 AUTH_PORT=15354 python -m app.resolver &
DB_PATH=/tmp/dns/app.db RESOLVER_PORT=15353 WEB_PORT=8000 python -m app.web &
```

自测（自动拉起三进程，跑全部关键交错，约 110 秒）：

```bash
python tests/selftest.py
```

## 语义（默认值，可用环境变量调整）

- 成功答复 TTL = **5 秒**（`FRESH_TTL`），缓存命中时 TTL 倒数。
- 过期后重新回源；上游超时（`UPSTREAM_TIMEOUT`=2s）时旧 A 最多沿用 **20 秒**
  （`STALE_WINDOW`），应答 TTL 为剩余可用时长；超过即 **SERVFAIL**。
- **NXDOMAIN 只作 5 秒新鲜缓存，绝不作过期备用**：过期+上游超时 → SERVFAIL。
- 解析器确认 NXDOMAIN 时**立即持久清除旧 A**：此后任何答复都不再含旧 A。
- 每次回源用**独立 socket + 随机事务 ID + 问题匹配 + 编号匹配**，超时后迟到的
  旧答复既不会被后续查询读到，也不会被错配；即使并发查询复用同一事务 ID，
  编号不匹配即拒收，因此无法复活旧记录。
- 超时后的迟到应答只作为旁路事件记录（`chain_event`），不改变已发出的结论。
- 缓存期限以绝对 epoch 存于 SQLite，**重启不延长旧 A 的有效期**
  （窗口继续倒数，不会重新计时）。

网页可切换权威端行为：`a`（可改 IP）/ `nxdomain` / `delay`（延迟应答，默认 3s，
大于上游超时，用于演练迟到应答）/ `timeout`（不应答，模拟权威端失联）。
网页"发起查询"经解析器发真实 DNS 查询，展示实际答复（rcode、应答、TTL）、
编号与来源（`upstream` / `cache-fresh` / `cache-stale` / `none`，由解析器在
additional 段 TXT `_src.<域名>` 中带回），并展示双方日志与按编号的完整链路。

新增环境变量：`LATE_WATCH`（默认 30s，超时后继续看守迟到应答的时长）、
`UPSTREAM_FIXED_ID`（演练/测试用，强制回源事务 ID 固定，以验证编号匹配在
事务 ID 冲突时仍能区分并发查询）。旧共享卷无需重建：`init_db()` 会就地补列。

固定域名默认 `service.example`（`FIXED_DOMAIN` 可改）。解析器只服务该域名，
其余名称 REFUSED，非 A 查询返回 NODATA。

## 文件

```
app/common.py       配置 + SQLite 状态面
app/auth_server.py  可控权威端（dnslib 编解码，线程并发）
app/resolver.py     缓存/serve-stale 解析器
app/web.py          FastAPI 操作网页
tests/selftest.py   端到端自测（A–I 九组场景）
Dockerfile / docker-compose.yml / requirements.txt
```
