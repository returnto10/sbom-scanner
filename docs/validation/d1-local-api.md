# D1 本机 API、PostgreSQL 与迁移验收

日期：2026-12-13。基线 `b37101c`（C3 已提交，未推送）。本轮只在本机回环上运行，未上传任何数据到第三方服务以外的位置。

## 交付

| 文件 | 作用 |
|---|---|
| `compose.yaml` | `postgres:17-alpine`，端口绑 `127.0.0.1:5432`，命名卷 `pgdata`，带健康检查 |
| `migrations/0001_init.sql` | `scans`、`idempotency_keys` 与索引；`schema_migrations` 由代码维护，不放在迁移里 |
| `src/sbom_scanner/storage.py` | 版本化迁移（校验和、空库升级、重复执行为空操作）、不可变落库、幂等键、读取 |
| `src/sbom_scanner/api.py` | 本机 HTTP API：提交、查询、下载、健康检查；稳定错误码 |
| `tests/test_storage.py` / `tests/test_api.py` | 无库也能跑的单元测试 + 需要 `SBOM_TEST_DSN` 的数据库测试 |
| `tools/api_smoke.py` | 对运行中的服务跑一遍全部端点并留下证据 |
| `.env.example` | 数据库口令与 `SBOM_DSN` 示例 |

驱动作为可选 extra：`pip install -e ".[postgres]"`。不装时 CLI 照常工作，数据库相关测试自动跳过（本次无 DSN 跑出 `OK (skipped=10)`）。

## 端到端实测

环境：Windows 11 26H2、Python 3.13、Docker Desktop 4.102.0（WSL2）、`postgres:17-alpine`（digest `69bacad2…`）。
输入：`docs/validation/d1-demo-lock.json`，2 个公共 npm 包（express@4.17.1、lodash@4.17.20），请求里显式 `public: true`。

| 步骤 | 状态 | 耗时 | 结果 |
|---|---|---|---|
| `GET /healthz` | 200 | 89 ms | `{"database": true, "status": "ok"}` |
| `POST /v1/scans`（带 `Idempotency-Key`） | 201 | 3031 ms | 真实在线扫描：2 组件、6 条公告、6 affected、exit_code 1 |
| `GET /v1/scans/{id}` | 200 | 18 ms | 摘要与提交一致 |
| `GET /v1/scans/{id}/report` | 200 | 32 ms | JSON 载荷 4.8 KB |
| `GET /v1/scans/{id}/report?format=html` | 200 | 19 ms | 单文件 HTML 8.8 KB，`X-Content-Type-Options: nosniff` |
| 同键同体重发 | 200 | 33 ms | `idempotent_replay: true`，**未重新扫描**（3.0 s → 33 ms） |
| 同键异体重发 | 409 | 17 ms | `idempotency_conflict` |
| 非法文件名 `../x` | 400 | 2 ms | `invalid_name` |
| 内容不是 lockfile | 422 | 3 ms | `invalid_json: lockfile` |
| 未知 id | 404 | 19 ms | `scan_not_found` |
| `DELETE /v1/scans` | 405 | 18 ms | `method_not_allowed`，`Allow: POST` |

原始记录：`d1-api-smoke.json`；下载产物：`d1-report.json`、`d1-report.html`。

落库核对（`scans` 表）：

```
status=complete  exit_code=1  affected=6  payload=2222 bytes  html=存有一份  created_at=2026-12-12T18:51:21Z
idempotency_keys: 1 行（d1-demo-key-1 -> d0787be0…）
```

即：11 个请求只产生 **1 行**扫描、1 行幂等键。

> 2026-12-13 补注：为跑 D2 的队列证据，本机 `jobs`/`scans` 表被清空重来过；上表的落库数字来自当时的运行记录（`d1-api-smoke.json` 原样保留）。扫描 id 覆盖输入+配置+证据+判定，证据目录换了（`data/d1-store` → `data/d2-store`），即便输入相同也不会再得到同一个 id。

## 失败与恢复

停掉数据库容器后同一个 GET：

```
db-down 503 {'code': 'database_unavailable', 'message': 'storage is not available'}
```

重启容器（healthy 8 s 后）再取同一个 id：

```
recovered 200 d0787be03fe0 complete 6
```

服务不重启、连接不复用旧句柄，扫描结果与故障前完全一致。

## 空库升级

在**独立的新库** `sbom_empty` 上验证，不触碰已有数据：

```
first  : ['0001']
second : []
tables : ['idempotency_keys', 'scans', 'schema_migrations']
scans  : 0
```

校验和的意义：迁移文件被改动后再次运行会被拒绝（`migration_checksum_mismatch`），已在 `test_checksum_drift_is_refused` 中覆盖——用临时目录复制迁移、改一个字节再跑。

## 测试与覆盖率

```
307 tests, OK               （带 SBOM_TEST_DSN，含 13 个数据库用例）
307 tests, OK (skipped=13)  （不带 DSN，CI 形态）
```

总覆盖率 96%（分支覆盖）；`storage.py` 95%、`api.py` 98%。未覆盖面只剩三类：`main()` 启动分支、`storage` 里迁移目录兜底路径，以及只在真实进程才走到的 `KeyboardInterrupt` 与 `__main__` 守卫。

过程中被测试抓出来的两个真实问题：

- **早拒绝时的连接复用**：向 POST 端点发错方法（405）或超限（413）时，请求体没被读取就关闭连接，Windows 下会变成 RST 并丢掉响应，表现为随机失败（连跑三次才复现）。改为先读完再回应，只有读不完（超过上限）才关连接。
- **幂等键竞态 409**：`storage.save` 里 `UniqueViolation` 转 `idempotency_conflict` 之后还要继续回滚事务，原先漏掉这条路径的端到端验证，现补 `test_a_key_claimed_by_a_racing_request_is_a_409`。

另外记录了非法 id 的实测结果（`id` 是 `text` + 64 位十六进制校验，非法值本来就取不到行，`storage.get` 里加了短路以免白跑一次查询）：

```
/v1/scans/not-a-uuid                404  scan_not_found
/v1/scans/..%2F..%2Fetc%2Fpasswd    404  scan_not_found
/v1/scans/000000000000              404  scan_not_found
/v1/scans/not-a-uuid/report         404  report_not_found
```

## 契约（稳定，后续不轻易改）

| 端点 | 方法 | 成功 | 主要错误 |
|---|---|---|---|
| `/healthz` | GET | 200 / 503 | 405 |
| `/v1/scans` | POST | 201 新建 / 200 重放 | 400、409、411、413、422、503 |
| `/v1/scans/{id}` | GET | 200 | 404、503 |
| `/v1/scans/{id}/report?format=json\|html` | GET | 200 | 400、404、503 |

错误体统一为 `{"error": {"code": "...", "message": "..."}}`，`code` 是机器可读的稳定值，`message` 只做说明。

## 已知边界

- **同步扫描**：提交会阻塞到扫描结束（本次 3 s；大 lockfile 会更久）。D2 引入 worker 与租约后才做排队，现在不发 202。
- **不写文件历史**：API 结果只在 PostgreSQL；CLI 的 `data/history` 与 `--baseline` 仍走文件。两边尚未互相读取，属于 D2/D3 的接线工作。
- **HTML 是快照**：提交时渲染并入库存一份，模板升级不会回填旧报告；重新导出需要重扫。
- **无鉴权**：假设本机单用户、只监听回环。任何对外暴露都需要先加认证，这不是当前范围。
- **请求体上限 8 MiB**，且拒绝时连接会被关闭（未读的字节不能留给下一个请求）。
- **`created_at` 存 UTC**，对外以 `Z` 结尾的 ISO 8601 返回；本地时区只在展示层处理。
- **数据库不是备份**：`pgdata` 是命名卷，`docker compose down -v` 会连数据一起删掉。

## 复现

```powershell
docker compose up -d
.\.venv\Scripts\python.exe -m sbom_scanner.api --port 8765
# 另开一个终端
.\.venv\Scripts\python.exe tools\api_smoke.py --base http://127.0.0.1:8765 `
  --lockfile docs\validation\d1-demo-lock.json --out docs\validation\d1-api-smoke.json
```

测试：

```powershell
$env:SBOM_TEST_DSN = 'postgresql://sbom:sbom_local_only@127.0.0.1:5432/sbom'
.\.venv\Scripts\python.exe -m coverage run --branch -m unittest discover -s tests
```

2026-12-14 复核新增重复 Content-Length 拒绝、声明过大且未发请求体时立即返回 413、连接复用时重置读取状态。Windows 拒绝超大输入时先发送响应再有限清理，避免直接关闭导致客户端收到连接复位。D3 已接通库历史。
