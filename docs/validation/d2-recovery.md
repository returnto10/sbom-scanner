# D2 worker、租约与故障注入验收

日期：2026-12-13。基线 `dda77e6`（D1 已提交，未推送）。本机回环，未上传任何数据到第三方服务。

## 交付

| 文件 | 作用 |
|---|---|
| `migrations/0002_jobs.sql` | `jobs` 表：状态机、租约、令牌、重试计数、取消标志、幂等键；来源二选一（请求体或 Git 仓库） |
| `src/sbom_scanner/jobs.py` | 队列：`SKIP LOCKED` 领取、心跳、**令牌栅栏**写回、重试/终止、取消、清扫 |
| `src/sbom_scanner/worker.py` | 循环：领取 → 心跳线程 → 限时执行 → 栅栏写回；`--once`/`--migrate`/`--lease` |
| `src/sbom_scanner/collector/git.py` | Git 取件：URL 白名单、令牌走环境变量、认证/缺失/超时分类 |
| `src/sbom_scanner/api.py` | `POST /v1/jobs`（202）、`GET /v1/jobs/{id}`、`POST /v1/jobs/{id}/cancel` |
| `src/sbom_scanner/storage.py` | `transaction()` 与 `insert_scan(conn, …)`：让“验令牌 + 插扫描 + 记完成”落在同一事务里 |
| `tests/test_recovery.py` | 租约/令牌/重试/取消/Git 认证，含真库与真进程 |
| `tools/job_smoke.py` | 端到端冒烟，其中**真的杀掉一个 worker** |
| `pyproject.toml` | 入口 `sbom-scanner-worker` |

## 三个语义决定

**1. 领取用 `FOR UPDATE SKIP LOCKED`。** 候选子查询里就带 `skip locked`，两个 worker 同时领取时会各拿一行，而不是一个阻塞在另一个已锁的行上。租约到期的 `running` 行也进入候选，因此“崩溃的 worker”不需要额外的清扫器。

**2. 令牌是栅栏，不是装饰。** 每次领取 `lease_token + 1`；worker 的每一次写（心跳、完成、失败、取消）都必须匹配 `(id, lease_token, state='running')`。租约过期后若被别的 worker 接管，旧 worker 的 UPDATE 匹配 0 行，它只能丢弃结果。

**3. 存活由令牌判断，不由时钟判断。** 租约过期但没人接管，任务仍属于原 worker——短暂停顿不该让一次已跑完的扫描白费。只有“被接管”才真正失去。这条被 `test_the_heartbeat_follows_the_token_not_the_clock` 固定住。

## 端到端实测（`d2-recovery-smoke.json`）

真实 OSV，`docs/validation/d1-demo-lock.json`（express@4.17.1、lodash@4.17.20），租约 5 s。

| 步骤 | 结果 |
|---|---|
| `POST /v1/jobs` | **202**，257 ms，`Location: /v1/jobs/7d9dd3da…` |
| 第一个 worker 领取 | `running`，attempt 1，pid 20288 |
| **在扫描途中 kill 该进程** | 任务仍 `running`，`attempts=1`，**`scan_id=null`**（没留下半成品） |
| 租约到期后第二个 worker | 领取并完成：`succeeded`，**attempt 2**，scan `ab345e68…` |
| 读该结果 | `GET /v1/scans/ab345e68…` → 200，affected 6，exit_code 1，34.8 ms |
| 取消排队中的任务 | `POST …/cancel` → 202 `cancelled`；随后 worker 跑空，任务仍 `cancelled` |
| 1 s 预算的扫描 | 第 1 次：`queued` + `scan_timeout`；退避后第 2 次：`failed` + `scan_timeout` |
| 两个 worker 两个任务 | 都 `succeeded`，两个不同的 scan id，各自一次 |
| `repo` 来源任务 | `source=repo`，克隆本地仓库后 `succeeded` |

数据库侧核对（本次增量，不含历史）：

```
jobs_this_run=6   succeeded=4  failed=1  cancelled=1
scans_this_run=4  jobs_with_scan=4
```

6 个任务产生 4 条扫描：被取消的任务与两次超时的任务都没有落扫描，被 kill 的 worker 也没有留下多余结果。这正是“不丢任务、不重复结果、旧 worker 不能污染”的可核对版本。

原始记录：[`d2-recovery-smoke.json`](d2-recovery-smoke.json)。

## 故障注入清单

| 故障 | 做法 | 期望 | 证据 |
|---|---|---|---|
| 进程终止 | `Popen.kill()` 扫描中途 | 任务保持 `running`、租约到期后被接管、只成功一次 | 上表第 2—4 行 |
| 重复领取 | 租约未到期时再 `claim` | 返回 `None`，不会双发 | `test_a_leased_job_is_not_handed_out_twice` |
| 过期回写 | 旧令牌 `complete`/`fail` | 抛 `LeaseLost`，扫描不落库 | `test_the_old_worker_cannot_write_after_the_lease_moves`、`…_cannot_record_a_failure_either` |
| 并发领取 | 一个连接持锁，另一个领取 | 立刻拿到另一行（不阻塞） | `test_a_claim_steps_over_the_row_another_worker_holds` |
| 超时 | 预算 1 s，扫描约 3 s | 记 `scan_timeout`，按退避重试，用尽后 `failed` | 上表第 7 行 |
| 认证失败 | `git` 垫片返回 128 + `Authentication failed` | `git_auth_failed`，不进重试死循环（可重试但不改变输入） | `test_a_stub_git_explains_an_auth_failure_without_a_network` |
| 克隆挂起 | `git` 垫片 sleep 5 s，超时 1 s | `git_timeout`，不占住租约 | `test_a_stub_git_that_hangs_is_a_timeout_not_a_deadlock` |
| 取消 | 排队中 / 运行中 | 排队直接 `cancelled`；运行中下次心跳前停手，若 worker 已死则 `sweep()` 收尾 | 上表第 6 行、`test_a_running_job_is_cancelled_at_the_worker_and_otherwise_swept` |

## 两个过程中暴露的真问题

- **完成事务的顺序错**：最初先写 `jobs.scan_id` 再插 `scans`，触发外键 `jobs_scan_id_fkey`（被 `test_one_job_produces_one_scan_and_one_succeeded_row` 抓到）。正确顺序是「先验令牌 → 插扫描 → 回填 scan_id」，三句同一事务；反过来就会让失去租约的 worker 留下孤儿扫描。
- **超时不等于终止**：Python 线程杀不掉，所以超时是*放弃*而不是*终止*。被放弃的线程会继续跑完，但它拿不到租约，写不进去——这一点写进了 `worker.py` 的模块说明，没有假装能 kill。

## 测试与覆盖率

```
380 tests, OK               （带 SBOM_TEST_DSN：13 个存储用例 + 26 个恢复用例）
380 tests, OK (skipped=33)  （不带 DSN）
```

分支覆盖 96%（包内源码）。新模块：`jobs.py` 100%、`worker.py` 98%、`collector/git.py` 99%、`api.py` 97%。未覆盖面只剩 `main()` 的 `__main__` 守卫、`git clone` 的一个 `depth` 空分支，以及 `run_forever` 的扫描位。

覆盖率证据：[`d2-coverage.json`](d2-coverage.json)。

## 契约

| 端点 | 方法 | 成功 | 主要错误 |
|---|---|---|---|
| `/v1/jobs` | POST | **202** 新建 / 200 幂等重放 | 400（`missing_name`、`invalid_repo*`、`git_url_unsupported`、`timeout_seconds_out_of_range`、`max_attempts_out_of_range`）、409、411、413 |
| `/v1/jobs/{id}` | GET | 200 | 404 `job_not_found` |
| `/v1/jobs/{id}/cancel` | POST | 202 | 404 |

任务对象对外只暴露：`id/state/attempts/max_attempts/request/input_name/source/repo/scan_id/error/时间戳`。**不返回** lockfile 正文、`lease_token`、`lease_owner`——租约是内部实现，客户端只该看状态。

`POST /v1/scans` 仍是同步路径，行为与 D1 一致；队列只是多了 `jobs` 这一层，两者共用 `scan_input`。

## 已知边界

- **单任务档位**：一个 worker 一次只跑一个任务；并发靠起多个 worker 进程，没有池化。D3 之前不打算改。
- **无公平性/优先级**：只有 `available_at, created_at` 的 FIFO；大任务与小任务同队。
- **无死信队列**：`attempts` 用尽即 `failed`，只留 `error_code` 与 2000 字符内的 `error_detail`。
- **超时不断言终止**：见上，放弃而非杀死。
- **Git 只支持 `http/https/file`**：`ssh` 被拒（会触发交互式提示或依赖本机 agent，不可复现）。令牌只从 `SBOM_GIT_TOKEN` 读，放在 `GIT_CONFIG_*` 环境变量里，不进 argv。
- **认证失败会重试**：`git_auth_failed` 在 `RETRYABLE` 里，因为凭据可能是滚动更新的；3 次后停止。
- **同步 API 与队列并存**：`/v1/scans` 仍会同步扫描，两者写同一张 `scans` 表，不会互相覆盖（id 是内容指纹）。
- **证据目录共享**：worker 用 `--store` 写快照；多 worker 指向同一目录是设计意图（快照按内容寻址），但要保证该目录可写。

## 复现

```powershell
docker compose up -d
.\.venv\Scripts\python.exe -m sbom_scanner.api --port 8765
# 另开终端
.\.venv\Scripts\python.exe -m sbom_scanner.worker --migrate --lease 60
# 提交一个排队任务
curl -s -X POST http://127.0.0.1:8765/v1/jobs -H "Content-Type: application/json" `
  --data-binary "@docs\validation\d1-demo-lock.json"   # 需自己包一层 {"name","content"}
```

完整冒烟（会自己起 worker、并在中途 kill 一个）：

```powershell
$env:SBOM_TEST_DSN = 'postgresql://sbom:sbom_local_only@127.0.0.1:5432/sbom'
.\.venv\Scripts\python.exe tools\job_smoke.py --base http://127.0.0.1:8765 `
  --dsn $env:SBOM_TEST_DSN --lockfile docs\validation\d1-demo-lock.json `
  --out docs\validation\d2-recovery-smoke.json
```

2026-12-14 复核后，worker 仅向 `SBOM_GIT_HOST` 指定主机（默认 github.com）的 HTTPS 443 注入环境令牌。Git 的请求头按源限定并禁止带令牌跟随重定向。拒绝内嵌认证信息、查询串和片段。读取检出文件上限 8 MiB，保留 CRLF 并严格解码 UTF-8。
