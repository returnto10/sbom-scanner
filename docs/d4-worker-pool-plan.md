# D4 方案：worker 池化

状态：**已实现（P1 + P2）**，证据见 [`docs/validation/d4-pool.md`](validation/d4-pool.md) 与 [`docs/validation/d4-reuse.md`](validation/d4-reuse.md)。P3（按输入互斥、优先级、队列统计）未做，理由见 §11 与 §10。
前置：D1（存储 + 本机 API）、D2（队列 / 租约 / 令牌栅栏）、D3（历史与差分）

## 1. 目标与非目标

**目标**：一个 worker 进程内同时推进 K 个任务，并把 D2 里两条"诚实的缺陷"补掉：

1. 超时是"放弃"而不是终止——被放弃的扫描线程仍在后台烧 CPU 和 OSV 连接；
2. 取消只能拦住 `queued` 的任务，跑到一半的取消要等它自己跑完。

**非目标**：

- 不做优先级、不做公平调度、不做死信队列（沿用 D2 的边界，只加一行说明）；
- 不改差分、历史、API 契约（D4 不碰 `scans` 写入语义）；
- 不做跨机器的分布式调度（PostgreSQL 已经是那个调度器，`SKIP LOCKED` 已经能用）。

## 2. 现状的三个具体缺口

| 位置 | 现状 | 后果 |
|---|---|---|
| `worker.py:153` `_run` | `thread.join(timeout)`，超时后抛 `TimedOut`，线程是 daemon，无法杀死 | 超时任务继续跑，直到自然结束；进程里没有回收手段 |
| `worker.py:115` | 取消只在 `_run` **返回之后**检查 | 一次 5 分钟的扫描，取消后仍跑 5 分钟 |
| `worker.py:173` `run_forever` | 单循环，`run_once` 串行 | 多任务只能多开进程；一个进程的死会一起带走所有在跑任务 |

`FOR UPDATE SKIP LOCKED`、租约、令牌栅栏都不需要改——这是本方案最重要的前提：**并发不是重写队列，只是给队列加消费者**。

## 3. 两个候选

### A. 线程池（K 个 `Worker` 线程，各自 `run_once` 循环）

- 改动最小：`run_forever` 外面套 `ThreadPoolExecutor` 或 K 个线程，`owner` 加槽位后缀。
- 但**缺口 1、2 全都还在**：超时的线程继续跑，取消仍要等自然结束。为了不无限堆积，得加"被放弃线程计数 + 达上限就不再领取"，那是一层只会被违反的补丁。
- GIL：解析大 lockfile 是 CPU 活，线程拿不到并行；只有 OSV 的 HTTP 等待能重叠。而 OSV 等待在**单个任务内部**已经由 `OsvClient` 的线程池吃满了（`workers` 默认 8）。

结论：线程池能把吞吐拉起来，但解决不了本次真正要解决的两件事。**不选为主方案。**

### B. 每个任务一个子进程，父进程持租约（推荐）

- 槽位 = 父进程里一个监督线程；真正的扫描跑在子进程里。
- 超时 / 取消 = `Popen.kill()`，**真终止**，内存立即回收，槽位立即空出。
- 子进程**完全不碰数据库**——租约、心跳、栅栏、写回全留在父进程，所以"一个任务只有一个结果"的证明不变，甚至更强（写库的只可能是一个进程、一个线程）。
- 代价：每次任务一个冷启动。实测本机 `python -c "import sbom_scanner.worker"` ≈ **0.9–1.4 s**，而同一 lockfile 的扫描 ≈ **4 s**（D3 证据里的 `4.16`/`3.87`）——即小任务上约 25% 开销。P2 已用"子进程复用"消掉：`spawn → ready` 实测 **0.83 s**，复用后每单只付一次协议开销（空任务 0.31 s/单），证据见 [`d4-reuse.md`](validation/d4-reuse.md)。

## 4. 结构

```
pool (1 进程)
├── slot 0 线程 ── Worker(owner=host:pid:s0) ── claim ──┬─ heartbeat 线程（续租，每 lease/3）
│                                                      └─ child 进程（只算，不写库）
├── slot 1 线程 ── Worker(owner=host:pid:s1) ── claim ── ...
└── slot K-1 线程 ── ...
                      │
                      └─ 写回：complete() / fail() / cancelled()  ← 仍然被 (id, lease_token, state) 栅栏
```

一次任务的时序（`ProcessExecutor`，P2 之后）：

1. 父：`queue.claim(owner)` → 拿到 `lease_token`
2. 父：起心跳线程（不变）
3. 父：这一槽还没有活着的子进程 → `Popen([python, -m, sbom_scanner.worker, --serve])`，等它说 `{"ready": true}`（上限 60 s）；已有就跳过这步
4. 父：把 job 写成 `<tmp>/job.json`，向 stdin 写一行信封 `{"id", "job", "out", "work"}`
5. 子：读 job.json → `run_job()`（与 CLI / API 同一条 `scan_input` 路径）→ 写 `result.json` → 回执一行 `{"id"}`
6. 父：等回执（每 0.25 s 看一次心跳状态）
   - 到 deadline → `kill()` → `fail('scan_timeout')`，子进程作废
   - 心跳报取消 → `kill()` → `cancelled()`
   - 心跳报丢租约 → `kill()` → 丢弃结果，什么都不写
   - 回执的 id 不是这一单 → 判 `internal_error`，子进程作废
   - 管道 EOF（子进程死了 / 被系统杀了）→ `internal_error`，退出码进 detail
7. 父：读 `result.json` → 校验 → `complete()`；干净结束的子进程留给下一单

## 5. 关键决策（每条都可单独否掉）

| # | 决策 | 理由 |
|---|---|---|
| D1 | 子进程不连数据库 | 栅栏只能在"唯一写入者"前提下手推；一旦子进程也能写，就得重新论证令牌语义。代理模式让证明保持原样 |
| D2 | 结果走**临时文件**，不走 stdout | 管道上限 64 KiB，大 payload + HTML 会写满管道而父在等 `wait()` → 经典死锁。文件没有这个问题，也留下可复盘的现场 |
| D3 | 超时 / 取消从"放弃"变成 `kill()` | 这是 D4 存在的理由。副作用要写进文档：**超时的扫描不再有"仍在跑"的残留** |
| D4 | 子进程的错误码映射必须与今天逐字一致 | 父进程只看得到 `{ok:false, code, detail}`。映射表：`TimedOut→scan_timeout`、`GitError→exc.code`、`ScanError→exc.code`、其他→`internal_error`。`RETRYABLE` 的判定不变，否则重试语义会被悄悄改掉 |
| D5 | 顶层对象仍是 `Worker`，只把 `_run` 换成可插拔的 runner | 现有 421 项测试里 `test_recovery.py` 直接构造 `Worker(runner=...)`；`LocalRunner`（线程）保留为默认，`ProcessRunner` 由 CLI 显式选用。行为差异只落在"能不能硬停"这一件事上 |
| D6 | 槽位标签 `host:pid:s{i}`，`--owner` 变成前缀 | 一眼看出结果来自哪个槽；`lease_owner` 是 text，无需迁移 |
| D7 | **不改写** `request.workers` | `scan.id` 是指纹，改 workers 会让同一 lockfile 在池里和在 CLI 里得到不同 scan id。OSV 并发预算只做**警告**（`slots × workers > 64` 时），可选 `--max-job-workers` 要显式开，并在日志里报"本次配置被压低，指纹会变" |
| D8 | `sweep()` 只由 slot 0 做；空闲轮询加 ±25% 抖动 | K 个槽同时醒会造成空转撞库；sweep 是幂等的，但没必要 K 份 |
| D9 | 关闭：停止领取 → 宽限 `--shutdown-grace`（默认 20 s）→ `kill()` → `fail('worker_shutdown')`，并把 `worker_shutdown` 加进 `RETRYABLE` | 优雅关闭不该把在跑任务的 `attempts` 白烧掉。今天查不到这个码，任务会被当终态失败 |
| D10 | 子进程通过 **stdin EOF** 感知父进程死亡 | 父被杀时管道关闭，子进程读 stdin 得到 EOF → 自行退出。否则 Windows 上子进程会成为孤儿，继续烧 CPU 直到自己跑完，而它的租约早已无人续期 |
| D11 | 父进程校验子进程的结果 | `payload` 可解析、`scan.id` 是 64 hex（`insert_scan` 已校验）、**content 来源任务校验 `payload.input.sha256 == sha256(content)`**。对不上 → `internal_error`，不写库。防的是"子进程读错 job 文件却写入了一条看起来正常的扫描" |
| D12 | 不加迁移 | `jobs_claim_idx on (available_at, created_at) where state in ('queued','running')` 已经覆盖领取查询；槽位并发不引入新列 |
| D13 | 共享缓存目录是安全的 | `SnapshotStore._write` 已经是"内容寻址 + 同目录 mkstemp + `os.replace`"：同内容同 key，原子替换，最后写入者写的是同一份字节 |
| D14 | 超时覆盖子进程**整个生命周期**（含约 1 s 启动） | 不减掉启动时间、不做魔法补偿。代价是有效扫描预算少约 1 s，明确写进文档 |

## 6. 接口

```
sbom-scanner-worker [--dsn DSN] [--store DIR] [--slots K] [--owner PREFIX]
                    [--lease 60] [--timeout 300] [--poll 2.0]
                    [--runner process|local] [--shutdown-grace 20]
                    [--max-job-workers N] [--once] [--migrate]
```

- `--slots` 默认 **2**，上限 16（Postgres 默认 `max_connections=100`，槽位 × 每次操作一条短连接，K>8 时启动即告警）。
- `--runner process` 是 CLI 默认；`local` 保留给调试与"不想起子进程"的场合，日志里明说"本次取消/超时不会硬停"。
- 新子进程入口：`python -m sbom_scanner.worker --child <job.json> --out <result.json>`（`--child` 不是给人用的，文档里标注为内部协议）。

## 7. 代码改动清单

| 文件 | 改动 | 预估 |
|---|---|---|
| `src/sbom_scanner/worker.py` | 新增 `LocalRunner` / `ProcessRunner`；`Worker._run` 改为 `self.runner.run(job, timeout, beat)`；`Cancelled` 异常；`pool_main()`（K 槽 + 关闭编排）；`child_main()`（读 job.json、跑、写 result.json、盯 stdin EOF） | ~260 行 |
| `src/sbom_scanner/jobs.py` | `RETRYABLE` 加 `worker_shutdown`；`fail()` 不变 | ~1 行 |
| `src/sbom_scanner/worker.py:main` | `--slots/--runner/--shutdown-grace/--max-job-workers`；单槽且 `--once` 保持今天的行为 | ~40 行 |
| `src/sbom_scanner/storage.py` | 无 | 0 |
| `migrations/` | 无 | 0 |
| `tests/test_pool.py`（新） | 见 §8 | ~420 行 |
| `tests/test_recovery.py` | 补"取消会硬停"与"关闭走 `worker_shutdown`"两条 | ~60 行 |
| `tools/pool_smoke.py`（新） | 真库 + 真 OSV 的并发/终止/恢复证据 | ~200 行 |
| `docs/validation/d4-pool.md`（新） | 证据与边界 | — |

## 8. 测试计划

**可测性关键点**：`ProcessRunner` 接受 `command_builder(job, job_path, result_path) -> list[str]`，测试注入一个假子进程脚本（睡 N 秒 / 立刻写结果 / 写坏结果 / 假装 git 失败），从而在不碰 OSV 的前提下确定性地测父进程的 kill、超时、取消、坏结果。

单元（无库）：

- 假子进程正常返回 → `complete()` 被调用一次，结果 payload 原样传入；
- 假子进程睡 5 s、任务 timeout 1 s → 槽位在 ~1.2 s 内返回，`fail('scan_timeout')` 被调用，`child.poll() is not None`；
- 心跳报取消 → `kill()` 被调用、`cancelled()` 被调用、**没有** `complete()`；
- 假子进程写出坏 JSON / sha256 不匹配 → `internal_error`，`complete()` 未被调用；
- 子进程被 kill -9 且无结果文件 → `internal_error`（日志含退出码），不是"静默成功"；
- 心跳丢租约 → 结果丢弃，一次写都没有。

集成（`SBOM_TEST_DSN`，真库）：

- 6 个任务、3 个槽位：全部 `succeeded`，`scans` 恰好 6 行，且曾同时存在 3 个不同 `lease_owner`；
- 3 个槽跑 3 个任务时 kill 掉其中一个子进程：租约到期后**另一个槽**接手，最终该输入只有 1 行 scan（`on conflict do nothing`），`attempts=2`；
- 取消一个 running 任务：从 `POST /cancel` 到子进程消失 < 2 × `lease/3`；
- 关闭：`stop` 事件触发后，在跑任务在宽限内被杀，状态回到 `queued`（`error_code='worker_shutdown'`），重启后能继续。

## 9. 验收标准（可判定）

1. `docs/validation/d4-pool.json`：6 个任务 × `--slots 3` 与 `--slots 1` 的墙钟时间之比 **≥ 2.0**（网络等待可重叠），且两种情况下 `scans` 都是 6 行、结论一致。
2. 超时用例：父进程返回后 1 s 内 `ps` 里没有该子进程；进程内线程数回到基线（`threading.active_count()` 不随任务数增长）。
3. 取消用例：从取消到进程消失的时间 < `lease/3 × 2`，且该任务没有 scan 行。
4. 杀掉一个子进程后，最终结果唯一，`attempts=2`。
5. 全部现有 421 项测试不变绿（`LocalRunner` 默认路径零行为变化）。

## 10. 已知边界（会写进验收文档，不藏）

- 同一输入的重复任务可以被两个槽同时跑，重复查 OSV；不做按输入互斥（可选 P3：`pg_advisory_xact_lock(hashtext(input_sha256))`）。
- 无优先级、无公平性：`order by available_at, created_at` 就是全部策略，长任务不会让路。
- 槽位是"任务并发"，不是"CPU 并发"：每个槽内部 `OsvClient` 还有 `workers` 个线程，池的总并发 = `slots × workers`。
- 子进程崩溃（段错误 / OOM / 被系统杀）只会得到 `internal_error`，拿不到堆栈；堆栈留在子进程 stderr。
- 父进程被 `kill -9` 时，子进程靠 stdin EOF 自杀，但**没有**强制的 job object 保证；Windows 上极端情况仍可能残留（残余进程跑完后无人读取结果，租约到期由别人重跑，正确性不受影响，只浪费一次算力）。
- 每任务 0.9–1.4 s 冷启动开销（P2 已解决：一槽一个常驻子进程，`spawn → ready` 0.83 s，之后每单只付协议开销）。
- 超时预算含启动时间，实际扫描预算少约 1 s（P2 已解决：就绪握手之后才起算 deadline，`spawn → ready` 用独立的 60 s 上限兜住）。

## 11. 分期

| 阶段 | 内容 | 是否本次 |
|---|---|---|
| P1 | `ProcessRunner` + K 槽 + 硬停超时/取消 + `worker_shutdown` + 测试 + 证据 | 已做，[`d4-pool.md`](validation/d4-pool.md) |
| P2 | 子进程复用（stdin 一行信封、回执一行、结果按单写文件），消掉 1 s 冷启动 | 已做，[`d4-reuse.md`](validation/d4-reuse.md)：冷 0.84 s/单 → 暖 0.31 s/单（空任务），真实扫描省 0.515 s/单（16.8%） |
| P3 | 按输入互斥、优先级列、`/v1/queue` 统计、连接复用 | 另议 |

## 12. 需要拍板的三件事

1. `--slots` 默认 2 还是 4？（默认 2 更保守；4 才容易看出吞吐差异）
2. 子进程复用（P2）现在一起做，还是先出 P1 的实测数字再决定？
3. 是否接受"D7 不改写 workers、只告警"——即池里跑的扫描与 CLI 跑的扫描在 `scan.config.workers` 上保持一致（代价是 `slots × workers` 可能偏大）。
