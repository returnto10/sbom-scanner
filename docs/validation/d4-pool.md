# D4 验收：worker 池化与子进程终止

对应提交：见 `git log`；证据文件：`d4-pool-smoke.json`、`d4-coverage.json`；
方案：[`docs/d4-worker-pool-plan.md`](../d4-worker-pool-plan.md)

## 结论

一个 worker 进程内可以同时推进 K 个任务（`--slots`，默认 2），代价是每个任务多一个约 1 s 的子进程冷启动——这一条已由 P2 消掉（一槽一个常驻子进程，见 [`d4-reuse.md`](d4-reuse.md)）；收益是 **超时和取消第一次变成了"终止"而不是"放弃"**：被杀的扫描不再占 CPU、不再打 OSV、不再占槽位，而且写库的永远只有父进程一个写入者。

三件事因此成立：

1. **并发来自队列，不是来自这个模块**。`FOR UPDATE SKIP LOCKED` 原样不动，槽位只是更多消费者。栅栏语义不变：写回仍然匹配 `(id, lease_token, state='running')`。
2. **子进程不连数据库**。它只读一个 job 文件、只写一个 result 文件。租约、心跳、写回全在父进程，所以"一个任务只有一个结果"的证明没有变长，反而变短。
3. **取消与超时是硬停**。`kill()` 之后子进程立刻消失，父进程照常记录 `cancelled` 或 `scan_timeout`。

## 实测（`d4-pool-smoke.json`，13 步全 PASS，临时 schema + 真 OSV + 真子进程）

### 吞吐

同一批 6 个任务、各自独立的证据目录（两边都是冷缓存）：

| | 1 槽 | 3 槽 |
|---|---|---|
| 墙钟 | 43.98 s | **19.42 s** |
| 峰值在飞任务 | 1 | **3** |
| 每任务 | 7.33 s | 9.71 s |

**2.26×**，不是理想的 3×。原因记录在证据里，也值得记住：**一个任务在三任务同时跑时会变慢**（共享上游 OSV，加上三个进程在同一台机器上解析 JSON）。这个数字不是常数：同一脚本另一次运行得到 1.99×，单独实验得到 2.59×。

单独实验（`workers` 是每任务内部的 OSV 线程数）：

| 配置 | 1 槽 | 3 槽 | 比值 |
|---|---|---|---|
| `workers=1` | 112.5 s | 52.2 s | 2.16 |
| `workers=4` | 52.8 s | 20.4 s | 2.59 |

它说明的是同一件事的另一半：**槽位和每任务 `workers` 吃的是同一份预算**。`slots × workers > 64` 时 worker 启动即告警（`--max-job-workers` 可按需压低，但那会改 `scan.config.workers`，进而改 `scan.id`，所以要显式开启）。

### 终止

| 场景 | 结果 |
|---|---|
| 1 s 超时 + 需要 30 s 的扫描 | 1.07 s 返回，`state=queued`、`error_code=scan_timeout`、`scans=0` |
| 同一个任务给足时间 | 30.3 s、`scans=1`——证明"被切断"不是"本来就快" |
| 取消一个 running 任务 | 0.06 s 进入 running；取消后 **1.86 s** 到达 `cancelled`（`lease/3 = 1.67 s` + 余量），`scans=0` |
| 优雅停止池（`grace=0.3 s`） | `state=queued`、`error_code=worker_shutdown`、`attempts=1/3`——没有把一次中断烧成一次失败 |
| 杀掉整个 worker 进程 | 杀之前已缓存 1 个证据对象；2.5 s 后仍是 1 个（增长 **0**）。对照：完整扫描需要 30.3 s |
| 第二个 worker 接手过期租约 | `attempts=2`、`state=succeeded`、`scans=1`（`on conflict do nothing`） |
| 脚本结束时本进程线程数 | 1 → 1 |

"杀掉父进程后证据目录不再增长"是这组证据里最关键的一条：它同时证明了子进程真的在干活（有缓存对象）、以及父死之后它真的停了（不再有新的）。机制是 stdin EOF——父进程持有管道写端且从不写，父一死读端就到 EOF，子进程 `os._exit(4)`。

## 改动

| 文件 | 改动 |
|---|---|
| `src/sbom_scanner/worker.py` | `LocalExecutor` / `ProcessExecutor` 两个执行器；`Worker.run_forever` 变成"1 个槽的池"；`Pool`（K 槽，slot 0 独占 sweep，空闲轮询带抖动）；`child_main` + `_watch_parent` + `_check_payload`；CLI 增加 `--slots/--runner/--shutdown-grace/--max-job-workers` |
| `src/sbom_scanner/jobs.py` | `RETRYABLE` 增加 `worker_shutdown` |
| `migrations/` | **无**——`jobs_claim_idx` 已覆盖领取查询，槽位不引入新列 |

`LocalExecutor` 保留为默认（`Worker` 的既有测试与单进程路径行为不变），CLI 默认用 `process`。差异只有一处，且写在 `--runner` 的帮助里：`local` 的超时与取消**只能放弃**，因为 Python 线程杀不掉。

## 语义细节

- **子进程结果要过校验**：`payload` 可解析、`scan.id` 是 64 hex；lockfile 来源的任务还要 `payload.input.sha256 == sha256(content)`。对不上判 `internal_error` 不写库——防的是"子进程读错 job 文件却写进一条看起来正常的扫描"。
- **结果走临时文件，不走 stdout**：管道上限 64 KiB，大 payload + HTML 会写满管道而父进程正在 `wait()`，那是死锁。
- **父进程拥有临时目录**：job 文件、result 文件、git 克隆都在父进程 `mkdtemp` 的目录里，`finally` 里 `rmtree`。子进程被 kill 也不会留下垃圾。
- **超时包含启动时间**（P1 时）：deadline 从 `Popen` 起算，所以实际扫描预算比 `timeout_seconds` 少约 1 s。P2 之后改为就绪握手后才起算，见 [`d4-reuse.md`](d4-reuse.md)。
- **一个槽坏了不带走整池**：槽位循环捕获 `StorageError`（退避重试）与其他异常（记日志、继续）。只有 `KeyboardInterrupt` 会向上冒。
- **父进程被 kill 时**：没有进程组/job object 的强保证。EOF 看门狗覆盖了常规情况；万一残留，它跑完后无人读取结果、租约已过期由别人重跑，正确性不受影响，只浪费一次算力。

## 测试

```bash
# 无数据库
.venv/Scripts/python.exe -m unittest discover -s tests
# 真库
SBOM_TEST_DSN="postgresql://sbom:sbom_local_only@127.0.0.1:5432/sbom" \
  .venv/Scripts/python.exe -m unittest discover -s tests
# 证据
SBOM_DSN=... .venv/Scripts/python.exe tools/pool_smoke.py --out docs/validation/d4-pool-smoke.json
```

```
475 tests, OK               （带 SBOM_TEST_DSN，P1 当时的数字）
475 tests, OK (skipped=52)  （不带 DSN）
包内行覆盖 97%；worker.py 95%、jobs.py 100%
```

P2 之后同一套命令的对应数字（`d4-coverage.json` 已按 P2 重生成）：`498 tests, OK` / `486 tests, OK (skipped=52)`；包内 **96%**（这次计入 1218 个分支与 69 个部分分支）；`worker.py` 92%、`jobs.py` 100%、`storage.py` 96%。

新测试 `tests/test_pool.py`（53 项）的关键做法：**假子进程是一段可以改模式的脚本**（正常、睡过头、写坏 JSON、写错输入指纹、不发结果、报自己的错误码），父进程的 kill、超时、取消、关机、校验因此全部可以确定性驱动；"杀掉"不是断言，而是**标记文件不出现**。父进程看门狗在子进程里测（`os._exit(4)` 会杀掉测试进程，不能在本进程里跑）。

## 边界

- 同一输入的两个任务可以被两个槽同时跑，重复查 OSV；没有按输入互斥（可选后续：`pg_advisory_xact_lock(hashtext(input_sha256))`）。
- 无优先级、无公平性：`order by available_at, created_at` 就是全部策略。
- 槽位是"任务并发"，不是"CPU 并发"；两者共用 `slots × workers` 的 OSV 预算。
- 优雅关闭的宽限期只对 `--runner process` 有效；`local` 只能等扫描自己结束。
- `SIGTERM` / `Ctrl-C` 会转成"停止领取"，走宽限期与 `worker_shutdown`；但 **Windows 上 `TerminateProcess` 无法拦截**——任务管理器结束进程、`kill()` 这类操作仍是硬杀，靠子进程的 stdin EOF 与租约到期收尾（实测见证据第 5、6 步）。
- 子进程崩溃（段错误 / OOM / 被系统杀）只能得到 `internal_error` 与退出码，堆栈在子进程 stderr。
- 每任务约 1 s 冷启动开销（P1 时按任务支付；P2 已改为一槽一个常驻子进程，`spawn → ready` 0.83 s 只在槽的第一次领取时支付）。
- 列表/统计接口没有队列深度端点；观察手段仍是 `jobs` 表与 worker 的 `[slot N]` 日志。
