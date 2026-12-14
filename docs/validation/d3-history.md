# D3 历史打通（API ⇄ CLI）验收

日期：2026-12-13。基线 `333fa38`（D2 已提交，仓库仍无 remote，未推送）。本机回环，未上传任何数据到第三方服务。

## 交付

| 文件 | 作用 |
|---|---|
| `migrations/0003_history_indexes.sql` | `(created_at desc, id desc)` 与 `(input_sha256, created_at desc, id desc)` 两个索引：分页键集与“同输入的上一轮”都走索引 |
| `src/sbom_scanner/baseline.py` | 抽出 `ScanView`：一次扫描的可比视图；`view_from_report` 与 `baseline_from_payload` 产出同一类型；`compare_views` 是唯一的差分实现，`compare(baseline, report)` 变成它的薄包装 |
| `src/sbom_scanner/storage.py` | `list_scans`（键集分页 + `input_sha256`/`status`/`mode`/`scope` 过滤）、`previous_scan`（同输入严格更早一条）、`payload`；`encode_cursor`/`decode_cursor` |
| `src/sbom_scanner/api.py` | `GET /v1/scans`（列表）、`GET /v1/scans/{id}/diff`（默认对上一条，`?against=` 指定）；稳定错误码 |
| `src/sbom_scanner/cli.py` | `history --dsn`（读库）、`history --for PATH`（按 sha256 筛输入）、`scan --record`（在线结果入库）、`scan/replay --baseline-scan ID`（库里取基线） |
| `tests/test_history.py` | 视图等价、CLI 桥、真库分页/过滤/上一条/游标，30 个用例 |
| `tools/history_smoke.py` | 端到端：真库 + 真 API + 真 OSV，17 步断言 |

## 四个语义决定

**1. 差分只有一份。** 原来 `compare()` 直接读 `ScanReport`；现在两侧都先被约简成 `ScanView`（id、时间、工具、范围、策略、输入 sha、组件及判定）。CLI 用 `view_from_report`，API 用 `baseline_from_payload` 读两行 payload，然后走同一个 `compare_views`。所以“同一份变化”，API 和 CLI 不可能给出不同解释——`test_a_report_and_its_payload_produce_the_same_diff` 直接比较两种路径的 `as_json()`。

约定简不放松：`ScanView.coverage` 取的是报告的 coverage 属性/`coverage.status`，不完整依旧是 `partial`；`fixed_confirmed` 仍要求可比 + 完整 + 查询完整 + `outside_affected_data`。`test_an_incomplete_run_cannot_confirm_a_fix_after_a_round_trip` 固定住“过一遍 payload 仍然是 `fixed_unconfirmed`”。

**2. 默认基线只来自同一输入的更早一轮。** `GET /v1/scans/{id}/diff` 不带 `against` 时取 `input_sha256` 相同、`(created_at, id)` 严格更小的最近一条。不同输入**不猜**：宁可回答“没有上一轮”，也不拿另一个 lockfile 的结论当基线。显式 `?against=` 允许跨输入（`input_changed: true` 会写进 diff），这是调用方的选择，不是默认。

排序键是 `(created_at, id)`，不是 `created_at`：同一秒插入的两行也要有确定先后，否则“上一轮”取决于数据库返回顺序。

**3. 没有上一轮不是 404。** 记录存在、只是没有可比对象时返回 **200 + `diff: null` + `reason: "no_previous_run"`**。404 会让客户端以为扫描不存在；空 diff 会被读成“什么都没变”——两者都是错误结论。

**4. `--record` 只收在线扫描。** `mode` 为 `cached`/`offline` 的报告是“复述别人的结论”，与文件历史 `record_report` 的规则一致，拒绝并只给 warning（扫描本身不失败）。写库失败同理：`warning: not stored: <code>`，退出码仍按扫描结果。

## 端到端实测（`d3-history-smoke.json`）

真实 PostgreSQL（临时 schema `d3_12a65f0c`，跑完即 drop）、真实 API 进程、真实 OSV。同一个 `package-lock.json`（lodash@4.17.20、minimist@1.2.5），两次扫描分属两个证据目录。

| 步骤 | 结果 |
|---|---|
| 空库迁移 | `['0001', '0002', '0003']`，一次建全 |
| `scan --record`（第一次） | exit 1，库内 scan `52f2ad52…` |
| `scan --record`（第二次，另一个 `--store`） | exit 1，库内 scan `02b36dd…` |
| 两次的输入身份 | 同 `input_sha256 = d04a43c4…`，**不同 scan id**（证据目录不同 → manifest 不同 → 指纹不同） |
| `GET /v1/scans` | 200，`[02b36dda…, 52f2ad52…]`，`limit=20`，`next_cursor=null` |
| `GET /v1/scans?input_sha256=…` | 200，2 行，`filters` 回显该 sha |
| `GET /v1/scans?limit=1` + cursor | 两页各 1 行，无重复无遗漏，第二页 `next_cursor=null` |
| `GET /v1/scans/{第二条}/diff` | 200，`selection=previous`，`baseline=52f2ad52…`，**0.12 s**；`comparable=true`、`verdict_changed=false`、`still_affected=5` |
| `GET /v1/scans/{第一条}/diff` | 200，`diff=null`，`reason=no_previous_run` |
| `GET …/diff?against={第一条}` | 200，`selection=explicit`，`baseline` 为指定行 |
| `?against=自己` / 不存在的 id / `nonsense` / 不存在的扫描 | 400 `baseline_is_current` / 404 `baseline_not_found` / 400 `invalid_against` / 404 `scan_not_found` |
| `history --dsn` | exit 0，两行，时间/模式/覆盖/前缀/受影响数与 API 列表一致 |
| `history --dsn --json --quiet` | `source=postgres`，条目 key 与文件历史相同（`scan_id/generated_at/mode/tool/coverage/scope/public/input/manifest/store/counts`） |
| 变体：删掉 minimist 再扫描并 `--record` | exit 1，scan `93198f85…`；`diff?against={第一条}` → `input_changed=true`，**`component_removed: 1`**（`npm:minimist@1.2.5`），`still_affected=4` |
| `scan --baseline-scan {第一条}` | exit 1，3.87 s，输出 `基线   52f2ad52… · 结论未变 · 可比`、`变化   无新增或消失` |
| 未 `--record` 的那次扫描 | 库内仍是 3 行（脚本共 `--record` 3 次） |

归档记录已将两处本机临时路径替换为 `<TEMP>`，保留指纹、状态和计数。见 [`d3-history-smoke.json`](d3-history-smoke.json)。

两次同输入扫描得到“结论未变、仍受影响 5”——这不是空结果的 bug，而是设计要表达的东西：**证据刷新不等于结论变化**，`verdict_digest` 相同就不报变更，只有真的增减才出现在 `changes` 里。真正的变化由删掉 minimist 那一步给出（`component_removed`，且同时标注 `input_changed`）。

## 契约

| 端点 | 方法 | 成功 | 主要错误 |
|---|---|---|---|
| `/v1/scans` | GET | 200 `{scans, next_cursor, limit, filters}` | 400 `invalid_limit` / `invalid_cursor` / `invalid_status` / `invalid_mode` / `invalid_scope` / `invalid_input_sha256` |
| `/v1/scans/{id}/diff` | GET | 200 `{scan, baseline, diff, reason, selection}` | 400 `baseline_is_current`、`invalid_against`；404 `scan_not_found`、`baseline_not_found`；422 `invalid_baseline` |

列表行只暴露：`id/created_at/generated_at/input/mode/scope/public/status/exit_code/counts/coverage/verdict_digest/manifest/store`。`payload` 正文不进列表——要报告去 `/report`。

CLI 参数约束（都在解析期拒绝，退出码 3）：

- `--baseline` 与 `--baseline-scan` 互斥
- `--baseline-scan` / `--record` 需要 `--dsn` 或 `SBOM_DSN`（避免把密码写进 argv）
- 单独给 `--dsn` 而不带上面两个参数 → 报错，而不是默默忽略
- `history --dsn` 与 `--history-dir` 互斥；`--dsn` 模式下 `--limit` 上限 200（与 `MAX_PAGE` 一致）

## 测试与覆盖率

```
421 tests, OK               （带 SBOM_TEST_DSN：30 个 D3 用例，含真库）
421 tests, OK (skipped=47)  （不带 DSN）
```

包内分支覆盖 97%。相关模块：`api.py` 98%、`baseline.py` 98%、`storage.py` 97%、`cli.py` 96%。本轮新增未覆盖面主要是 `main()` 的 `__main__` 守卫、`save()` 里“同事务并发抢同一幂等键”的竞态分支，以及 `health()` 的连接失败分支。

覆盖率证据：[`d3-coverage.json`](d3-coverage.json)。

## 已知边界

- **`--reuse-within` 仍只读文件历史。** 复用判定 (`find_reusable`) 没有接库：CLI 不会因为“库里有一条 10 分钟前的完整在线结果”就跳过刷新。原因是没有一个可靠的“这次扫描属于哪个历史链”的声明，宁可不复用；D3 只打通了“看”和“比”，没有打通“跳过查询”。
- **两个历史是两条记录线。** 默认 `scan` 写文件历史，加 `--record` 再写库；两者互不感知，`--no-history` 不影响入库。
- **API 列表没有总数。** 键集分页只回答“还有更早的”，要精确总数得单独聚合，代价不值。
- **无删除/保留策略。** `scans` 只增不减；`html` 快照跟着行一起长期存在。
- **diff 不改变退出码。** 与 `--baseline` 一致：API 的 `diff` 是解释，不是闸门。
- **`against` 允许跨输入。** 这是显式选择；默认永远同输入。跨输入时 `input_changed: true` 只是标注，`comparable` 仍只看工具/范围/策略。
- **无鉴权，仅回环。** 列表端点会给出输入文件名与摘要；服务仍按设计只绑 `127.0.0.1`。
- **一个 worker 一次一个任务。** D2 的边界没有变化；本轮没有做池化。

## 复现

```powershell
# 1) 落库（沿用 D1/D2 的库）
docker compose up -d
$env:SBOM_DSN = 'postgresql://sbom:sbom_local_only@127.0.0.1:5432/sbom'

# 2) 跑一次并入库；再用另一个 --store 跑一次（同一输入、不同证据目录）
.venv/Scripts/python.exe -m sbom_scanner scan package-lock.json --public --record
.venv/Scripts/python.exe -m sbom_scanner scan package-lock.json --public --record --store data/other-cache

# 3) 看历史：文件 / 库
.venv/Scripts/python.exe -m sbom_scanner history
.venv/Scripts/python.exe -m sbom_scanner history --dsn $env:SBOM_DSN --for package-lock.json

# 4) 起 API，用上一条当基线
.venv/Scripts/python.exe -m sbom_scanner.api --port 8765
curl.exe -s "http://127.0.0.1:8765/v1/scans?limit=5"
curl.exe -s "http://127.0.0.1:8765/v1/scans/<id>/diff"

# 5) 拿库里的旧结果当基线再扫一次（不写库）
.venv/Scripts/python.exe -m sbom_scanner scan package-lock.json --public --baseline-scan <id>
```

完整冒烟（自建 schema、自起 API、真 OSV、跑完 drop）：

```powershell
.venv/Scripts/python.exe tools/history_smoke.py --out docs/validation/d3-history-smoke.json
```
