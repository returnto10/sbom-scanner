# SBOM 依赖扫描与变更追踪

一次升级后，报告中少了两条告警，能否证明修复了两个漏洞？这个 Windows 本机工具保留扫描输入、公告快照和判定依据，可以离线重放两次扫描，区分依赖移除、情报变化、查询不完整和已确认修复。

**Python 3.13 · PostgreSQL · npm / PyPI · OSV · SARIF 2.1.0 · CycloneDX 1.6**

## 三分钟离线演示

[查看报告截图](docs/validation/c3-diff.png) · [演示步骤](docs/demo.md) · [评测与局限](docs/evaluation.md) · [阶段交付复核](docs/validation/delivery-audit.md)

在项目根目录打开 PowerShell。首次安装需要从本地缓存或网络获取 Python 依赖。已配置环境时只运行最后一行。演示读取随库冻结证据，无需联网、启动数据库或安装样例中的依赖。

```powershell
py -3.13 -m venv .venv
.venv/Scripts/python.exe -m pip install -e .
.venv/Scripts/python.exe tools/interview_demo.py
```

打开终端打印的 `after.html`。示例中，受影响记录从 **8 条降至 6 条，确认修复 0 条**。两条升级后的关联仍受影响。脚本核对两次扫描的指纹和差分计数，成功返回 0。单次扫描发现受影响项时 CLI 返回 1。

## 实测结果与适用范围

| 验证项 | 结果 | 如何理解 |
|---|---|---|
| [固定候选准确率](docs/validation/accuracy.md) | 138/146，**94.52%** | 27 份公告，按正文预设标签。3 项阳性分歧，5 项未知计入分母 |
| [与 npm audit 对照](docs/validation/pipeline.md) | 124/124 一致 | 两工具使用同源区间，共有 3 项偏离正文。模拟遗漏 1 项后阳性召回由 62/62 降至 61/62 |
| [缓存写入](docs/validation/e1-io-comparison.json) | 热跑新增 JSON 文件 1,640 → 31，减少 **98.1%** | 固定 axios 样本，判定摘要相同。按文件数量计，未折算为耗时 |
| [子进程复用](docs/validation/d4-reuse.md) | 4 个小任务总耗时 12.25 → 10.19 秒 | 单机同批对照，不能外推到任意规模 |
| [本地回归](docs/validation/delivery-audit.md) | 626 项通过，0 跳过，总覆盖率 95% | Windows + PostgreSQL，启用分支统计。GitHub Actions 尚未实跑 |

## 设计要点

- **扫描**　解析 package-lock v2/v3 和精确固定版本的 requirements。组件按身份去重，保留安装位置。默认不向 OSV 发送包名，显式授权后才查询。未查询、无法判定和不受影响分别记录。
- **证据**　CLI 与本机 API 共享判定和差分逻辑。JSON、HTML、SARIF 和 CycloneDX 可同时输出。离线重放校验输入和证据，历史对比保留每项变化的原因。
- **任务调度**　PostgreSQL 负责排队、租约和写回令牌。父进程维持心跳，子进程按槽复用。过期任务不能覆盖新结果，取消与超时会终止执行进程。

<details>
<summary>查看分阶段验证记录</summary>

- [D1 本机 API 与迁移验证](docs/validation/d1-local-api.md)：11 个请求只落 1 行、重复提交不重扫、停库返回 503 且恢复后结果不变、新库一次建全。
- [D2 worker 与故障注入验证](docs/validation/d2-recovery.md)：扫描途中 kill 掉的 worker 不留半成品，租约到期后第二个 worker 领取并只成功一次；超时重试到终止；取消不执行。
- [D4 池化与进程终止验证](docs/validation/d4-pool.md)：3 槽对 1 槽 2.26×（理想 3×，差额有解释）；1 s 超时切断了需要 30 s 的扫描；取消 1.86 s 到达；杀掉父进程后证据目录不再增长；接手后仍只落一行。
- [D4 子进程复用验证](docs/validation/d4-reuse.md) 中 4 个任务复用 1 个进程，总耗时从 12.25 s 降到 10.19 s，平均每单省 0.515 s。超时后丢弃该进程。
- [D3 历史打通验证](docs/validation/d3-history.md)：两次同输入扫描结论未变时不报变更；删掉一个依赖则报 `component_removed`；没有上一轮时回答 `no_previous_run` 而不是空 diff。
- [B5 审查修复与 C1 验证](docs/validation/b5-review-c1.md)：证据归属、指纹及私有来源修复；旧 version scope 快照需要重新扫描。
- [C2 标准报告验证](docs/validation/c2-standard-reports.md)：SARIF 2.1.0、CycloneDX 1.6，通过固定官方 schema 的离线校验；不宣称第三方导入已验收。
- [C3 历史、复用与基线验证](docs/validation/c3-incremental.md)：消失必须区分升级/撤回/上游不再返回/查询不完整，只有可比且完整的结果才确认修复。

</details>

## 扫描用法

```powershell
# 在线扫描：默认 scope=version，候选由上游按版本收窄
.venv/Scripts/python.exe -m sbom_scanner scan package-lock.json --public --json out/report.json --html out/report.html

# 只把白名单包名发往公共 OSV（默认一个都不发）
.venv/Scripts/python.exe -m sbom_scanner scan package-lock.json --public-file public-packages.txt

# PyPI 精确清单（.txt）；不安装目标依赖，白名单可用 PyPI:requests
.venv/Scripts/python.exe -m sbom_scanner scan tests/fixtures/pypi/requirements.txt --public --html out/pypi.html

# 标准报告，可与 JSON/HTML 同时输出
.venv/Scripts/python.exe -m sbom_scanner scan package-lock.json --public --sarif out/report.sarif.json --cyclonedx out/bom.cdx.json

# 离线重放：同一输入 + 同一证据清单，全程不联网
.venv/Scripts/python.exe -m sbom_scanner replay <manifest> --input package-lock.json --store data/osv-cache --html out/replay.html

# 限时复用：证据够新就不再查候选，报告写明数据年龄与复用窗口
.venv/Scripts/python.exe -m sbom_scanner scan package-lock.json --public --reuse-within 3600 --html out/report.html

# 与上一次报告比较：新增、消失（含原因）、升级各归各类
.venv/Scripts/python.exe -m sbom_scanner scan package-lock.json --public --baseline out/previous.json

# 查看已记录的扫描，按时间倒序
.venv/Scripts/python.exe -m sbom_scanner history

# 只列某个 lockfile 的历史（按文件 sha256 匹配）
.venv/Scripts/python.exe -m sbom_scanner history --for package-lock.json

# 读库里的历史（与文件历史同一张表、同一份 JSON 条目）
.venv/Scripts/python.exe -m sbom_scanner history --dsn $env:SBOM_DSN --limit 50

# 把这次在线扫描写进库，让 API 能读到（非在线结果会被拒绝并只告警）
.venv/Scripts/python.exe -m sbom_scanner scan package-lock.json --public --record --dsn $env:SBOM_DSN

# 用库里某次扫描当基线，而不是报告文件
.venv/Scripts/python.exe -m sbom_scanner scan package-lock.json --public --baseline-scan <scan_id> --dsn $env:SBOM_DSN
```

退出码是契约：`0` 覆盖完整且无受影响；`1` 覆盖完整但存在受影响；`2` 覆盖不完整（未查询/查询失败/解析不全/无法判定）；`3` 输入、用法或证据错误。覆盖不完整优先于“有漏洞”，避免把半份结果当成红绿闸门。

历史与复用只做一件事：**省掉重复的候选查询，同时把省掉这件事写进报告**。`--reuse-within` 为 0（默认）时一律重新查询；复用要求同一输入、同一工具版本、同一作用域与公共策略、同一证据目录，且上一次是覆盖完整的在线扫描。复用出的报告与原始报告指纹相同，差异只有 `scan.generated_at`、`mode=cached` 和 `scan.reuse`（含数据年龄），因此不会被读成“刚刚扫过”。

基线比较**不改变退出码**，只解释差异：`fixed_confirmed` 要求本次可比且覆盖完整、仍取到公告原文并本地判定落在区间外；只剩“上游不再返回”或“组件换版本”都不算修复。`upgrade_still_affected` 表示同一公告随升级跟到新版本，不是新增漏洞。基线只能来自 JSON 报告文件。

requirements 只扫描精确版本；markers 不按宿主求值、extras 不展开，包含文件/VCS/URL/非固定版本跳过并诊断。清单没有可信依赖图，因此始终 partial、退出 2，depth 为 null；不能把条件候选当成已安装组件。

标准报告保留三态、证据指纹及覆盖缺口。SARIF 的 warning 不代表 CVSS 严重级；CycloneDX 只标版本 affected/unaffected/unknown，不标“已证实可利用”。当前不导出完整依赖边，CycloneDX composition 为 incomplete。

不带 `--public` 或 `--public-file` 时不会发出任何包名，所有组件标记为“未查询”并返回 `2`——默认拒绝是刻意的，公共 OSV 只会收到显式允许的包名。

## 本机服务（D1）

PostgreSQL 只在本机回环上，用于保存扫描结果；API 与 CLI 共用同一扫描路径，所以两边不会给出不同结论。

```powershell
# 1) 起数据库（首次会拉镜像）
docker compose up -d

# 2) 安装可选依赖并启动 API（默认 127.0.0.1:8765，启动时自动迁移）
.venv/Scripts/python.exe -m pip install -e ".[postgres]"
.venv/Scripts/python.exe -m sbom_scanner.api --port 8765

# 3) 提交、查询、下载（另开终端）
curl.exe -s http://127.0.0.1:8765/healthz

curl.exe -s -X POST http://127.0.0.1:8765/v1/scans `
  -H "Content-Type: application/json" -H "Idempotency-Key: demo-1" `
  --data-binary "@scan-request.json"

curl.exe -s http://127.0.0.1:8765/v1/scans/<id>/report?format=html -o report.html
```

提交体是 `{"name": "package-lock.json", "content": "<文件全文>", "public": true}`；`public` 缺省为 false，与 CLI 的默认拒绝一致。带同一个 `Idempotency-Key` 重复提交且内容相同会返回原扫描（`idempotent_replay: true`），内容不同则 `409`。错误体统一为 `{"error": {"code": "..."}}`。

`/v1/scans` 是同步扫描：提交会等到扫描结束。需要排队时用 `/v1/jobs`，它返回 `202` 与任务 id，由 worker 领取：

```powershell
# 起一个 worker（先迁移，租约 60 s）；--slots 决定同时跑几个任务
.venv/Scripts/python.exe -m sbom_scanner.worker --migrate --lease 60 --slots 2

# 提交排队任务、轮询、取消
curl.exe -s -X POST http://127.0.0.1:8765/v1/jobs -H "Content-Type: application/json" `
  --data-binary "@job-request.json"
curl.exe -s http://127.0.0.1:8765/v1/jobs/<id>
curl.exe -s -X POST http://127.0.0.1:8765/v1/jobs/<id>/cancel
```

`job-request.json` 与扫描体相同（`{"name": "...", "content": "...", "public": true}`），也可换成仓库来源：`{"repo": {"url": "https://github.com/org/proj.git", "ref": "main", "path": "package-lock.json"}}`。仓库只支持 `http/https/file`；私有仓库把令牌放进 worker 环境变量 `SBOM_GIT_TOKEN`。仅对 `SBOM_GIT_HOST` 指定的单一主机（默认 `github.com`）的 HTTPS 443 注入凭据，并禁止带令牌重定向。URL 不可含账号、密码、查询串或片段。

一个任务只会有一个结果：worker 每次写回都带着租约令牌，被接管之后旧 worker 的写匹配 0 行，结果作废。

扫描跑在子进程里、租约与写回留在父进程，所以超时和取消能真的把工作停掉（`--runner local` 退回线程执行，那时只能放弃）。子进程按槽复用：一个槽第一次领取任务时起一个 `--serve` 子进程，之后每单只写一行信封、收一行回执，导入成本不再按任务支付；`--no-reuse` 可退回"一单一个进程"（只为测量用）。两者共吃 OSV 的并发预算：`--slots × 每任务 workers > 64` 时启动就会告警。

## 历史与版本对比（D3）

`scans` 表本身就是历史。API 把它读成列表与差分，CLI 从同一张表读历史、也能把结果写回去——两边用同一份差分实现（`baseline.compare_views`），所以对“发生了什么变化”只可能有一个答案。

```powershell
# 列表：键集分页，?input_sha256= 只列某个 lockfile、?status=/?mode=/?scope= 过滤
curl.exe -s "http://127.0.0.1:8765/v1/scans?limit=20"
curl.exe -s "http://127.0.0.1:8765/v1/scans?input_sha256=<sha>&limit=5"

# 差分：不带 against 就用同一输入的上一条
curl.exe -s "http://127.0.0.1:8765/v1/scans/<id>/diff"
curl.exe -s "http://127.0.0.1:8765/v1/scans/<id>/diff?against=<earlier_id>"
```

三条规则值得记住：

- **没有上一轮不是错误。** 返回 `200` + `diff: null` + `reason: "no_previous_run"`。空 diff 会被读成“什么都没变”，`404` 会被读成“扫描不存在”，两者都是错的。
- **默认基线只来自同一输入。** `input_sha256` 相同、`(created_at, id)` 严格更早的最近一条；不同 lockfile 不会被悄悄拿来比较，显式 `?against=` 才是调用方的选择。
- **差分不改退出码。** 它解释变化，不做闸门——新增受影响本来就已经是退出码 1。

`against` 指向自己 → `400 baseline_is_current`，指向不存在的扫描 → `404 baseline_not_found`，格式不是 64 位十六进制 → `400 invalid_against`。分页游标是不透明串（`created_at` + `id`），传坏 → `400 invalid_cursor`。

CLI 侧：`history --dsn` 与文件历史打印同样的列、导出同样的 JSON 条目；`--record` 把在线扫描写进库（`cached`/`offline` 会被拒绝，只留 warning）；`--baseline-scan` 用库里的旧扫描当基线。`--reuse-within` 仍然只读本地历史目录，不会因为库里有新结果就跳过查询。

## Python 开发与测试

Python 3.13；运行依赖 packaging、semver、packageurl-python 固定在 pyproject.toml，开发依赖固定在 requirements-dev.txt。

```powershell
python -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements-dev.txt
# 在含花括号的沙箱临时路径环境中，使用项目内构建临时目录。
New-Item -ItemType Directory -Force .build-tmp | Out-Null
$env:TEMP = (Resolve-Path .build-tmp).Path
$env:TMP = $env:TEMP
.venv/Scripts/python.exe -m pip install --no-index --no-build-isolation -e .
.venv/Scripts/python.exe -m unittest discover -s tests -v
.venv/Scripts/python.exe -m coverage run --branch --source=sbom_scanner -m unittest discover -s tests -q
.venv/Scripts/python.exe -m coverage report -m
```

模型契约见 [.trellis/spec/backend/model-contracts.md](.trellis/spec/backend/model-contracts.md)。
当前未配置独立 linter/type-checker，不将编译检查表述为静态类型检查。

[CI 工作流](.github/workflows/ci.yml) 的测试、覆盖率门槛和历史证据复核已在本机通过。覆盖率下限 90%。先通过环境变量 `SBOM_TEST_DSN` 指向专用 PostgreSQL 测试库。

```powershell
.venv/Scripts/python.exe tools/ci_local.py --dry-run
.venv/Scripts/python.exe tools/ci_local.py
```

`tools/ci_local.py` 从工作流读取命令。缺少 DSN 或无法连接时拒绝执行，以免数据库用例被静默跳过。现有环境中的本机检查未覆盖 GitHub 托管环境、安装和缓存。

## 文档

- [完整设计与逐文件计划](sbom-project-plan.md)
- [三分钟演示脚本](docs/demo.md)
- [评测说明（E1）：样本、协议、数字与局限](docs/evaluation.md)
- [E2 本地复现：CI 的三条步骤与规则 5 的实战检验](docs/validation/e2-ci.md)
- [E1 硬性规则变更说明](docs/changes/2026-12-13-e1-rules.md)：这次加的 8 条规则，每条改前/改后、为什么、怎么验
- [设计决策](docs/decisions.md)
- [Trellis 安装、验证与回退](docs/trellis-setup.md)

## 开发工具

Trellis 固定为 npm 开发依赖。Node.js 还用于 npm 版本规则和双工具评测，常规扫描无需 Node.js。

```powershell
npm.cmd ci --ignore-scripts
npm.cmd run trellis -- --help
```

各 AI 工具共享规范。平台生成与宿主验证状态详见接入文档。

## 版权与许可

Copyright (c) 2026 [returnto10](https://github.com/returnto10)

原创代码与文档采用 [MIT 许可证](LICENSE)。允许使用、修改、分发及商用，复制全部或实质性部分时请保留版权与许可声明。依赖清单、公告、标准文件及其他第三方材料另见[第三方声明](THIRD_PARTY_NOTICES.md)。

扫描结论取决于输入、查询覆盖和公告快照。未命中不能证明依赖安全。私有项目的使用边界见[安全说明](SECURITY.md)。
