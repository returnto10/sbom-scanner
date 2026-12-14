# SBOM 实施方案（已批准）

批准日期为 2026-12-09。A1—A3 已完成项目侧接入，B1—B5、C1—C3、D1—D4 已实施。E1、E2 已有本地验证，剩余验收及修订见 [交付复核](docs/validation/delivery-audit.md)。
旧方案完整保存在 Git 基线 `e414781`，可用 `git show e414781:sbom-project-plan.md` 查看。

## 1. 目标、范围、非目标

Windows 本机个人工具与面试演示项目：从仓库得到可追溯的依赖/漏洞报告、历史变化和可复现评测。所有指标必须有原始记录，不预填成绩。

- 首个闭环：本地 npm package-lock v2/v3 → OSV 候选 → 影响判定 → JSON/HTML。
- 完整一期：PyPI 精确版本 requirements 清单、SARIF/CycloneDX、历史/缓存/基线、本机 API、可恢复任务、CI 与评测。
- 默认 Python 3.13，B1 锁定依赖并验证；CLI 不依赖 Docker，服务阶段引入 PostgreSQL。
- 不做 Maven/Yarn/pnpm/Poetry 全量支持、SAST、可达性分析、自建漏洞库、自动升级 PR、多租户或公开服务。
- 不执行被扫描项目脚本，不自动安装其依赖。PyPI 清单扫描不声称完整还原依赖图。
- UI 仅单文件 HTML 报告及 API 文档。D 阶段使用 PostgreSQL 版本化迁移。

## 2. 旧方案审查与取舍

| 问题 | 影响 | 新设计 |
|---|---|---|
| 已缓存 max(modified) 当全局水位 | 发现不了新增漏洞 | 在线重查候选，离线固定快照 |
| 按版本查询后再判定 | 无法独立评估本地召回 | 候选与判定分离，固定候选快照测本地逻辑 |
| 安装路径层级当依赖深度 | hoisting 后关系失真 | 按依赖声明与安装位置解析引用，再算最短路径 |
| 按坐标过早合并节点 | 丢失多个安装实例的上下文 | Component 与 Occurrence 分离 |
| versions 覆盖 ranges | 可能遗漏受影响集合 | 按 OSV 规范合并 |
| 忽略 limit/撤回/未知类型 | 不确定结论被当成安全 | 三态判定及证据 |
| 固定断言实时漏洞数量 | 情报更新导致测试失效 | 离线 fixture 固定，在线测试检查接口合同 |
| 首期 Redis/数据库/多格式同时上 | 首个成果过晚、调试面大 | 核心 CLI 先行，PostgreSQL 后置，Redis 暂缓 |
| 两工具并集当完整真值 | 双方共同漏报不可见 | 独立标注集＋对照差异核验 |

版本比较采用成熟库，本项目实现生态适配、区间解释、证据和测试；不手写完整包管理器。
当前没有旧 task-center 等组件，不能计入直接复用。原文档的实测与已实现声明需重新验证。

## 3. 核心设计

流程：输入发现 → 解析 → 组件/实例图 → OSV 候选或快照 → 判定 → 报告 → 历史/基线。
核心不依赖 Web/数据库，CLI 与 API 调用同一扫描服务。

### 数据契约

- Component：生态、归一化名称、版本、来源、purl。
- Occurrence：组件所在文件、安装位置、项目上下文。
- DependencyEdge：实例之间的已知引用，未知关系不补造。
- AdvisorySnapshot：原始公告、来源、获取时间、内容哈希。
- Finding：组件、公告、affected/not_affected/unknown、证据、出现位置。
- ScanRun：输入指纹、配置、工具版本、数据快照、阶段和覆盖状态。

执行成功与覆盖完整分开。非法版本、缺失公告、未知范围不能返回安全。
处理 introduced=0、fixed、last_affected、limit、多区间、显式版本、撤回。
fixed 只是升级候选，需核对其他已知范围，不保证业务兼容；last_affected 不臆造下一版本。

### 候选与缓存

候选适配器默认按“包 + 版本”取公告，`scope='package'` 保留按包全量取作为审计模式。实测（8 个公开包，2026-12）候选条数减少约 72%（未测召回损失），5/8 落到个位数，`tensorflow@2.8.0` 仍 259 条——再压只能靠丢弃真实结论，不接受。

候选查询按 `batch_size`（≤1000，上游硬上限）合批：11 个组件从 11 次 POST 降到 1 次，候选集合不变；一条被上游拒绝的查询用二分定位，多花 log2(N) 次而不是整批重来，定位后只对该组件退回按包取。批内 `results` 与 `queries` 长度不符时整批作废，不做位置猜测。

详情没有批量接口，因此按 `workers`（默认 8、上限 32）并发 GET，在飞窗口固定为 `workers*2`：只限制在飞数量、不限制等待，慢公告只增延迟不堵队列。顺序按公告编号组装，与完成顺序无关；429 设置一个所有 worker 共享的冷却窗口（`Retry-After` 上限 30s），避免各自撞墙。OSV 文档称“当前无速率限制”，故并发度是礼貌性选择，429 处理属防御。

合批后 `query_snapshots` 是多条查询共享的证据指针，**不能**再用它按组件归因候选；按组件统计只能看 `advisory_snapshots`。

上游按版本过滤属于**上游匹配**，因此 `FetchResult.scope` 必须带出：`version` 表示候选已被上游收窄，短列表不再是“该版本没有更多漏洞”的证据，也不能当作独立本地召回。本地版本比较器读不懂的版本（`git+`、四段号、`^1.2.3` 之类范围写法）不发预筛，改按包取并记 `notes`；上游 400 时一次性放宽重取，记 `version_prefilter_rejected`。`notes` 只描述“变更宽”，不得把状态写成 `partial`。

解析缓存键包含输入集合（含相关 manifest）、内容哈希、解析器版本和配置。
在线默认重查候选，复用未变详情；快速缓存模式显示 TTL/数据时间。
离线快照可复现，不声称最新。完整结果复用需匹配输入、工具、配置及快照指纹。

### 基线与服务

漏洞消失区分：包移除、升级、公告撤回、覆盖缩小、查询失败。仅可比且完整结果才确认修复。

实现（`baseline.py`）把“消失”拆成十二类，`fixed_confirmed` 只在两次运行可比（工具/作用域/公共策略一致）、本次覆盖完整、该组件查询完整、且仍取到公告原文并由本地判定落在区间外时出现。`component_upgraded`（换版本后该公告不再适用）、`advisory_missing`（上游不再返回）、`withdrawn`（公告撤回）、`lookup_incomplete` 一律**不算**修复。同一公告随升级跟到新版本的，单列 `upgrade_still_affected`，避免升级被读成“新增漏洞”。差分只进报告不进退出码：新增受影响必然已是 affected，退出码本来就是 1；“消失未确认”保持警告，不把构建变绿。

历史与复用（`cache.py`）只做“省掉重复候选查询并把这件事写进报告”：历史每个 scan.id 一份完整载荷（原子写入，只记录在线扫描）；复用要求同输入、同工具版本、同作用域与公共策略、同证据目录，且上一次覆盖完整、年龄在窗口内。上一次是 partial 时**不得**回退到更旧的 complete——那会把“上次没查全”藏起来。复用出的报告与原始报告指纹相同，差异只有生成时间、`mode=cached` 与 `scan.reuse`（含年龄/窗口），HTML 与摘要都写明“未重新查询候选”。

服务默认仅本机监听。PostgreSQL 事务领取＋租约＋心跳＋执行令牌，阻止旧 worker 回写。
网络并发、超时、重试次数和退避有界；阶段恢复验证产物和输入指纹，不只保存阶段名。
暂不引入 Redis；未来确需外部队列时另立 outbox/投递一致性设计。

### CLI 与报告

CLI 直接调用同一扫描服务，不依赖 Web 与数据库；`python -m sbom_scanner` 与安装后的 `sbom-scanner` 等价。

退出码固定为契约：0 覆盖完整且无受影响，1 覆盖完整但存在受影响，2 覆盖不完整（未查询、查询失败、解析不全、无法判定），3 输入/用法/证据错误。覆盖优先于结论，半份结果不会被当成红绿闸门。

JSON（`sbom.scan/v1`）是机器可读产物：输入指纹、配置、逐组件查询状态、逐公告判定与证据指针、汇总计数。HTML 为单文件，无外部脚本、样式、字体与链接，所有动态字符串转义后输出。

在线扫描把每个组件的 `FetchResult` 与一份“组件→结果”的清单写入快照库；离线重放只读该清单。重放先校验输入哈希必须逐字节一致，再校验组件集合与清单一致，因此“拿旧证据配新依赖”会被拒绝而不是给出错位结论。

报告指纹覆盖输入、配置、证据与判定；结论摘要（verdict digest）只覆盖判定，用来区分“证据刷新但结论不变”和“结论真的变了”。

### 私有仓库

先本地检出目录，后 Git URL 并复用已有认证。私有包默认不向公共 OSV 发送名称，可配置公共包白名单。
限制文件大小、目录遍历和工作目录；不执行目标代码，日志不含令牌，HTML 转义。
公开评测样本不含私有路径、仓库内容和内部包名。

## 4. 验证目标（不是当前成绩）

- 标注样本的组件和边完全一致，不支持输入显式报告。
- 边界/撤回/异常 fixture 全通过；关键判定模块分支覆盖率目标 ≥90%。
- 相同输入/配置/快照得到语义一致报告。
- 新增、修改、撤回公告正确更新结论。
- 超时、终止、重复领取不丢任务、不重复结果，旧 worker 无法污染结果。
- 100/1000/5000 组件；冷缓存、热缓存、公告更新每场景至少 30 次，记录 P50/P95、内存、请求数和运行环境。
- 先 10 个真实仓库＋10 个构造样本，固定提交、快照与工具版本。未知样本单列。
- 独立标注集测 precision/recall；工具对照测一致性并人工核验差异。单元测试离线，在线检查独立。

## 5. implementation plan

路径相对项目根；每项先定义断言/fixture/验收，再实施。表格保留原定实施顺序。

| 步骤 | 文件 | 原因与具体工作 | 验证 | 前置 |
|---|---|---|---|---|
| A1 | README.md, sbom-project-plan.md, docs/decisions.md | 保留旧历史、固定设计、修正路径与能力声明 | 需求映射验收项 | 设计批准 |
| A2 | .gitignore, .gitattributes, package.json, package-lock.json, docs/trellis-setup.md | Git 基线、工具版本和回退 | 无秘密入库、版本/完整性可追踪 | A1 |
| A3 | .trellis/, AGENTS.md, .agents/skills/, 各平台配置 | 初始化官方平台、填规范/任务/授权边界 | CLI、中文内容、规范引用；生成与宿主实测分开 | A2 |
| B1 | pyproject.toml, src/sbom_scanner/models.py, tests/test_models.py | 包骨架、锁依赖、模型/错误契约 | 无效版本、未知来源、部分覆盖 | 检查点 A＋执行批准 |
| B2 | src/sbom_scanner/parsers/npm.py, src/sbom_scanner/graph.py, tests/test_npm.py | v2/v3 组件/实例边/最短路径 | 提升安装、多版本、重复实例、循环、链接、缺失信息 | B1 |
| B3 | src/sbom_scanner/judge/versions.py, src/sbom_scanner/judge/ranges.py, tests/test_judge.py | 三态判定、证据、候选修复 | 0/端点/多区间/预发布/非法与未知 fixture | B1 |
| B4 | src/sbom_scanner/vulndb/osv.py, src/sbom_scanner/vulndb/snapshot.py, tests/test_osv.py | 候选分页、详情缓存、证据、私有包过滤 | 超时、重试上限、部分失败、撤回、online smoke | B1,B3 |
| B5 | src/sbom_scanner/cli.py, src/sbom_scanner/scanner.py, src/sbom_scanner/report/html.py, tests/test_cli.py | CLI/JSON/HTML/在线离线 | 成功/漏洞/错误/部分失败退出码，HTML 转义 | B2—B4 |
| C1 | src/sbom_scanner/parsers/pypi.py, tests/test_pypi.py | 精确版本清单、未知路径不猜测 | 名称、markers、extras、续行、非固定和 VCS | B5 |
| C2 | src/sbom_scanner/report/sarif.py, src/sbom_scanner/report/cyclonedx.py, tests/test_reports.py | 标准报告、稳定引用 | 固定 schema 校验，不虚构行号 | B5,C1 |
| C3 | src/sbom_scanner/cache.py, src/sbom_scanner/baseline.py, tests/test_incremental.py | 历史/复用/变化原因 | 依赖不变新增漏洞、配置变化、撤回、失败、范围缩小 | C2 |
| D1 | src/sbom_scanner/api.py, src/sbom_scanner/storage.py, migrations/, compose.yaml | PostgreSQL、本机 API、版本化迁移 | 提交/查询/下载/幂等/失败/空库升级 | 检查点 C、Docker |
| D2 | src/sbom_scanner/worker.py, src/sbom_scanner/collector/git.py, tests/test_recovery.py | 租约/心跳/令牌/重试/Git 认证 | 终止、重复领取、过期回写、认证失败、超时 | D1 |
| D3 | src/sbom_scanner/baseline.py, src/sbom_scanner/storage.py, src/sbom_scanner/api.py, src/sbom_scanner/cli.py, tests/test_history.py | 库历史的分页/过滤/上一条、一份差分、CLI 读库与入库 | 同一输入多轮、无上一轮、跨输入显式对比、坏游标、非在线结果入库 | D2 |
| D4 | src/sbom_scanner/worker.py, tests/test_pool.py | K 槽池化、子进程执行器（按槽复用）、硬停超时/取消、关闭重入队列 | 超时真终止、取消真停止、父死子退、接手只落一行、槽位标签、一单多次复用 | D2 |
| E1 | benchmarks/manifest.json, tools/benchmark.py, docs/evaluation.md | 固定样本/分母/运行条件，测量并核验差异 | 原始数据可复算，注明工具对照局限 | C3；恢复评测需 D2 |
| E2 | .github/workflows/ci.yml, docs/demo.md, README.md | Windows CI、离线回归、演示/发布材料 | 新环境复现、三分钟演示、指标可追溯 | E1 |

B5 已完成（2026-12-10），证据见 `docs/validation/b5-live-check.md`。
C1 已完成（2026-12-12）：精确清单在线/离线共用编排；条件未求值、无依赖图、覆盖 partial；B5 证据绑定修复使旧 version scope 快照需要重新扫描。
C2 已完成（2026-12-12）：SARIF 2.1.0/CycloneDX 1.6、稳定引用、离线官方 schema 校验。完整图未导出，不把版本命中提升为可利用性结论。
C3 已完成（2026-12-12）：扫描历史、限时复用（同一输入/工具/配置/证据目录 + 完整在线前次）、基线差分十二类原因；复用不改指纹只标注年龄，差分不改退出码。
D1 已完成（2026-12-13）：PostgreSQL 落库 + 版本化迁移（校验和、空库一次建全）+ 本机 API（提交/查询/下载/幂等）；同步扫描，202 留到 D2 有 worker 再谈。证据见 `docs/validation/d1-local-api.md`。
D2 已完成（2026-12-13）：`jobs` 队列（`FOR UPDATE SKIP LOCKED` 领取）、租约+心跳、令牌栅栏写回、重试退避、取消、超时放弃、Git 取件与凭据注入；`/v1/jobs` 发 202。证据见 `docs/validation/d2-recovery.md`（含扫描途中 kill worker 的实测）。
D4 已完成（2026-12-13）：worker 池化（`--slots`，默认 2）+ 子进程执行器——父进程独占租约与写回，超时/取消 = `kill()`，关闭走 `worker_shutdown`（可重试）。并发仍是队列的 `FOR UPDATE SKIP LOCKED`，无迁移。证据见 `docs/validation/d4-pool.md`。

D4-P2 已完成（2026-12-13）：子进程按槽复用——一个槽一个常驻 `--serve` 子进程，每单一行信封进、一行回执出，结果仍走文件；只有拿到干净回执的子进程才留到下一单。冷启动从"每任务 0.84 s"降到"每槽一次"，就绪握手也让超时预算不再含导入。证据见 `docs/validation/d4-reuse.md`。
E1 采用 10 个真实仓库和 10 个构造样本，冻结 OSV 响应。2026-12-14 修复合批证据、窗口探针、逐次核验及记录保护。早期 3 次重复与旧版 30 次漂移记录仅用于诊断。公告更新和全矩阵每场景 30 次仍未完成，见 [评测说明](docs/evaluation.md)。

2026-12-14 追加 [固定候选准确率评测](docs/validation/accuracy.md)。公告正文组 146 项，独立编写的规则组 49 项，另有 npm 版本库交叉复核。已追加 [npm audit 受控对照与历史回放](docs/validation/pipeline.md)，124 项工具结果相同，16 项符合历史交集。跨来源盲审和更大规模的端到端召回率仍待验证。
D3 已完成（2026-12-13）：库历史 `GET /v1/scans`（键集分页 + 输入/状态/模式/范围过滤）与 `GET /v1/scans/{id}/diff`（默认同输入上一条，`?against=` 显式）；CLI 的 `history --dsn`/`--for`/`--record`/`--baseline-scan` 与 API 共用 `compare_views`，一份差分两侧同答。证据见 `docs/validation/d3-history.md`。
E2 本地可复现（2026-12-14）：`tools/ci_local.py` 读 `ci.yml` 本身，按原文件执行三条 `run:` 步骤——581 项测试全跑（0 跳过）、覆盖率 96%（下限 90）、已提交 E1 记录 140/140；`uses:` 两步与安装步骤跳过。**仍未在 runner 上跑过**（无 remote）。同一次检验把规则 5 驳回过一次：单点探针 920 µs 放行了，十二分钟后同一台机器 1306–2081 µs，那次冷跑是基线的 1.4 倍——于是改成三次取最差，`test_a_lull_between_samples_does_not_open_the_gate` 钉住。证据见 `docs/validation/e2-ci.md`。

检查点 A：工具规范接入后停止。B：npm 闭环演示。C：缓存正确性与收益。D：故障注入。E：公开数据、能力及指标审核。

## 6. Trellis 与风险

Trellis 0.6.17 作为项目 npm 开发依赖，与 Python 业务分离；共享 .trellis/spec 和技能。
配置该版本官方平台集合。配置生成不等于宿主验证；先验 Codex/Claude Code，缺宿主或授权时登记待验证。
“设计批准→实施批准→测试→review”优先于默认自动流程。不自动安装所有宿主、启用代理、推送远程。

- 范围过大：固定格式、每个检查点独立交付，复杂 workspace/peer 无法保证时降级。
- API 波动：固定快照保证演示，在线能力单独验收。
- 缓存漏报：新增漏洞必须是回归场景。
- 全工具兼容：按固定版本、平台分别登记，不承诺未知工具。
- 私有泄露：过滤、脱敏、公开样本审查。
- 时间：不沿用未经验证的六周承诺，按可交付检查点推进。

## 7. 来源

- https://github.com/mindfold-ai/Trellis
- https://docs.trytrellis.app/start/install-and-first-task
- https://docs.trytrellis.app/advanced/multi-platform
- https://ossf.github.io/osv-schema/
- https://google.github.io/osv.dev/api/
- https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/
