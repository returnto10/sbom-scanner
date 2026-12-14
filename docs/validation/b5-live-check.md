# B5 验证记录：CLI、JSON/HTML 与离线重放

日期：2026-12-10。环境：Windows、Python 3.13、项目 `.venv`，单机单出口，未注入限流或丢包。

## 一、样本

| 样本 | 内容 | 用途 |
|---|---|---|
| `docs/validation/b5-demo-lock.json` | 4 个安装实例 / 3 个组件：`express@4.17.1`、`lodash@4.17.20`（顶层与 express 下各一份）、`minimist@1.2.0` | 已知存在公告，验证结论、路径、双格式报告 |
| 项目自身 `package-lock.json` | 58 个实例 / 57 个组件（Trellis 开发依赖树） | 验证大体量、真实解析诊断与“干净”路径 |

## 二、在线扫描

```powershell
.venv/Scripts/python.exe -m sbom_scanner scan docs/validation/b5-demo-lock.json --public `
  --store data/b5-demo-store --json docs/validation/b5-report.json --html docs/validation/b5-report.html
```

- 耗时 3.8 s，**1 次候选 POST + 8 次详情 GET**（按证据对象计数：1 个 `querybatch` 快照、8 个 `/v1/vulns/*` 快照、3 个组件结果、1 份扫描清单）。
- 退出码 **1**（覆盖完整且存在受影响）。
- 结论：8 条受影响、0 无法判定、0 不受影响。

| 组件 | 公告 | 修复候选 |
|---|---|---|
| `express@4.17.1` | `GHSA-qw6h-vgh9-j6wx` | 4.20.0、5.0.0 |
| `express@4.17.1` | `GHSA-rv95-896h-c2vc` | 4.19.2、5.0.0-beta.3 |
| `lodash@4.17.20` | `GHSA-29mw-wpgm-hmr9` | 4.17.21 |
| `lodash@4.17.20` | `GHSA-35jh-r3h4-6jhm` | 4.17.21 |
| `lodash@4.17.20` | `GHSA-r5fr-rjxr-66jc` | 4.18.0 |
| `lodash@4.17.20` | `GHSA-xxjr-mmjv-4gpg` | 4.17.23 |
| `minimist@1.2.0` | `GHSA-vh95-rmgr-6w4m` | 1.2.3 |
| `minimist@1.2.0` | `GHSA-xvch-5gv4-984h` | 1.2.6 |

同一 `lodash@4.17.20` 的两个安装位置合并为一个组件、一次查询，报告中保留两条实例路径（深度 0 与 1）。`lodash` 出现在 `express` 下时深度为 1，说明路径来自最短路径计算而非安装层级猜测。

修复候选来自公告的 `fixed` 端点，本项目不核对上游是否真的发布过该版本（`GHSA-r5fr-rjxr-66jc` 的 4.18.0 即属此类），也不代表业务兼容。

## 三、离线重放

```powershell
.venv/Scripts/python.exe -m sbom_scanner replay 191da4bc2cb851e13ecef7c7b2afd1c911da96050a520972e7140619f7dc1bda `
  --input docs/validation/b5-demo-lock.json --store data/b5-demo-store `
  --json docs/validation/b5-replay.json --quiet
```

- 退出码 **1**，与在线一致。
- 报告指纹相同：`191da4bc…`（`b5-report.json` 与 `b5-replay.json` 的 `scan.id` 相等）。
- 两份 JSON 除 `scan.mode`（online/offline）与 `scan.generated_at` 外**逐字段相同**。
- 单测 `test_replay_never_touches_the_network` 在重放期间把 `socket.socket` 替换为直接抛错，仍然通过，证明重放路径不建立任何连接（重放根本不会构造客户端）。
- 重放先校验 `input.sha256`，输入被改动即 `input_changed`；再校验组件集合与清单一致，不一致即 `manifest_component_mismatch`。

## 四、退出码实测

| 场景 | 命令要点 | 退出码 |
|---|---|---|
| 完整、无受影响 | `clean-lock.json`（`left-pad@1.3.0`） | **0** |
| 完整、有受影响 | 演示样本 | **1** |
| 未声明公开范围（全部未查询） | 演示样本，不带 `--public` | **2** |
| 输入版本不支持 | `lockfileVersion: 1` | **3** |
| 用法错误 | `--workers 99` | **3** |

覆盖不完整优先于“有漏洞”：`--public-file` 只放行 `lodash` 时，即使 lodash 命中 4 条公告，仍返回 2，因为 `left-pad` 完全没查。这条在 `test_public_file_allows_only_listed_packages` 中固定。

## 五、项目自身 lockfile

```powershell
.venv/Scripts/python.exe -m sbom_scanner scan package-lock.json --public --store data/osv-cache-b5 --quiet
```

- 2.3 s、58 实例 / 57 组件、1 次候选 POST、0 次详情 GET、**0 条公告**、退出码 **2**。
- 退出码 2 来自解析诊断 `unsupported_peer_or_workspace: node_modules/@inquirer/external-editor`，不是网络失败。
- 这棵树是 Trellis 的开发依赖，按版本收窄后确实没有命中公告；但“0 条候选”是上游预筛的结果，**不能**解释为“这些包永远安全”。

## 六、HTML 报告

- 单文件约 10 KB，仅内联 `<style>`，无 `<script>`、`<link>`、`<iframe>`、`src=` 与任何 `http(s)://` 地址（单测 `test_html_is_self_contained`）。
- 所有动态字符串经 `html.escape(quote=True)`：把组件版本写成 `1.0.0"><script>alert(1)</script>` 时，输出只有转义形式，原始标签不出现（`test_html_escapes_every_stored_string`）。
- 1280×1600 无头 Chrome 渲染检查：覆盖横幅、计数卡、结论表、组件表、方法说明均正常，无重叠或溢出；截图见 `docs/validation/b5-report.png`。
- 报告展示两类指纹：`报告指纹`（输入＋配置＋证据＋判定）与`结论摘要`（只含判定），用于区分“证据刷新但结论不变”和“结论真的变了”。

## 七、测试与覆盖率

- `unittest`：**154 项全绿**（B4 后 113 项 + B5 41 项）。
- B5 覆盖：退出码四态、覆盖优先于结论、公开白名单与默认拒绝、重复实例合并、深度与路径、撤回公告判为无法判定、解析部分覆盖、空 lockfile、指纹与结论摘要语义、重放一致性/零网络/输入变更/组件不符/证据缺失/哈希合法但内容不可用、清单字段校验、HTML 转义与自包含、摘要截断、`python -m` 入口。
- `coverage.py 7.10.6` 分支覆盖：全项目 **96%**，`scanner.py` 95%、`cli.py` 93%、`report/html.py` 95%。原始数据见 `docs/validation/b5-coverage.json`。

## 八、边界与未做

- 只验证了 npm lockfile；PyPI 清单是 C1，不在本轮声明范围内。
- HTML 只在 1280 宽与浅色主题下目检，未做移动端、深色主题截图与可访问性审计（深色主题仅有 `prefers-color-scheme` 规则）。
- 报告不含 CVSS/严重级：OSV 的 severity 字段尚未解释，当前只有三态判定，不臆造等级。
- 没有把公告正文嵌入报告或 JSON，证据仍在快照库；报告离开 `--store` 就不能独立审计，这是有意的体积取舍。
- 未做限流、断网、超时注入下的 CLI 行为实测（B4 已在客户端层验证，CLI 只消费其状态）。
- `data/` 下的证据库与截图之外的临时产物不入库。

## 九、复现

```powershell
# 在项目根目录执行
PYTHONPATH=src .venv/Scripts/python.exe -m unittest discover -s tests
rm -rf data/b5-demo-store
PYTHONPATH=src .venv/Scripts/python.exe -m sbom_scanner scan docs/validation/b5-demo-lock.json --public `
  --store data/b5-demo-store --json docs/validation/b5-report.json --html docs/validation/b5-report.html
PYTHONPATH=src .venv/Scripts/python.exe -m sbom_scanner replay <上一步输出 evidence.manifest> `
  --input docs/validation/b5-demo-lock.json --store data/b5-demo-store `
  --json docs/validation/b5-replay.json --quiet
```

在线公告会随时间变化：重跑时条数与修复候选可能不同，脚本与文档只断言结构与一致性，不写死公告编号。
