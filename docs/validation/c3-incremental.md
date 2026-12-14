# C3 历史、复用与基线验收

日期：2026-12-12。基线 `32644cb`（C1 已提交）。本轮完成 C2 标准报告与 C3 增量能力，均未推送、未上传第三方服务。

## 交付

- `cache.py`：扫描历史（每个 scan.id 一份完整报告载荷，原子写入）＋**有时限的复用决策**。
- `baseline.py`：与旧报告逐（组件，公告）比对，把每一种“消失”拆成独立原因。
- CLI：`scan --reuse-within SECONDS`、`scan --baseline PATH`、`replay --baseline PATH`、`history` 子命令；`--history-dir` 默认取证据目录的兄弟目录。
- `scanner.py`：`ScanReport.reuse`、`ScanReport.baseline` 两个说明性字段，**均不进报告指纹**。
- 报告：JSON 增加 `scan.reuse` 与 `baseline` 块；HTML 增加“与基线比较”小节与复用提示；SARIF/CycloneDX 不改结论，仅在 provenance 里反映 `mode=cached`。

本条目产物：`c3-baseline.json` / `c3-baseline.html`（在线基线）、`c3-cached.json`（复用报告）、`c3-diff.json` / `c3-diff.html` / `c3-diff.png`（基线差分）、`c3-lock-b.json`（升级后的输入）、`c3-evidence/`（19 个证据对象）、`c3-coverage.json`（覆盖率原始数据）。

## 复用的边界（每条都有对应测试）

| 条件 | 不满足时 | 状态码 |
|---|---|---|
| `--reuse-within > 0` | 正常重新查询 | `disabled` |
| 历史中存在同输入 | 正常重新查询 | `no_history` / `input_changed` |
| 上一次是**在线**扫描 | 不复用 | `previous_not_online` |
| 工具版本相同 | 不复用 | `tool_changed` |
| 作用域与公共策略相同 | 不复用 | `config_changed` |
| 证据目录相同（否则清单不在此处） | 不复用 | `store_changed` |
| 上一次覆盖**完整** | 不复用 | `previous_incomplete` |
| 0 ≤ 实际年龄 ≤ 窗口（比较时保留小数秒） | 不复用 | `expired` |

2026-12-14 复核补充。历史按真实时间排序，未来时间、同一最新时刻存在部分结果、损坏或文件名与身份不符的记录均阻止复用。由于损坏条目无法确定归属，可能影响其他输入的命中率。缓存重放后还核对扫描 ID 和语义配置，证据错位时返回错误。只有同生态同名且唯一移除、唯一新增的版本才能配对。新增并存版本不作为升级，未知状态不能报作仍受影响。

设计取舍：

- **不复用更旧的干净结果**。同一输入的上一次是 partial 时，绝不能回退到更早的 complete——那会把“上次没查全”藏起来。
- **只记录在线扫描**。offline/cached 报告是复现既有结论，不产生新证据，`record_report` 直接拒绝（`not_recordable`）。
- **复用不产生新指纹**。cached 报告与原始在线报告的 `scan.id`、`verdict_digest` 完全相同，差异只有 `generated_at`、`mode` 和 `scan.reuse`；否则“同一份证据”会分裂成两个身份。
- **年龄与窗口进报告**，HTML 顶部与“方法与限制”都写明“没有重新查询候选，不包含该时间点之后的新公告”。复用不能被读成“刚刚扫过”。
- 历史写入失败只告警（`warning: history not recorded`），不影响扫描结论与退出码。

## 变化原因的分类

`fixed_confirmed` 是唯一敢说“修好了”的类别，条件是：两次运行**可比**（工具、作用域、公共策略一致）、本次覆盖**完整**、该组件查询**完整**、且本次仍取到公告原文并由本地判定落在受影响区间之外（`outside_affected_data`）。其余全部保留各自标签：

| 类别 | 含义 |
|---|---|
| `new_finding` | 基线中不存在的新受影响公告（新增依赖或升级带来的新公告） |
| `regressed` | 基线不受影响/无法判定，本次受影响 |
| `upgrade_still_affected` | 同一公告随升级跟到新版本，**不是新增漏洞** |
| `fixed_unconfirmed` | 消失了但不可确认：不可比 / 覆盖不完整 / 不是本地区间结论 |
| `advisory_missing` | 本次上游根本没返回该公告——不等于不受影响 |
| `withdrawn` | 公告被撤回，判定转为 `unknown` |
| `component_upgraded` | 组件换版本，该公告不再适用（不称修复） |
| `component_removed` | 组件从依赖图消失 |
| `lookup_incomplete` | 该组件本次查询被阻断或不完整 |
| `undetermined` | 其他无法判定（含由受影响/不受影响变为无法判定） |
| `resolved_not_affected` | 基线无法判定，本次判定为不受影响 |
| `still_affected`（计数） | 版本未变、仍然受影响 |

基线差分**不改变退出码**：新增受影响必然已经是 `affected`，退出码本来就是 1；而“消失但未确认”保持警告，不会把构建变绿。宁可让读者看报告，也不让基线成为第二个互相矛盾的闸门。

## 真实数据（固定样本，完全可复算）

基线扫描 `docs/validation/b5-demo-lock.json`（express 4.17.1 / lodash 4.17.20 / minimist 1.2.0）：

```
scan --public --store docs/validation/c3-evidence --history-dir data/c3-history \
  --json docs/validation/c3-baseline.json
→ 3 组件 / 4 实例 / 8 受影响 / 覆盖完整 / 退出码 1 / scan.id 27e586510e2b…
```

同一输入在 5 秒后带 `--reuse-within 3600` 重跑：

```
→ mode=cached, age=5s, source_scan_id=27e586510e2b…, scan.id 与 verdict_digest 与在线报告完全一致
→ 构建结果未构造客户端；测试里把 socket.socket 换成直接抛错仍通过
```

把 lodash 升级到 4.17.21 并新增 left-pad 后，与基线比较：

```
→ 4 组件 / 6 受影响 / 覆盖完整 / 可比 / 输入已变化
→ 升级后仍受影响 2 · 组件升级 2 · 仍在受影响 4（版本未变）
→ GHSA-r5fr-rjxr-66jc、GHSA-xxjr-mmjv-4gpg 随版本跟到 4.17.21（不是“新增”）
→ GHSA-29mw-wpgm-hmr9、GHSA-35jh-r3h4-6jhm 因版本变更不再适用（标为升级，不标修复）
```

这份真实数据只演示了“升级”这一类。撤回、上游不再返回、覆盖不完整、不可比等类别来自单元测试的构造样本；**没有**真实公告撤回事件可复现，不能声称线上验证过。

## 验证

- **241 项测试全绿**（C2 基线 187，新增 54）；分支统计总覆盖率 **96%**（`cache.py` 97%、`baseline.py` 97%、`cli.py` 94%），原始数据 `c3-coverage.json`。
- 关键否定性断言：cached 运行不得构造 `OsvClient`（mock 直接抛 `AssertionError`）、不得新增历史条目、不得改变指纹；partial 上一次不得被更旧的 complete 顶替；不可比或覆盖不完整时 `fixed_confirmed` 必须为 0。
- HTML 在 1280×1900 无头渲染目检（`c3-diff.png`），基线小节标签、表格与“可比”文案正常。
- 证据目录 121 KB / 19 个对象（已提交），历史目录 24 KB（只在本机，不入库）；本项目没有大依赖树样本，未测历史目录的规模退化。

## 边界与未做

- 复用要求**同一证据目录**：换 `--store` 视为不同证据，直接重新扫描，而不是去旧目录找清单。
- 复用不刷新候选，因此 TTL 内新增公告不会被发现——这是显式折衷，报告里写明年龄；需要最新数据就不传 `--reuse-within`。
- 基线只能来自 JSON 报告文件（CI artifact 或 `--json` 产物），没有“从历史里按 id 取基线”的入口；`history --json` 只是清单，不是报告本体。
- 报告指纹不覆盖基线与复用状态，所以“同一份扫描配不同基线”会得到相同的 `scan.id`——这是刻意的（结论未变），读取方应看 `baseline.verdict_changed`。
- SARIF/CycloneDX 不包含基线差异；把它们塞进标准格式会伪造本不存在的语义。

后续阶段为 D1—D4 和 E1—E2。跨阶段复核见 [交付复核](delivery-audit.md)。
