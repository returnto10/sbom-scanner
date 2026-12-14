# B5 审查修复及 C1 验证

日期：2026-12-12。审查基线 `ab10d23`，原有 154 项测试通过；以下为本次发现和新增验证。历史 B5 报告不覆盖本次修复，不把历史指纹当成当前指纹。

## 审查结论

| 问题 | 影响 | 修复与回归 |
|---|---|---|
| 重放只比输入/组件集合，未比每份 FetchResult 的包和查询版本 | 映射被错配时可能使用另一包/版本的候选，空结果尤其容易漏过 | 逐组件核对生态/名称；version scope 保存并核对 query_version；包/版本错配及旧字段缺失均拒绝 |
| scan.id 未包含语义配置和查询证据 | 空候选响应刷新后仍可能得到相同扫描指纹 | 纳入工具、语义配置和 manifest；空响应刷新改变 scan.id，结论摘要保持不变 |
| --public 覆盖明确 PRIVATE 来源 | 组合调用或未来解析器提供私有来源时可能外发包名 | PRIVATE 优先，重复实例合并时也不可被公共来源覆盖；当前 npm/PyPI 解析通常输出 UNKNOWN |
| verdict_digest 仅有 Python 方法，未出现在 JSON | 前文“两种指纹”对 CLI 消费者不可用 | 输出 scan.verdict_digest，并加入回归测试 |

同时修复非文本 manifest 白名单值和非 UTF-8 白名单文件的错误处理。没有重做区间算法或改变 CVSS/修复候选边界。哈希只检测完整性；本地证据不具备签名认证，不能防止写入者重建整套证据。

兼容变化：旧 version scope 快照没有 query_version，返回 evidence_component_mismatch，需重新在线扫描。旧 package scope 证据不需要版本绑定。扫描指纹算法已修复，不与旧报告的 scan.id 直接比较。

## C1 实施结果

新增 `parsers/pypi.py` 并接入 scanner/CLI；复用 packaging，无新增运行依赖。支持名称归一化、精确 ==/===、PEP 440、续行、注释、BOM 和 SHA256 hash 语法。markers 保留条件候选并标未求值；extras 不展开。范围、VCS、URL、索引和包含文件跳过并给出不含原行内容的诊断。

requirements 不是完整依赖图：所有清单 partial、无图边、未知 depth/path，退出 2；行号使用逻辑行起点。无目标安装、脚本执行或隐式包含文件读取。

## 验证结果

- 先复现证据错配、空查询指纹和 PRIVATE 覆盖失败，再修复；requirements 测试先因缺少模块失败。JSON 摘要输出也先验证失败。
- 全量 173 项 unittest 通过；coverage 开启分支统计后总覆盖率 96%，pypi.py 100%、scanner.py 95%、cli.py 93%、html.py 95%。原始数据 `c1-coverage.json`。覆盖率不是漏洞准确率。
- pip check 通过；git diff --check 通过。项目尚未配置独立 lint/type checker。
- 初次受限在线请求重试耗尽，得到 partial；随后通过已授权的联网执行完成真实 OSV 验证。未把失败请求记作零漏洞。
- 公共固定样本 `tests/fixtures/pypi/requirements.txt`（Requests==2.19.0）：1 个组件/实例，10 条受影响公告，0 unknown，查询完整。清单图未知，因此扫描及重放退出 2；数字只代表此时间点的样本。
- 在线/离线 scan.id 均为 `c20aa009af1471bc9aa61d37370fe443ca544675206d6df3c0f7708000bd0561`，verdict_digest 相同。
- `c1-report.json` 为在线结果；`c1-replay.json`、`c1-report.html` 为同一证据的离线结果。HTML 沿用已测试渲染器；本轮未做浏览器视觉验收。
- `c1-evidence/objects/` 保存该公共样本的 13 份必要证据对象（查询、公告、结果、扫描清单）；不复制整个本地缓存，不包含私有仓库或认证信息。

## 完全离线复现

在项目根目录运行（退出码 2 为预期）：

```powershell
.venv/Scripts/python.exe -m sbom_scanner replay 7f891c07c07dc958fc36e4ca26f3aa407c4c3cdd79dd9e31839242156cfb6d3d --input tests/fixtures/pypi/requirements.txt --store docs/validation/c1-evidence --json data/c1-replay.json --html data/c1-replay.html
```

当前检查点为 C1 完成；下一子计划 C2 才引入 SARIF/CycloneDX 和固定 schema 校验。本轮不自动提交、推送或发布。
