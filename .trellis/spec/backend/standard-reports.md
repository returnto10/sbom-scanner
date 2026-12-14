# C2 标准报告契约

`render_sarif(ScanReport)` / `render_cyclonedx(ScanReport)` 返回 JSON 字典，纯函数，不重查 OSV、不修改输入。CLI scan/replay 都支持 `--sarif PATH`、`--cyclonedx PATH`，可与 JSON/HTML 同时输出，不改变退出码和扫描指纹。

## SARIF 2.1.0

- 每公告一个 rule，每组件/公告一个 result；ruleIndex 与排序后的 ruleId 对齐。
- affected→fail/warning，unknown→review/warning，not_affected→pass/none。warning 是展示等级，不能当 CVSS 严重级。
- locations 保留每个实例。npm 只有锁文件位置；PyPI 的 line:N 才生成正整数 startLine。不发明列号或 JSON 文本行号。文件名全量 URI 转义，不将名字当 URL。
- partialFingerprints 基于组件 key 和公告 ID，与快照/时间/结论无关。
- run.properties 记录覆盖、配置、输入哈希、notes、两类指纹及 manifest。部分覆盖发 toolExecutionNotifications/warning；executionSuccessful=true 只代表产出报告成功，不表示覆盖完整。

## CycloneDX 1.6

- component、occurrence、vulnerability 各有带类型前缀的稳定 SHA256 bom-ref。组件用原始 component key；漏洞用组件 key+公告 ID，避免多版本/生态冲突。
- packageurl-python 构造 PURL，npm scope 分拆；不能表示的名字保留原文，省略 PURL 并给属性原因。
- evidence.occurrences 给实际输入位置；properties 保留实例深度/路径及查询状态。不能把锁文件清单等同于运行时安装证明。
- affects.versions.status = affected/unaffected/unknown；analysis.detail 保留依据，但不输出 exploitable/可达性、CVSS 或升级兼容保证。修复候选为 properties。
- ScanReport 不携带全量边，因此不输出 dependencies，也不从最短路径重建图。compositions=incomplete、dependency_graph=not_exported；metadata.properties 单独保留实际扫描 coverage。省略无真实来源的根应用和 serialNumber。

## 检查

固定完整官方 schema 在 tests/schemas，哈希和本地 ref 校验，测试禁止网络；不能只验证自制子集。tests/test_reports.py 同时检查格式和语义，必须含失败样本。运行依赖只新增 packageurl-python；jsonschema 及格式校验库是开发依赖。第三方导入/上传尚未验证，不宣称兼容性验收已完成。
