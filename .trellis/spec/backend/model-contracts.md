# B1 模型契约

## Scope / Trigger
新增 src/sbom_scanner/models.py，B2 parser 消费此契约。仅基础领域模型，不包含 purl、名称归一化、版本判定、情报快照或 ScanRun 持久化。

## Signatures
Component(ecosystem, name, version, source=UNKNOWN)；Occurrence(id, component, lockfile, location=None)；DependencyEdge(parent, child)；ParsedGraph(occurrences=(), edges=(), coverage=COMPLETE, diagnostics=())；Assessment(reason, verdict=UNKNOWN)。

## Contracts
frozen dataclass；集合必须 tuple，枚举必须 Enum 实例，不隐式将字符串当枚举。
版本原文保留，非空异常版本由后续判定器处理。Source.UNKNOWN 不允许适配器假设公共包。
图的 coverage 仅描述解析覆盖，不代表漏洞查询成功。空图不携带安全判定。
diagnostics 当前专用于覆盖缺口，不用于一般警告；一般告警将来需另立字段。

## Validation & Error Matrix
ContractError(ValueError) 提供 code/field，消息不回显输入值。
empty_field：空白文本；invalid_type：错误类型；duplicate_occurrence：重复实例 id；dangling_edge：边引用不存在；coverage_mismatch：partial 无原因或 complete 带覆盖缺口。

## Good / Base / Bad
Good：同组件不同实例 id 保持两个节点。Base：空图不推断安全。Bad：缺失公告时构造 NOT_AFFECTED。

## Tests Required
tests/test_models.py 覆盖上述边界；运行 `.venv/Scripts/python.exe -m unittest discover -s tests -v`。
构建 setuptools==80.9.0，运行和测试无外部依赖。pip check 验证依赖，compileall 仅语法检查，不等于类型检查。

## Wrong vs Correct
错误：模型层强制把异常版本丢弃。正确：保留原文，判定层明确 unknown。
错误：因组件相同合并实例。正确：组件和 occurrence identity 分开。
构建遇到 sandbox 临时路径中的 `{...}` 被 setuptools 展开时，仅该 shell 将 TEMP/TMP 指向项目 .build-tmp；不修改全局环境。
