# C1 PyPI 清单契约

`parse_requirements(text, lockfile='requirements.txt')` 返回 `RequirementsParseResult(graph, direct_ids=())`。CLI 按 `.txt` 后缀选择此解析器；其余输入保留 npm JSON 解析。

- 使用现有 packaging 依赖解析 Requirement/PEP 440，支持单一精确 `==`/`===`，保留版本原文；PyPI 名称按 PEP 503 归一化。
- 支持 UTF-8 BOM、空行、注释、反斜线续行及 SHA256 `--hash`。hash 只校验语法，不校验或下载制品。输入上限 8 MiB。
- occurrence 的 ID/location 为逻辑行起点 `line:N`；重复条目保留实例，报告按名称和版本合并组件。
- markers 保留精确版本但不按宿主环境求值，并标 `conditional_requirement_not_evaluated`；这是条件候选，不证明包在当前环境已安装。
- extras 保留基础包并标未展开；不同版本冲突保留并诊断。
- 范围、通配符、VCS、URL、包含文件和索引参数不执行、不跟随，跳过并记录代码/行号；诊断不回显原行或凭证。
- requirements 不证明完整依赖图：永远 `partial`，没有边或 direct_ids，报告 depth 为 null、path 为空。即使发现漏洞仍退出 2；不能当作完整红绿闸门。
- 来源 UNKNOWN，需要 `--public` 或 `--public-file` 授权；白名单条目形如 `PyPI:requests`。

验证：`tests/test_pypi.py` 覆盖解析边界和在线模拟/离线重放，`tests/test_review_c1.py` 覆盖跨层证据回归。不增加安装/解析依赖图的副作用。
