# B2 npm 解析契约

## Scope / Trigger
普通 package-lock v2/v3 文本，单文件作用域。纯解析与 BFS，不执行目标代码、不联网、不验证 semver。

## Signatures
`parse_package_lock(text: str, *, lockfile='package-lock.json') -> NpmParseResult`。
结果为 graph: ParsedGraph、direct_ids: tuple[str,...]。
`shortest_paths(graph, direct_ids) -> dict[str, tuple[str,...]]`。

## Contracts
实例 id 为 canonical node_modules 位置，禁止路径规范化掩盖 .. 或反斜杠。
v2/v3 只用 packages；根 '' 不建 Component，根声明通过 direct_ids 表示。
先登记实例再建边；最近的原始记录即使无效也阻断向祖先回退。
根 dependencies/devDependencies/optionalDependencies 参与；非根 devDependencies 忽略；optional 同名覆盖，完全缺失可选目标允许。
source=UNKNOWN，resolved URL 不作为公开身份凭据。版本原文保留。
图是跨环境锁定清单；未证明当前机器安装状态。不校验版本约束相容性。

## Validation & Error Matrix
文档非法、重复 JSON key、不支持版本、packages 非对象、超过 8 MiB 为 ContractError。
局部缺字段/非法记录/缺根/缺必要目标/peer/workspace/link/alias/shrinkwrap 为 partial 并给诊断。
alias 不登记目标伪身份。来源 URL、依赖 spec 不写诊断；路径诊断仍可能私有，发布前脱敏。
unknown_root：BFS 根不存在；不可达节点无路径；相同长度按字典序确定。

## Good / Base / Bad
Good：顶层 shared 被 app-a 引入仍为传递依赖。Base：根空声明允许库存节点无引入路径。
Bad：因嵌套 b 缺版本而错误连到根 b。

## Tests Required
tests/test_npm.py、tests/test_graph.py；保留 B1 回归。人工 fixture、v2 legacy、嵌套/提升/scoped、循环、缺字段、optional、路径、输入大小。
真实 npm ls 集合对照仅 smoke，不宣称图完整一致或召回率。

## Wrong vs Correct
错误：直接依赖=安装在顶层。正确：直接依赖由根声明定位。
错误：package 坐标去重同时合并节点。正确：保留实例路径，统计组件时另行去重。
历史 B2 采用结对讲解；用户在 B3 开始时改为省略教学、简洁汇报。遵循最新偏好。
