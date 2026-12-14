# B3 判定契约

## Scope / Trigger
单个 Component 对单份 OSV 风格公告，完全离线；不等于全包安全或兼容性保证。B4 负责原始快照及接口 schema 验证。

## Signatures
`compare_versions(ecosystem, left, right) -> -1|0|1`，非法/不支持抛 ValueError。
`judge(component, advisory) -> Judgment(assessment, evidence, fixed_candidates)`；公告内容错误返回 UNKNOWN。

## Contracts
依赖固定 packaging==25.0、semver==3.0.4。npm 严格 SemVer，不自动补齐 1.0 或剥 v；PyPI 用 PEP440。
npm 包名精确匹配；PyPI canonicalize_name。npm SEMVER/ECOSYSTEM、PyPI ECOSYSTEM 可判；GIT 等 unknown。
events 先完整验证再排序，introduced=0 早于任何版本。fixed 不含端点，last_affected 含端点；各 limit 是独立上界并集，带 * 为无穷。
versions 和 ranges 取并集；确定命中优先，否则任何不确定项导致 unknown。fixed/last_affected 混用或同版本冲突事件 unknown。
撤回公告返回 unknown，reason=withdrawn_advisory，不能用其证明修复。
候选仅取 fixed，需大于当前版本、经完整公告复判为 not_affected，按版本去重（同语义时按原文稳定排序）。不会从 last_affected 推导下一版本。
evidence 为公告内部 JSON 指针和解释，原始 bytes/时间/哈希由 B4 保存。

## Validation & Error Matrix
非法版本 -> unknown/invalid_version；缺 affected -> unknown/missing_affected_data；损坏或不支持 -> unknown/incomplete_or_unsupported_data。
匹配条目命中 -> affected/matched_affected_data；可靠未命中 -> not_affected/outside_affected_data；包身份均明确且无匹配 -> not_affected/package_not_listed（只针对此公告）。

## Good / Base / Bad
Good：fixed 候选落入另一段 affected 则不推荐。Base：versions 单独列举命中。Bad：有 versions 就完全忽略 ranges。

## Tests Required
tests/test_judge.py：无序/0/开闭/多区间/limit/预发布/epoch/撤回/错误/合并与候选重判。
全量 unittest；coverage --branch --source=sbom_scanner.judge。当前代码覆盖不证明真实情报准确率。

## Wrong vs Correct
错误：limit 按普通闭合事件两两配对。正确：先判断任一上界是否覆盖，再执行排序后的状态事件。
错误：返回第一个 fixed。正确：对所有区间与显式版本复判后才能给出该公告的修复候选。

参考：https://ossf.github.io/osv-schema/#evaluation
https://packaging.pypa.io/en/stable/version.html
https://python-semver.readthedocs.io/en/latest/usage/compare-versions.html
