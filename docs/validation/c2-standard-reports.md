# C2 标准报告验收

日期：2026-12-12。基线 `32644cb`（已按用户指令提交 B5 修复及 C1）。本轮完成批准计划 C2，未实施 C3，未推送或上传第三方服务。

## 交付

- `report/sarif.py`：SARIF 2.1.0 Errata 01；按公告去重规则，按组件/公告输出结果，保留多实例和真实位置。
- `report/cyclonedx.py`：CycloneDX 1.6；组件/PURL/实例/漏洞引用及版本状态。完整依赖图不存在于 ScanReport，因此不输出 dependencies。
- `report/common.py`：共享稳定身份、可信行号与来源字段；两个导出器均不修改扫描/判定。
- CLI 的 scan/replay 新增 `--sarif PATH`、`--cyclonedx PATH`，可与 JSON/HTML 同时输出；退出码保持 0/1/2/3。
- 运行依赖增加 packageurl-python==0.17.6；schema 校验依赖只在开发环境安装。校验器及传递依赖固定版本。

## 语义映射与边界

| 内部判定 | SARIF kind / level | CycloneDX affects.versions.status |
|---|---|---|
| affected | fail / warning | affected |
| unknown | review / warning | unknown |
| not_affected | pass / none | unaffected |

SARIF warning 为展示等级，未输出虚构 CVSS。CycloneDX analysis 只有解释，不将版本命中写成 exploitable。修复版本仍为公告候选，不保证发布存在或升级兼容。

稳定引用基于组件 key、公告和实例身份；不依赖时间、快照或判定变化。npm 不伪造锁文件文本行号；requirements 使用逻辑行起始行号。PURL 不可表示的名字保留原文并省略 PURL。

所有格式保留输入哈希、scan.id、verdict_digest、manifest、配置、上游版本筛选提示和覆盖缺口。SARIF invocation.executionSuccessful=true 仅表示完成了报告生成；partial 仍有警告和 coverage 字段。CycloneDX composition=incomplete 同时说明 dependency_graph=not_exported；不等同于漏洞查询失败。

## 验证

- TDD：新增测试先因缺少导出模块失败，再实现导出器与 CLI。
- **187 项测试通过**（C1 基线 173，新增 14 项）；启用分支统计总覆盖率 **96%**，SARIF **100%**、CycloneDX **94%**、共享模块 **100%**。原始记录 `c2-coverage.json`。
- 固定完整官方 schema：SARIF 2.1.0、CycloneDX 1.6，包含后者所引用的 SPDX/JSF schema。`tests/schemas/manifest.json` 保存来源及原始 SHA256。校验不下载远程引用；测试禁用 socket，未知引用直接拒绝。
- 同时验证结构、URI/时间格式和业务语义；负向测试确保 startLine=0、非法 URI/时间、无效受影响状态不能通过。不能仅凭“校验函数未报错”宣称已启用格式验证。
- 覆盖 npm/PyPI、空/无命中/未授权、三态、多版本/多实例/多生态、无位置、PURL scope、稳定引用以及四格式 CLI 在线模拟与禁网离线重放。
- pip check、editable 安装验证、git diff --check 通过。项目未配置独立 lint/type checker。

## 真实证据演示

使用 C1 已固定的真实 OSV 证据，完全离线生成，不重新请求 OSV：

```powershell
.venv/Scripts/python.exe -m sbom_scanner replay 7f891c07c07dc958fc36e4ca26f3aa407c4c3cdd79dd9e31839242156cfb6d3d --input tests/fixtures/pypi/requirements.txt --store docs/validation/c1-evidence --sarif data/demo.sarif.json --cyclonedx data/demo.cdx.json
```

退出码 **2** 为预期（requirements 图未知）。成品：[SARIF](c2-report.sarif.json)、[CycloneDX](c2-report.cdx.json)。两份报告各含 10 条公告结果、同一组件；使用完整官方 schema 离线验证通过。数字仅代表固定样本，不是总体准确率。

本轮没有验证 GitHub Code Scanning 上传或其他产品导入，也未做 UI 渲染；不得将 schema 合格表述为上述产品兼容性测试通过。下一步 C3 才实现历史、复用、基线与变化原因。
