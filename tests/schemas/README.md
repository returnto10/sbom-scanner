# 固定标准 schema

这些是未修改的上游 schema，不是按当前输出裁剪的简化版。文件来源和 SHA256 记录在 `manifest.json`，测试每次检查哈希；升级必须显式更新版本、来源和回归样本。

- SARIF 2.1.0 Errata 01：[OASIS 官方 schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json)。上游许可说明保存在 LICENSE-SARIF.md；[规范与版权说明](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/sarif-v2.1.0-errata01-os-complete.html)。
- CycloneDX 1.6：[官方仓库固定 1.6 标签](https://github.com/CycloneDX/specification/tree/1.6/schema)。同时保存 spdx.schema.json、jsf-0.82.schema.json，避免验证过程下载外部引用。Apache-2.0 许可保存在 LICENSE-CycloneDX.txt；schema 内原始作者/许可注释保留。

`tests/schema_validation.py` 根据 schema 声明使用对应 JSON Schema draft，启用格式检查，并用本地 Registry 解析引用；未登记地址直接拒绝。URI/URI-reference 和 date-time 的额外校验依赖也固定在 requirements-dev.txt，负向测试确认非法 URI/时间被拒绝。

校验库仅为开发依赖，CLI 导出时不联网读取 schema。输出含标准 `$schema` URL，是格式标识而非运行时下载要求。通过 schema 不等于所有第三方产品都已实测兼容。
