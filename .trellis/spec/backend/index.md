# SBOM 后端规范

当前实现含 B1—B5、C1—C3、D1—D4 与 E1/E2 本地工具。验收边界见 `docs/validation/delivery-audit.md`。
读取 [模型契约](model-contracts.md) 获取现有签名、错误码和验证命令。
读取 [npm 解析契约](npm-parser.md) 获取支持范围、降级条件与路径语义。
读取 [判定契约](judge-contracts.md) 获取三态合并、事件顺序和候选规则。
读取 [PyPI 清单契约](pypi-parser.md) 获取精确版本、条件与未知图处理。
读取 [扫描与重放契约](scan-replay.md) 获取证据归属、指纹和旧快照兼容边界。
读取 [标准报告契约](standard-reports.md) 获取 SARIF/CycloneDX 映射、稳定引用及离线 schema 校验。

## Pre-Development Checklist

1. 读取 `../guides/project-contract.md`，确认任务执行授权。
2. 阅读根目录实施计划对应步骤，列出输入/输出和异常条件。
3. 定义离线 fixture、失败测试和验收；再引入依赖并锁版本。

## 结构与约束

计划使用 Python 3.13、`src/sbom_scanner/`、`tests/`，具体目录见实施计划。
核心模型/解析/判定不依赖 FastAPI 或数据库；IO 在适配层。
库优先处理版本比较，本项目处理生态适配/区间/证据。
CLI 先行，PostgreSQL/API 后置，无 Redis 依赖。
业务开发开始前补充具体依赖、工具命令与错误契约，不能编造现有命令。

## Quality Check

对应 fixture 与错误分支验证；报告覆盖范围、数据时间及 unknown；
新增/修改/撤回公告的缓存回归；日志不泄露；未跑检查明确记录。
