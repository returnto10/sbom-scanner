# Trellis 接入记录与检查点 A

日期：2026-12-09。范围：用户批准 A1—A3；业务 B—E 未执行。

## 安装结果

- 来源：https://github.com/mindfold-ai/Trellis
- 官方 npm 包：`@mindfoldhq/trellis`，固定 **0.6.17**。
- 官方 registry：`https://registry.npmjs.org`。
- 包完整性：`sha512-u65OJbzR3OBzFWybX/uzBXaZdzn+71Afaknodu0GUcFIrTyp3ZegK9rHNeTX0guHow35WXkqDVuyrhn8vVzSQg==`。
- 项目根 `package.json`＋`package-lock.json` 锁定工具和传递依赖；`node_modules` 与缓存不入 Git。
- 安装禁用生命周期脚本（`--ignore-scripts`）；没有全局安装。
- Trellis CLI 与 `.trellis/.version` 均为 0.6.17。
- 本机验证环境：Windows/PowerShell，Node 26.5.0、npm 11.7.0、Python 3.13.0、Git 2.45.1。
- 开发者标识沿用现有 Git 用户名 `gg`；未修改全局 Git 身份。`.trellis/.developer` 不入库。
- 原始文件基线 `e414781`；未配置远程、未推送。

## 恢复与使用

在项目根 PowerShell 中：

```powershell
npm.cmd ci --ignore-scripts
npm.cmd run trellis -- --version
npm.cmd run trellis -- --help
python .trellis/scripts/get_context.py --mode packages
python .trellis/scripts/task.py list
```

不要为了使用已初始化项目再次 full re-initialize。新工具接入时只添加平台。
普通对话可要求 AI 先读取 AGENTS.md、项目合同和批准的方案；Claude Code 另有 CLAUDE.md 入口。
当前开发阶段是检查点 A，下一业务任务必须先获得执行批准。

初始化实际使用：本地 `node_modules/.bin/trellis.cmd init -y -u gg --no-monorepo`，
并逐个传入下表 22 个平台对应标志。没有使用 `--force`。

## 平台清单

所有项目配置已生成；未安装全部宿主，也不声称跨宿主完整验证。

| 平台 | 标志 | 项目目录 | 验证状态 |
|---|---|---|---|
| Claude Code | --claude | .claude/ | 配置＋本地 hook smoke 通过；真实新会话待验 |
| Codex | --codex | .codex/、.agents/skills/、AGENTS.md | 配置＋本地 hook smoke 通过；宿主 hooks 激活待验 |
| Cursor | --cursor | .cursor/ | 已生成，宿主待验 |
| OpenCode | --opencode | .opencode/ | 已生成，宿主待验 |
| Kilo | --kilo | .kilocode/ | 已生成，宿主待验 |
| Kiro | --kiro | .kiro/ | 已生成，宿主待验 |
| Gemini CLI | --gemini | .gemini/ | 已生成，宿主待验 |
| Antigravity | --antigravity | .agent/ | 已生成，宿主待验 |
| Devin（旧称 Windsurf） | --devin | .devin/ | 已生成，宿主待验 |
| Qoder | --qoder | .qoder/ | 已生成，宿主待验 |
| CodeBuddy | --codebuddy | .codebuddy/ | 已生成，宿主待验 |
| GitHub Copilot | --copilot | .github/ | 已生成，宿主待验 |
| Factory Droid | --droid | .factory/ | 已生成，宿主待验 |
| DeepSeek Harness | --dsh | .dsh/ | 已生成，宿主待验 |
| Pi Agent | --pi | .pi/ | 已生成，宿主待验 |
| Reasonix | --reasonix | .reasonix/ | 已生成，宿主待验 |
| ZCode | --zcode | .zcode/ | 已生成；如禁用项目 hooks，需按官方提示另行配置桥接插件 |
| Oh My Pi | --omp | .omp/ | 已生成，宿主待验 |
| Trae | --trae | .trae/ | 已生成，宿主待验 |
| Grok Build | --grok | .grok/ | 已生成，宿主待验 |
| Kimi Code | --kimi | .kimi-code/ | 已生成，宿主待验 |
| Snow CLI | --snow | .snow/ | 已生成，宿主待验 |

官方 init 提示：Codex hooks 需要宿主启用 `features.hooks = true`，0.129+ 还需首次 `/hooks` 审阅。
这里只记录 Trellis 0.6.17 的提示，未修改用户全局配置或代替用户完成宿主信任操作。
未在 PATH 发现 codex/claude CLI；当前 Codex 桌面聊天不等于新会话自动加载测试。
平台能力不同，具体以安装版本与宿主支持为准，不保证未知工具兼容。

## 项目定制

- `.trellis/spec/guides/project-contract.md`：审批边界、测试先行、证据、隐私、三态结果。
- `.trellis/spec/backend/index.md`：计划 Python 后端结构和验证门槛。
- `.trellis/spec/frontend/`：纠正 package.json 引起的前端推断，仅保留静态 HTML 报告规范。
- `AGENTS.md` 管理块外、`CLAUDE.md`、workflow 的 Phase Index：明确 A 后停止。
- `.trellis/config.yaml`：`session_auto_commit: false`。
- bootstrap 任务记录设计、PRD、实施记录与有效的 implement/check JSONL 上下文。

Phase Index 放置审批边界很重要：本地 smoke 发现启动 hook 使用压缩目录，单写 workflow 顶部不会进入启动上下文。
已修正并复测，Claude/Codex 生成的上下文都包含 `SBOM authorization gate`。

## 已执行验证

| 检查 | 结果 |
|---|---|
| CLI --version / init --help | 通过，0.6.17，22 个平台参数 |
| npm 依赖完整性 | package-lock 记录官方 registry 与 integrity |
| JSON/JSONL/Python/TOML 解析 | 24 个 JSON、2 个 JSONL、64 个 Python、6 个 TOML，无语法错误（初次检查） |
| task.py validate bootstrap | implement/check 各 2 个引用，全部有效 |
| get_context.py --mode packages | 单仓库，backend/frontend 两层正确可发现 |
| Claude/Codex session-start 本地模拟 | 退出码 0，stderr 空，包含项目审批边界 |
| 私有目录忽略 | developer、node_modules、npm cache 被忽略 |
| Git diff whitespace | 自有文档修改通过；首次暂存全部模板后发现上游 command-reference.md 末尾空行及 workspace-memory.md 的 Markdown 双空格换行警告，保留上游原文，未影响语法/运行检查 |

没有运行或声称通过业务测试。没有执行目标仓库扫描、OSV 联网探测或性能评测。
中文规范与任务标题可由 Python 3.13 读取；未在带中文名称的新目录完整重装，不能声称该场景已验证。

## 回退与升级

1. 安装前原始基线为 e414781；接入变更另有本地提交，可先用 git log / git show 审查。
2. 如需撤销接入，先保存后续改动，再对接入提交使用 git revert；不要对整个目录做硬重置。
3. node_modules 和 .npm-cache 是未跟踪本地依赖；回退不自动删除它们。仅在确认不再需要且路径确属项目后清理。
4. 原始文件可用 git show e414781:文件名查看，不必改变当前工作区。
5. 升级时显式选择版本、更新 lockfile，并审查 Trellis 模板差异；不能直接覆盖项目合同、Phase Index 审批规则和自动提交设置。
6. 更新 CLI 与更新项目模板是两步；每次模板更新后重跑上下文和引用检查。

## 来源

- https://docs.trytrellis.app/start/install-and-first-task
- https://docs.trytrellis.app/advanced/multi-platform
- 本地 Trellis 0.6.17 `init --help`、初始化输出和模板。
