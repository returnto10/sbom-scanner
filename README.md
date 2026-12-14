# SBOM Scanner

SBOM Scanner 从 npm 锁文件和 PyPI 依赖清单中提取组件，查询 OSV 公告，并按版本范围判断哪些依赖受影响。每次扫描都保留输入指纹和公告快照，便于离线复核、比较升级前后的变化，以及在 CI 中区分漏洞命中和扫描不完整。

**[打开网页版](https://returnto10.github.io/sbom-scanner/)** · [安装与扫描](#安装与扫描) · [离线重放](#离线重放) · [本机服务](#本机服务) · [评测方法](docs/evaluation.md) · [安全说明](SECURITY.md)

| 功能 | 支持范围 |
|---|---|
| 依赖解析 | npm `package-lock.json` v2/v3，PyPI 固定版本 `requirements.txt` |
| 影响判定 | 受影响、不受影响、无法判定。未查询和查询失败单独记录 |
| 报告导出 | JSON、单文件 HTML、SARIF 2.1.0、CycloneDX 1.6 |
| 历史与证据 | 扫描指纹、原始响应快照、离线重放、基线差分 |
| 运行方式 | 浏览器、本机 CLI，或带 PostgreSQL 的本机 API 与多进程任务队列 |

## 浏览器与 Windows 启动

1. 在[网页版](https://returnto10.github.io/sbom-scanner/)输入有权扫描的公开仓库首页链接，指定默认分支中的清单路径，如 `frontend/package-lock.json` 或 `requirements.txt`。私有项目可选择本地清单。每次处理一份文件，最大 8 MiB。
2. 默认只生成清单。确认依赖可公开后，勾选「查询 OSV 漏洞公告」并点击「开始扫描」。可下载 JSON、HTML、SARIF、CycloneDX。覆盖不完整时请查看诊断。
3. 在「历史记录」中选择基线，再扫描升级后的清单。默认只保留当前页面的结果。勾选保存后，报告留在当前浏览器的站点存储中，最多 10 条。报告可能含包名和路径，敏感数据请使用本机 CLI。

Windows 用户也可解压完整源码并双击 [Start-SBOM.cmd](Start-SBOM.cmd)。需要 Python 3.13，首次构建下载并校验浏览器运行时和依赖。服务只绑定 `127.0.0.1:8787`，关闭终端即可停止。网页版无需本机安装 Python。

网页使用独立 Worker 中的 Pyodide 运行本项目的 Python 扫描核心。GitHub Pages 只提供静态文件。仓库路径直接请求 GitHub，授权查询直接访问 OSV，未部署接收清单的后台。原始证据在任务结束时释放，长期留证和离线重放使用 CLI。

## 安装与扫描

需要 Python 3.13 或更高版本。以下命令在 Windows PowerShell 中执行。CLI 不依赖 Docker、Node.js 或数据库，也不会安装清单中的依赖或执行其构建脚本。

```powershell
git clone https://github.com/returnto10/sbom-scanner.git
Set-Location sbom-scanner
python -m venv .venv
.venv/Scripts/python.exe -m pip install -e .
.venv/Scripts/sbom-scanner.exe scan --help
```

### 扫描公开依赖

默认不向公共 OSV 发送包名。以下命令使用仓库根目录中公开的开发依赖清单，允许查询其中的公开包名和版本，并把报告写入 Git 已忽略的目录。

```powershell
.venv/Scripts/sbom-scanner.exe scan package-lock.json --public `
  --json artifacts/private/report.json `
  --html artifacts/private/report.html
$LASTEXITCODE
```

用浏览器打开 `artifacts/private/report.html`，先查看覆盖状态，再查看组件、安装路径和公告。机器处理可读取 JSON；在同一条扫描命令上追加 `--sarif artifacts/private/report.sarif.json` 或 `--cyclonedx artifacts/private/bom.cdx.json` 即可导出标准格式。

### 扫描包含私有包的项目

只允许外发指定包名时，创建 UTF-8 文件 `public-packages.txt`，每行写一个允许查询的包。省略生态前缀时默认使用 npm。将输入路径替换为实际项目路径。

```text
npm:lodash
npm:express
PyPI:requests
```

```powershell
.venv/Scripts/sbom-scanner.exe scan ../app/package-lock.json --public-file public-packages.txt
.venv/Scripts/sbom-scanner.exe scan ../app/requirements.txt --public-file public-packages.txt
```

`--public-file` 和 `--public` 互斥。未授权的组件会标记为未查询。PyPI 仅处理精确固定的版本，不展开 extras，不按本机环境求值 markers。清单无法提供完整依赖图，因此当前 PyPI 扫描返回部分覆盖。

### 退出码

| 退出码 | 含义 |
|---|---|
| `0` | 当前查询范围覆盖完整，未发现受影响项 |
| `1` | 覆盖完整，发现受影响项 |
| `2` | 覆盖不完整，包括未查询、查询失败、解析不全或无法判定。即使已有命中也返回 2 |
| `3` | 命令参数、输入文件或重放证据有误 |

覆盖完整只表示预定查询和判定已完成。上游未返回公告时，工具无法据此排除风险。SARIF 的告警级别不代表 CVSS 评分，CycloneDX 目前不导出完整依赖边。

## 离线重放

首次扫描后保留原始输入、JSON 报告和证据目录（默认 `data/osv-cache`）。在相同工作目录中读取报告里的清单标识，即可断网重新生成报告。

```powershell
$report = Get-Content artifacts/private/report.json -Raw -Encoding UTF8 | ConvertFrom-Json
.venv/Scripts/sbom-scanner.exe replay $report.evidence.manifest `
  --input package-lock.json --store data/osv-cache `
  --html artifacts/private/replay.html
```

输入按原始字节计算 SHA-256。换行或编码发生变化时，重放会以 `input_changed` 拒绝使用旧证据。恢复原文件，或对变更后的输入重新扫描。`scan.id` 标识输入、配置、证据和判定，`scan.verdict_digest` 用于比较判定结果。

## 历史与基线

```powershell
.venv/Scripts/sbom-scanner.exe history --limit 10
.venv/Scripts/sbom-scanner.exe scan package-lock.json --public `
  --baseline artifacts/private/report.json --html artifacts/private/diff.html
```

- `--baseline` 比较前后两份结果，不改变退出码。组件升级或公告消失不会自动计为已修复。确认修复要求覆盖完整、结果可比，并有公告证据支持新版本不受影响。
- `--reuse-within 3600` 允许在一小时内复用相同输入和配置的完整在线扫描。报告记录复用状态和证据年龄。默认重新查询。
- 配置 PostgreSQL 后，可用 `--record` 保存在线结果，通过 `history --dsn` 查询数据库历史，或用 `--baseline-scan` 指定已保存的扫描 ID。

## 本机服务

仅在需要 HTTP API、共享历史或异步任务时安装 PostgreSQL 扩展。使用仓库中的 Compose 配置需要 Docker。首次启动会执行数据库迁移。

```powershell
docker compose up -d --wait
.venv/Scripts/python.exe -m pip install -e ".[postgres]"
.venv/Scripts/sbom-scanner-api.exe --port 8765
```

在另一个终端中检查服务并启动任务处理进程。

```powershell
curl.exe -s http://127.0.0.1:8765/healthz
.venv/Scripts/sbom-scanner-worker.exe --migrate --lease 60 --slots 2
```

| 接口 | 用途 |
|---|---|
| `POST /v1/scans` | 同步扫描。支持 `Idempotency-Key`，同一键对应不同内容时返回 409 |
| `GET /v1/scans` | 浏览历史，支持分页和输入指纹过滤 |
| `GET /v1/scans/{id}/report?format=html` | 下载报告 |
| `GET /v1/scans/{id}/diff` | 与同一输入的上一次扫描比较，可用 `against` 指定基线 |
| `POST /v1/jobs` | 提交异步任务，返回 202 与任务标识 |
| `GET /v1/jobs/{id}`、`POST /v1/jobs/{id}/cancel` | 查询或取消任务 |

扫描请求使用 JSON 字段 `name`、`content` 和 `public`，其中 `content` 为清单全文，`public` 默认关闭。异步任务还支持 Git 仓库来源。父进程维护任务租约，子进程按槽复用。过期令牌无法覆盖已接管任务的结果。

**安全边界**　API 未提供用户鉴权，仅供可信本机使用。请保持回环地址绑定。私有 Git 凭据通过 worker 的 `SBOM_GIT_TOKEN` 注入，仅用于 `SBOM_GIT_HOST` 指定主机的 HTTPS 443 端口，默认主机为 `github.com`。不要把凭据写入 URL 或提交到仓库。

## 开发与验证

主分支推送后，[依赖工作流](.github/workflows/dependencies.yml) 独立检查本仓库 npm 锁文件和 Python 直接运行依赖，只允许外发[已审核的公开包名](.github/public-packages.txt)。在 Actions → Dependency scan 的运行页下载 `dependency-reports`，报告保留 7 天。命中、未查询、未知或查询失败会令该任务失败。单独的依赖图缺失以部分覆盖警告呈现，原 CLI 退出码保持不变。

主分支 CI 成功后，[Pages 工作流](.github/workflows/pages.yml) 构建 `dist/site`。使用分支发布时会核对 `gh-pages` 中已发布的文件，有差异时明确报错，不自动覆盖分支。要随主分支自动部署，在 Settings → Pages → Source 选择 GitHub Actions，再从 Actions → Pages → Run workflow 运行一次。开发者可用 `python tools/build_web.py --serve` 启动本机页面，使用 Node.js 22 执行 `node --test tests/browser_inputs.mjs` 验证输入边界。

```powershell
.venv/Scripts/python.exe -m pip install -r requirements-dev.txt
.venv/Scripts/python.exe -m unittest discover -s tests -q
```

未配置测试数据库时会跳过数据库用例。完整回归需安装 `.[postgres]` 并将 `SBOM_TEST_DSN` 指向隔离测试库，然后执行 `.venv/Scripts/python.exe tools/ci_local.py`。[GitHub Actions](.github/workflows/ci.yml) 使用 PostgreSQL 17，启用分支统计，覆盖率门槛为 90%。

- [评测协议与性能边界](docs/evaluation.md)
- [固定候选准确率评测](docs/validation/accuracy.md)
- [与 npm audit 的受控对照](docs/validation/pipeline.md)
- [SARIF 与 CycloneDX 格式验证](docs/validation/c2-standard-reports.md)
- [设计决策](docs/decisions.md)

## 版权与许可

Copyright (c) 2026 [returnto10](https://github.com/returnto10)

原创代码与文档采用 [MIT 许可证](LICENSE)。允许使用、修改、分发及商用，复制全部或实质性部分时请保留版权与许可声明。依赖清单、公告、标准文件及其他第三方材料另见[第三方声明](THIRD_PARTY_NOTICES.md)。

扫描结论取决于输入、查询覆盖和公告快照。未命中不能证明依赖安全。私有项目的使用边界见[安全说明](SECURITY.md)。
