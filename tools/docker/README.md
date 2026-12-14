# Docker 环境（D1 前置）

D1 要验收的是 PostgreSQL 的并发语义，不是"有个数据库"。所以这里只需要一个能随时杀、随时重建的 PostgreSQL，Docker 是最省事的方式。这个目录只放装机和体检脚本，不参与 Python 包，也不影响已完成的 B/C 阶段。

## 为什么 D1 需要 Docker

- **事务领取要靠 `SELECT … FOR UPDATE SKIP LOCKED`**：租约、心跳、执行令牌（D2）都建立在"跳过已被锁定的行"之上。SQLite 只有库级写锁，也没有这个语义，用它测出来的并发结论不能当证据。
- **故障注入要能真的杀进程**：检查点 D 要求杀掉、重启、断网、空库跑迁移。容器一条命令就能重建，装成 Windows 服务则要动注册表、占 5432、卸载麻烦。
- **不污染本机**：镜像和磁盘都放 D 盘，删除容器即干净。

## 两个脚本

| 脚本 | 作用 | 是否改动系统 |
|---|---|---|
| `install-docker.ps1` | 体检 → 启用 WSL / 虚拟机平台 → 下载并校验签名 → 静默安装 | 是，会改功能与安装程序 |
| `check-docker.ps1` | 逐项检查 CLI、引擎、WSL、磁盘、端口 | 否，只读（`-Smoke` 会跑一次 hello-world） |

两个脚本都是纯 ASCII 输出，避免中文脚本在 Windows PowerShell 5.1 下因编码出现乱码或解析错误。

## 怎么跑

均在项目根目录下执行。用相对路径时前面要写 `.\`，PowerShell 不会自动补。

先只看体检结果，不改任何东西：

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\docker\install-docker.ps1 -PreflightOnly
```

确认无误后正式安装（会弹 UAC，脚本自己提权）：

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\docker\install-docker.ps1
```

装完重启，启动 Docker Desktop 接受协议，再体检：

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\docker\check-docker.ps1 -Smoke
```

在其他目录中执行前，将 `$ProjectRoot` 设为项目根目录。

```powershell
powershell -ExecutionPolicy Bypass -File "$ProjectRoot\tools\docker\install-docker.ps1" -PreflightOnly
```

## 默认装在哪里

| 内容 | 路径 | 说明 |
|---|---|---|
| 程序 | `D:\Docker\Docker` | `--installation-dir` |
| WSL 磁盘镜像 | `D:\Docker\WSL` | `--wsl-default-data-root`，会持续变大，所以放 D |
| 安装包缓存 | `D:\Docker\install` | 约 700 MB，可随时删 |
| 日志 | `tools\docker\logs\install-*.log` | 已加入 `.gitignore` |

换盘：

```powershell
powershell -ExecutionPolicy Bypass -File .\tools\docker\install-docker.ps1 `
  -InstallDir 'E:\Apps\Docker' -WslDataRoot 'E:\Apps\DockerWSL' -DownloadDir 'E:\Apps\DockerInstall'
```

## 脚本做了什么保护

- 前置检查：Windows build ≥ 22000、内存 ≥ 8 GB、目标盘 ≥ 20 GB、虚拟化可用；任一不满足就地退出，不改系统。
- 下载后校验 Authenticode 签名，签名无效或签名者不是 Docker 就拒绝执行。
- 已安装则直接跳过，除非显式 `-Force`；重复运行安全。
- 刚启用 WSL 功能时**先停下**、以退出码 4 结束，不带着未生效的功能装 Docker。
- 不自动重启；重启由你自己决定。
- 不加 `docker-users` 组：官方文档写明 WSL2 跑 Linux 容器不需要，而这个组等同本机管理员权限。

退出码：`0` 成功、`1` 前置检查失败、`2` 下载或签名失败、`3` 安装器失败、`4` 刚启用功能需先重启再跑一次、`5` 取消了提权。

> 第一次跑如果返回 4，说明 WSL 与虚拟机平台是刚打开的：重启后再跑同一条命令即可，安装包已缓存在 `D:\Docker\install`，不会重新下载。

## 已知限制

- Windows 11 家庭版只能跑 Linux 容器；Windows 容器需要专业版/企业版。本项目只用 Linux 容器。
- WSL 需 ≥ 2.1.5，过旧时脚本会给出 `wsl --update` 提示。
- 若公司策略禁用了 `wsl.exe` 或禁止安装 MSI，脚本会在前置检查阶段停下，不会留下半装状态。

## 常见报错

| 现象 | 原因 | 处理 |
|---|---|---|
| `docker : 无法将"docker"项识别为 cmdlet` | 当前终端是安装前打开的，PATH 未刷新 | 开新终端；或 `$env:Path += ';D:\Docker\Docker\resources\bin'` |
| `engine not reachable` | Docker Desktop 没启动 | 开始菜单启动它，等鲸鱼图标不再动画 |
| `wsl -l -v` 输出乱码 | wsl.exe 默认 UTF-16，被按 GBK 解码 | 脚本已用 `WSL_UTF8=1` + UTF-8 解码处理；手工排查时同样先设 `$env:WSL_UTF8=1` |
| `D:\Docker\WSL` 里没有 `ext4.vhdx` | 引擎还没启动过，distro 未创建 | 启动 Docker Desktop 后会自动生成 |
| 端口 5432 被占用 | 本机已有 PostgreSQL 服务 | 停掉它，或给 compose 换映射端口 |

## 卸载

```powershell
# 先退出 Docker Desktop，再卸载
winget uninstall --id Docker.DockerDesktop
# 可选：清掉 D 盘的数据（镜像删了就没了）
Remove-Item -Recurse -Force 'D:\Docker'
```
