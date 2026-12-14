# E2：CI 的本地复现，与规则 5 的实战检验（2026-12-14）

## 1. 结论先说

- `.github/workflows/ci.yml` 里的三条 `run:` 步骤，在本机按原文件执行**全部通过**：
  测试 124.6 s、覆盖率下限 1.4 s、复核已提交证据 0.3 s。
- **581 项测试全部执行，没有跳过**；总覆盖率 **96%**（3605 条语句，127 条未覆盖），
  下限 90 通过。
- **它没有在 GitHub Actions 上运行过。** 仓库没有 remote，`uses: actions/checkout@v4`
  与 `actions/setup-python@v5` 这两步由本机环境替代。这份文档能证明的是
  "工作流里的命令写得对、跑得通"，不是"第一次绿色构建已经发生"。
- 另外：**规则 5 在这次检验中被自己的第一次实战驳回过一次**，已经修好并复验。
  详见 §4——这是本轮最有价值的部分。

## 2. 怎么跑的

`tools/ci_local.py` 读取 `ci.yml`，把其中的 `run:` 步骤逐条执行：

```bash
python tools/ci_local.py --dsn 'postgresql://sbom:sbom_local_only@127.0.0.1:5432/sbom'
```

它读的是**工作流文件本身**，不是命令的副本——副本会漂移，读原文件不会。
`--dry-run` 只列命令不执行；`--with-install` 才跑依赖安装。

| 步骤 | 命令 | 结果 | 耗时 |
|---|---|---|---|
| tests | `python -m coverage run --branch --source=sbom_scanner -m unittest discover -s tests -q` | 581 项通过，0 跳过 | 124.6 s |
| coverage floor | `python -m coverage report -m --fail-under=90` | 96% ≥ 90 | 1.4 s |
| committed evidence still adds up | `python tools/benchmark.py report > /dev/null` | 140/140 检查通过，退出 0 | 0.3 s |
| install | 两行 `pip install` | 跳过（venv 已就绪，见 §3） | — |
| checkout / setup-python | `uses:` | 跳过（runner 的职责） | — |

两个刻意的拒绝：

- **没有 `SBOM_TEST_DSN` 就拒跑**（退出 2）。缺库时 52 个存储/历史/队列用例会静默跳过，
  而"跳过最难的一半"正是这条工作流存在的理由。
- **DSN 连不上也拒跑**（退出 2，连接尝试 5 s 超时）。先失败在前，不要跑两分钟再发现。

环境：Windows 11、22 逻辑核、Python 3.13.0、PostgreSQL 17.12（容器 `sbom-postgres-1`，
`127.0.0.1:5432`）。

## 3. 与 runner 的差异（这份文档不证明什么）

| 项 | runner | 这里 |
|---|---|---|
| 系统 | `ubuntu-latest` | Windows 11 |
| Python | `setup-python` 装 3.13 | 已有 3.13.0，未重装 |
| 依赖 | `pip install -r requirements-dev.txt` + `-e '.[postgres]'` | 未重跑，venv 已就绪 |
| 数据库凭据 | service 的 `POSTGRES_PASSWORD: sbom_ci_only` | compose 默认 `sbom_local_only`（同在回环） |
| `> /dev/null` | shell 重定向 | 执行器丢弃 stdout，语义相同 |
| 超时 | 25 分钟 | 未测（实测约 125 s，余量很大） |
| 缓存 | `cache: pip` | 未测 |

所以：**路径分隔符、CRLF、Linux 上的 coverage 行号统计、pip 缓存键，这四项仍未验证。**
第一次真正的 runner 运行仍会发生在这份文档之后。

## 4. 规则 5 的实战检验（本轮重点）

规则 5 是"宿主不达标就拒跑"。验证它需要两个方向都走通，而且两个方向都在同一天被
真实数据撞上了。

### 4.1 放行方向：00:16，探针 920 µs

```
host before: create 920.1 us median (p95 1739.0), read 136.8 us, 23.0M simple iterations/s
syn-100-a [cold]: 2 run(s), 0.9665s, 0.3906s cpu ...
syn-100-a [warm]: 2 run(s), 0.8599s, 0.2188s cpu ...
```

记录在 `docs/validation/e2-rule5-run.json`，11/11 检查通过：

- 冷热各两次，**4 个不同的 pid**（40724 / 36524 / 4216 / 21100）——规则 1、2 成立；
- `cpu_seconds` 与 `seconds` 并列（0.39 / 0.22 对 0.97 / 0.86）——规则 3 成立；
- `host_probe.before/after` 都在，`accepted: false`——规则 4、6 成立；
- 冷热 `verdict_digest` 相同、热跑 `detail = 0`、峰值 35 MB（不随规模漂）——规则 8 的结果仍然成立。

**但这次放行是错的。** 同一台机器十二分钟后读到 1306–2081 µs，而且那次冷跑 0.97 s
对 13:33 基线的 0.70 s 是 **1.4 倍**。920 µs 的"安静"是一次低谷，不是这机器的常态。

### 4.2 单点探针为什么不够

| 时间 | 采样 | 结论 |
|---|---|---|
| 22:35 | 1613 µs（单点） | 拒跑，1 s 返回 2 |
| 00:16 | 920 µs（单点） | **放行**，跑出 1.4 倍于基线的数字 |
| 00:28 | 1306 / 1343 / 1807 / 1935 / 2081（连续 6 次） | 全部拒跑 |
| 00:37 | 1602–1667（三点取最差） | 拒跑，6 s 返回 2，0 样本开跑 |

结论：**一次采样会落在低谷里，而"开跑时是低谷"不保证整轮都在低谷。**

### 4.3 改法与复验

`host_probe(samples=3, spacing=2.0)`：前后各三次、间隔 2 秒，**取最差的一次**作判据，
三次采样与 `create_min/max` 一起进记录，`report` 表头打印范围：

```
host before: create 1667.4 us median (p95 2609.6, range 1602.1-1667.4 over 3 samples), ...
```

同一窗口复验：`run --only syn-100-a --repeats 1` 在 **6 秒**内返回 2，一条样本都没开跑，
`docs/validation/e1-runs.json` 未被改动。新增测试
`test_a_lull_between_samples_does_not_open_the_gate` 把这次事故钉成断言：
两次 900 µs 夹一次 1500 µs，闸门必须拒。

## 5. 复现命令

```bash
# 列出 ci.yml 里的命令，不执行
python tools/ci_local.py --dry-run

# 按 ci.yml 执行（需要可达的 PostgreSQL）
python tools/ci_local.py --dsn 'postgresql://sbom:<password>@127.0.0.1:5432/sbom'

# 单独复核规则 5 那次放行的记录（11 条检查）
python tools/benchmark.py report --runs docs/validation/e2-rule5-run.json

# 现在这台机器的闸门结论
python -c "import sys;sys.path.insert(0,'tools');import benchmark;\
p=benchmark.host_probe(samples=3);print(benchmark._probe_text(p));print(benchmark.host_complaints(p))"
```

## 6. 仍然没有证明的

- **首次 runner 运行**：无 remote，推不出去；上面 §3 的四项差异仍未覆盖。
- CI 默认复核历史原始数据，不重新测量。本文的 140 项是旧检查数。当前结果和合格条件见 [交付复核](delivery-audit.md)。
- 单次闸门失败无法推断未来宿主状态。显式放行的测量只可用于诊断。
