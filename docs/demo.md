# 三分钟演示

## 首选离线演示

环境为 Windows、Python 3.13 和已安装的项目依赖。首次安装见 [README](../README.md)。演示不依赖网络、数据库或 npm。开始前可直接打开 [历史对比报告](validation/c3-diff.html)。

```powershell
.venv/Scripts/python.exe tools/interview_demo.py
```

脚本打印新建目录里的 `after.html` 路径。目录同时包含变更前后两份 JSON 和 HTML，以及变更后的 SARIF、CycloneDX 文件。

| 时间 | 操作 | 讲解要点 |
|---|---|---|
| 0:00–0:30 | 运行脚本，打开 before.html | 3 个组件、4 个安装位置。同名同版本只查一次，保留两条依赖路径 |
| 0:30–1:20 | 在 after.html 看基线差分 | 升级后受影响条数从 8 降至 6。两条公告仍跟随升级，另两条旧关联消失，确认修复为 0 |
| 1:20–2:00 | 对照 JSON 的 `scan.id` 和 `verdict_digest` | 每个输入分别与归档自身比对。前者验证本次扫描身份，后者比较结论。哈希无法证明来源可信 |
| 2:00–2:40 | 打开 [双工具对照](validation/pipeline.md) | 两个程序 124 项一致，但共同与正文分歧 3 项。上游成功返回空列表也可能漏掉阳性 |
| 2:40–3:00 | 打开 [文件计数](validation/e1-io-comparison.json) | 冻结 axios 样本热跑新增文件从 1,640 降至 31。未把文件数变化换算成速度提升 |

底层 CLI 遇到完整且有命中的报告会返回 1。演示脚本核对该行为和两类指纹，通过后自身返回 0。对比只反映随库快照的时间点。新鲜情报需重新查询。

## 可选在线演示

一句话：读一个 lockfile，在本地把每个组件对 OSV 公告做三态判定，并把"凭什么这么判"冻成
可复算的证据。下面按分钟切分，前 100 秒需要网络（要问 OSV），之后全程离线。

命令按 Windows + 仓库内 `.venv` 写；Linux/macOS 把 `.venv/Scripts/python.exe` 换成
`.venv/bin/python`。演示输入用 `docs/validation/b5-demo-lock.json`（3 个组件、4 个安装位置，故意很小，
一条命令几十秒内跑完）。

## 0:00–0:20　开场，三句话

- **默认一个包名都不发。** 不带 `--public` 时所有组件是"未查询"，退出码 `2`。公共 OSV 只
  收到你显式允许的包名，白名单可以精确到包（`--public-file`）。
- **只有三态**：`affected` / `not_affected` / `unknown`。判不了就说不知道，不选一个看起来
  合理的答案。
- **退出码是契约**：`0` 完整且干净、`1` 完整但有受影响、`2` 覆盖不完整、`3` 输入/用法/
  证据错误。`2` 优先于 `1`——半份结果不该被当成红绿灯。

## 0:20–1:00　扫一次

```powershell
.venv/Scripts/python.exe -m sbom_scanner scan docs/validation/b5-demo-lock.json --public `
  --store data/demo-store --json out/demo.json --html out/demo.html
Write-Output $LASTEXITCODE
```

说三句：

1. 终端最后几行是结论摘要；`$LASTEXITCODE` 就是上面那张表里的一个数。
2. `--html` 给人看，`--json` 给机器看，两份是同一份结论的两种渲染，不是两次扫描。
3. 发出去的请求数可以自己数：`detail` 是公告原文数，不是组件数——同名同版本只问一次。

## 1:00–1:40　报告里到底有什么

```powershell
.venv/Scripts/python.exe -c "import json;d=json.load(open('out/demo.json', encoding='utf-8'));print(d['coverage']['status'], d['summary'], d['evidence']['manifest'][:12])"
```

- `coverage.status`：`complete` / `partial`。`partial` 不是失败，是"有组件没问到或没问全"，
  原因在 `coverage.reasons` 里逐条列。
- `summary` 是三态计数，`components` 与 `occurrences` 分开：一个包在树里出现四次，是一次
  查询、四条安装位置。
- `evidence.manifest` 是这次的证据指纹。它不是一个编号，是指向"这次扫描读到的全部上游
  字节"的键——下面要用它。

## 1:40–2:20　离线重放：结论不是当场编的

```powershell
$manifest = .venv/Scripts/python.exe -c "import json;print(json.load(open('out/demo.json', encoding='utf-8'))['evidence']['manifest'])"
.venv/Scripts/python.exe -m sbom_scanner replay $manifest --input docs/validation/b5-demo-lock.json `
  --store data/demo-store --json out/demo-replay.json --quiet
.venv/Scripts/python.exe -c "import json;a=json.load(open('out/demo.json', encoding='utf-8'))['scan'];b=json.load(open('out/demo-replay.json', encoding='utf-8'))['scan'];print(a['verdict_digest']==b['verdict_digest'])"
```

最后一行必须是 `True`。重放不碰网络，只读证据目录；`verdict_digest` 只含"哪个组件、哪个
公告、什么判定、修复版本"，不含时间戳和证据 key，所以它相等意味着**结论没变**，而不是
"文件长得像"。

两个能当场演示的反例，比正例更有说服力：

- 把 `--input` 换成另一份 lockfile → 报 `input_changed` 直接退出，不给旧结论。
- 在临时副本里移走一个被引用的快照文件，并对副本重放 → 报证据缺失，**不回退去查网络**。"离线"是可验证
  的属性，不是一句承诺。

## 2:20–2:50　数字从哪来（指回 E1）

打开 [评测说明](evaluation.md) 和 [文件计数](validation/e1-census.json)。冻结的 axios 样本含 1,622 个组件，覆盖状态为 `partial`。热跑有 17 次本地候选回放、零次详情请求，仍新增 31 个文件。原来要新增 1,640 个。合批后判定摘要、覆盖状态和计数都不变。

20 个样本的历史表每个状态只跑了 3 次。展示历史结果时说明它没有宿主探针，不能据此承诺当前吞吐。

历史表由 `tools/benchmark.py` 从 `benchmarks/fixtures/` 里回放得出——缺一条冻结响应就
中止并指名是哪一条，绝不回退网络。想自己复核：

```powershell
.venv/Scripts/python.exe tools/benchmark.py report          # 只聚合仓库里的原始记录，几秒
```

打开 [准确率评测](validation/accuracy.md)。先给定候选公告，再判断版本范围。按 146 个正文标签，73 个正例全命中，65 个负例判对，另有 3 项与正文分歧、5 项保守弃判。准确率为 138 / 146，即 94.52%。

## 2:50–3:00　不声称什么

- **召回率只适用于已给定的公告。** 受控实验覆盖一次遗漏，仍无法估算真实情报缺失、版本预筛和依赖解析导致的总体漏报。正文与机器字段同源，仍需外部盲审。
- **只跑在本机回环。** API 无鉴权、数据库不对外，`--record` 之外的路径都不写库。
- **公告更新场景未做。** 同一输入两期上游快照的第三态还没录，理由写在 `evaluation.md` §6。
- **证书与签名。** 证据靠内容哈希，只查完整性，不证明来源；写入者可以重建整套证据。
