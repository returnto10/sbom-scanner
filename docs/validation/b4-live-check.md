# B4 在线验证记录

2026-12-09，Windows，Python 3.13，`.venv` 内 editable 安装。只使用公开包，未使用任何私有输入。

## 一、首轮在线跑出的真实缺陷

首轮 `tools/osv_smoke.py` 对 `npm:lodash@4.17.20` 返回 `partial`，诊断全是 `detail_metadata_changed`，10 个候选只有 4 个详情可用。

根因不是网络，也不是上游数据错误，而是**两个端点的时间精度不同**：

| 端点 | `modified` |
|---|---|
| `POST /v1/querybatch` | `2026-10-17T02:55:38.085813Z`（微秒，6 位） |
| `GET /v1/vulns/{id}` | `2026-10-17T02:55:38.085813876Z`（纳秒，9 位） |

同一版本、同一时刻，字符串不相等。原实现用 `(id, modified)` 字面量做一致性校验和详情缓存索引，于是**每次都会判定“公告在列表与详情之间被改过”**，详情永不入缓存，状态永远 `partial`。

为确认不是个例，跨 npm / PyPI 取了 5 个包、25 条公告逐一对比：

```
exact: 10   truncate-to-microsecond: 15   round: 0   other: 0
```

即：要么完全相同，要么就是纳秒被截断成微秒，**从未出现四舍五入**。因此按微秒精度比对是安全的，不会把真实变更（哪怕晚 1 微秒）误判为同一版本。

修复：`_modified_instant()` 解析后重新格式化，`fromisoformat` 只保留 6 位小数且截断而非进位，两条路径收敛为同一字符串；缓存索引也用归一化后的值。真实变更仍然不等，已由 `test_one_microsecond_later_is_a_new_revision` 守住。

## 二、修复后的在线结果（冷缓存）

```
package                      npm:lodash@4.17.20
osv_candidates               10
detail_snapshots             10
first_status                 complete
first_requests               POST 1, GET 10
```

10 个候选对应 10 次详情请求，无重试、无诊断，说明批量接口确实不返回版本区间，详情必须逐条取。

## 三、缓存复用（同一快照目录第二次运行）

```
second_status                complete
second_requests              POST 1
details_unchanged_between_runs  true
cache_reused_without_detail_get true
```

候选每次都重新查（新增公告能被发现），未变更的详情零 GET。这验证了设计里的取舍：**候选不做长缓存，详情按 `(id, modified)` 复用**。

PyPI 名称归一化另测：`PyYAML` 与 `pyyaml` 都归一到 `pyyaml`，第二次运行 8 条详情全部命中缓存（`POST 1, GET 0`）。

## 四、离线重放

`replay_offline()` 在加载清单与判定期间把 `socket.socket` 替换为抛异常的桩，任何联网尝试都会立即失败。结果：

```
offline_manifest_equal   true
offline_verdicts         affected 4, not_affected 6
```

同 10 条公告，在线判定与断网重放结论一致，且清单引用的每个快照都通过哈希校验。

## 五、能不能用 limit 强制分页：不能

结论先行：**`limit` 不是这个 API 的字段，传了会被静默忽略**；分页只由服务端在结果超过 1000 条或查询超过 20 秒时触发，客户端无法指定页大小。

### 实测：`limit` 被接受但无效

`POST /v1/querybatch`，包 `npm:lodash`：

| 请求 | 状态码 | 返回条数 | `next_page_token` |
|---|---|---|---|
| 不带 `limit` | 200 | 10 | 无 |
| `limit: 1` | 200 | 10 | 无 |
| `limit: 3` | 200 | 10 | 无 |
| `limit: 5` | 200 | 10 | 无 |

同 `limit: 2` 打 `/v1/query` 同样返回全部。随手加一个 `totally_unknown_field` 也是 200——说明服务端**忽略未知字段**（proto3 JSON 默认行为），所以 200 不代表参数生效，只能看返回结构和 token。

### 权威字段定义

`proto/v1/osv_service_v1.proto` 的 `Query` 消息只有四个字段，没有 `limit`/`page_size`：

```proto
message Query {
  oneof param { string commit = 1; string version = 2; }
  osv.Package package = 4;
  string page_token = 5 [json_name="page_token"];
}
```

swagger（`osv_service_v1.swagger.json`）一致：`v1Query` 仅 `commit / version / package / page_token`；全文件唯一的 `limit` 在 `osvEvent` 上，是受影响区间的上界，与分页无关。响应侧 `v1VulnerabilityList` 才带 `next_page_token`。

官方文档给出的触发条件原文：

> For the `v1/query` endpoint pagination will occur when there more than 1,000 vulnerabilities in the response, or when the query has exceeded 20 seconds. The page size can vary slightly because of threading and may change in the future.

### 游标机制确实存在

传一个伪造的 token 会被拒，说明字段被真的读取、不是被忽略：

```
POST /v1/querybatch {"page_token":"bogus"}
400 {"code":3,"message":"... invalid cursor"}
```

### 1000 条阈值实测够不到

连续探了 11 个高危包，最大 861 条，**全部没有 token**：

```
PyPI:tensorflow   861      PyPI:django        324
PyPI:pillow       214      PyPI:salt          136
PyPI:ansible      134      PyPI:apache-airflow 303
npm:next           84      npm:electron        79
npm:lodash         10      PyPI:numpy          16
Go:kubernetes     12       npm:node            0
```

结论：按包查询基本不可能越过 1000 条，**真实多页对当前客户端是不可达路径**。`page_token` 与 `max_pages` 保留为防御性处理（服务端调阈值或改用 commit 查询时才需要），但不能再声称“分页已在线验证”。

### 候选上限仍按预期生效

把 `max_candidates` 降到 3 跑同一包：

```
status  partial
details 3
diag    ('candidate_limit_reached',)
```

上限被明确拦截，已取到的 3 份详情保留，状态是 `partial` 而非 `clean`——符合“截断不得伪装成完整”的约定。

## 六、测试与覆盖率

- `unittest`：**113 项全绿**（B4 首轮 75 项 + 时间精度 8 项 + 预筛 12 项 + 批量 10 项 + 并发 8 项）
- 新增用例覆盖：时间精度等价、1 微秒差异仍算变更、非法时间戳、构造参数边界、`Retry-After` 上限、5xx 重试耗尽、诊断带公告编号、8 类损坏清单、PyPI 归一化；预筛相关：取消条件、上游 400 一次性放宽、传输失败不得伪装成“拒绝”、分页中途失败不重跑、`notes` 只在变宽时出现、清单缺失 `scope` 按包级读、候选上限截断、缓存索引指向不可用载荷；批量相关：单请求覆盖多组件、相同组件共用查询与详情、`batch_size` 分片、私有组件不占位、二分定位毒查询、结果条数不符整批作废、`page_token` 只跟着自己的查询、一条坏公告不影响邻居、空输入零请求；并发相关：用 barrier 证明两个详情真的同时在飞、`workers=1` 仍是串行、顺序按编号而非完成顺序、一条 404 不影响其余、冷却窗口对所有 worker 一致、429 走共享闸门、无 `Retry-After` 也退避、并发度越界拒绝
- `coverage.py 7.10.6`：全项目 **97%**，`vulndb` 的 osv.py **96%**、snapshot.py 91%，原始 JSON 见 `docs/validation/b4-coverage.json`

未覆盖的主要是真实 `http_transport`（第 30—37 行，只在联网时执行）与重定向处理器第 26 行，属于集成路径，不由单测冒充。

## 七、版本预筛（B4 追加）

`Query` 接受 `version`，由上游先做版本匹配；召回量下降后详情请求同比例减少。三个必须先写下来的事实。

### 1) 非法版本不报错，而是静默给另一组答案

| 请求 | 上游响应 |
|---|---|
| `lodash` + `4.17.20` | 200，4 条 |
| `lodash` + `not-a-version` | **200，4 条，但集合不同**（`35jh/4xc9/fvqr/jf85`） |
| `lodash` + `99.99.99` | 200，空列表 |
| 同时给 `version` 和 `commit` | 400 `oneof field 'param' is already set` |

所以“交给上游校验版本”不成立：预筛前必须用**本地同一个比较器**（`judge.versions.parse_version`）把版本读一遍，读不懂就退回按包取。这也是唯一能在离线环境复现的守卫。

### 2) 召回降幅与残余（8 个公开包）

`tools/prefilter_ab.py` 生成，原始数据 `docs/validation/prefilter-ab.json`：

| 包 | 按包 | 按版本 |
|---|---|---|
| `npm:lodash@4.17.20` | 10 | 4 |
| `npm:express@4.17.1` | 5 | 2 |
| `npm:axios@0.21.1` | 56 | 24 |
| `npm:minimist@1.2.0` | 2 | 2 |
| `npm:node-fetch@2.6.0` | 3 | 2 |
| `PyPI:pyyaml@5.4` | 8 | 0 |
| `PyPI:django@3.2.0` | 324 | 66 |
| `PyPI:tensorflow@2.8.0` | 861 | 259 |

- 总体降 **71.7%**，5/8 落到个位数
- 三个没到个位数的，是**真的**被那么多公告影响（axios 0.21.1 的 24 条全在 affected 区间内）。继续压只能靠丢真结论，不做
- 8/8 满足 `version ⊆ package`，没有出现越界候选

### 3) 等价性只在样本上成立

`lodash@4.17.20` 双跑（`tools/osv_smoke.py`，两个作用域各自冷缓存）：

```
package  10 候选 → 4 affected / 6 not_affected   POST 1 + GET 10
version   4 候选 → 4 affected                    POST 1 + GET 4
被预筛剔除的 6 条 == 本地判 not_affected 的 6 条；affected 集合一字不差
```

这是**单包样本**，不能推广成“预筛永不丢结论”：上游比较器与我们不同源，边界版本仍可能少召回。所以 `scope` 必须随结果走，报告里不能只给一个“0 漏洞”。

### 4) 失败语义

| 情形 | 行为 | 状态 |
|---|---|---|
| 版本本地读不懂（`git+`、四段号） | 按包取，`notes=['version_prefilter_unavailable']` | `complete`（变宽不是不完整） |
| 上游对版本回 400 | 一次性按包重取，`notes=['version_prefilter_rejected']` | `complete` |
| 传输失败 / 重试耗尽 | 不放宽，直接如实报 | `partial` |
| 已取到一页后再 400 | 不重跑整轮，保留已取候选 | `partial` |

`notes` 与 `diagnostics` 严格分开：前者只允许描述“范围变宽”，因此不得把状态拖成 `partial`，清单加载时也会拒绝 `scope=version` 却带 `notes` 的组合。

## 八、批量候选请求（B4 再追加）

`/v1/querybatch` 的 `queries` 本来就是数组，实测上限 **1000 条**（1001 条 → `400 too many queries`，gRPC code 3；1000 条约 4.7 s、292 KB）。所以 `fetch_many` 把整份 lockfile 的 `(package, version)` 合成一次 POST，`fetch` 退化为单元素调用。

同一组 11 个组件（其中 `lodash@4.17.20` 重复一次，共 10 个不同组合），两个作用域都冷缓存：

| | POST | GET |
|---|---|---|
| 逐个 `fetch` | 11 | 74 |
| `fetch_many` | **1** | 74 |

- 候选集合与逐个抓**完全一致**（`same_candidate_sets: true`），状态全部 `complete`
- 11 个组件 78 条候选引用，实际只有 **74 次详情 GET**：重复组件和跨包共享的公告只取一次
- 每组件候选数 `4/2/24/2/2/3/2/31/2/2/4`，原始数据 `docs/validation/batch-smoke.json`

### 一条坏查询不毁整批

400 时把这一批**二分**下去，直到定位到那一条：4 条批 → 2+2 → 1+1，多花 log2(N) 次请求，同批其余组件的结果不受影响；定位到的那条退回按包重取并记 `version_prefilter_rejected`。单测 `test_one_poisoned_query_is_bisected_out_of_the_batch` 固定了 4→2→1 这条路径。

### 结果条数对不上就整批作废

`results` 必须与 `queries` 一一对应。长度不符时**整批**标 `invalid_query_results`，不做位置猜测——错位比没有结果更危险。

### 一个语义变化，必须记住

批量之后 `query_snapshots` 指向的是**多条查询共享的那一份响应**，不能再用来“数某个组件召回了几条”。按组件统计只能看 `advisory_snapshots`。这条踩过一次：统计脚本第一版按 query snapshots 归因，11 个组件全被算成 74 条。

### 详情并发：74 次 GET 从 80 秒压到 11 秒

候选查询只剩 1 次之后，详情成了唯一大头。OSV 没有详情批量接口，只能并发。同样 11 个组件、三个冷跑：

| 运行方式 | 耗时 | POST | GET | 429 |
|---|---|---|---|---|
| 逐个 `fetch`，`workers=1` | 109.5 s | 11 | 74 | 0 |
| `fetch_many`，`workers=1` | 85.2 s | 1 | 74 | 0 |
| `fetch_many`，`workers=8` | **12.2 s** | 1 | 74 | 0 |

- 相对逐个抓 **9.0×**，相对批量串行 7×，候选集合三档完全一致
- 单次详情约 1.05 s（TLS + 往返），8 并发实测有效吞吐约 6.7 请求/秒
- 32 并发单独试过 24 条详情：2.2 s、无 429；默认仍取 8，属于礼貌而非上限

三条约束写进了实现，不是注释：

- **只限制在飞数量，不限制等待**：在飞窗口 `workers * 2`，慢公告只增加延迟，不堵队列
- **顺序来自公告编号**：详情按 advisory id 排序组装，与完成顺序无关；单测让 `TEST-1` 故意慢 200 ms，结果仍是 `TEST-1, TEST-2`
- **429 是出口的属性**：一次 429 设置一个所有 worker 共享的冷却窗口，而不是每个 worker 各自撞一次；`Retry-After` 上限 30 s，没有该头时退 1 s

失败仍然按公告隔离：12 条详情里一条 404，另外 11 条照常返回，状态 `partial`，诊断点名 `detail_TEST-7: http_404`。

官方文档（2026-12）在 “Is the API rate limited?” 下写的是 “Currently there are no limits on the API.”，所以并发度是**礼貌性**选择，429 处理是防御性的——不能因为文档说没限制就把并发开到 32。

## 九、这轮验证的边界

- 单机、单网络出口、串行请求，**没有**做限流、丢包、代理异常的真实注入；这些仍属 D 阶段故障注入的范围。
- 候选查询已压到 **1 次**，详情剩 74 次但并发后 12 秒跑完。再往上只能提高并发度（默认 8，上限 32），而 OSV 文档虽称“无限制”，仍属对方容忍度，不做默认值。
- 并发只在本机单出口测过，**没有**验证多进程同时打、也没有真实 429 注入（三次冷跑共 148 次请求，429 出现 0 次）；共享冷却窗口目前只有单测覆盖。
- 候选数量随上游数据变化（本次 10 条），因此脚本只断言状态与缓存行为，不写死条数。
- 未验证私有包的请求侧证据（无外发流量抓包），当前只能保证代码路径上 `blocked` 且零 transport 调用。
- `api.deps.dev` 在本机网络不可达，传递依赖仍只从 lockfile 还原，未受影响。

## 十、复现

```bash
# 在项目根目录执行
PYTHONPATH=src .venv/Scripts/python.exe -m unittest discover -s tests
rm -rf data/osv-smoke
PYTHONPATH=src .venv/Scripts/python.exe tools/osv_smoke.py
.venv/Scripts/python.exe tools/prefilter_ab.py
PYTHONPATH=src .venv/Scripts/python.exe tools/batch_smoke.py
```

冒烟脚本在两个作用域下都要求 `complete`、离线重放一致、未变更详情零 GET，并额外断言“预筛后的 affected 集合与按包扫描一致、且候选是子集”，任一不满足即非零退出。`prefilter_ab.py` 只统计候选条数，用于复算第七节的降幅；`batch_smoke.py` 跑三档（逐个 / 批量 / 批量+8 并发，约 3.5 分钟、222 次请求），要求候选集合三档一致、候选查询只发一次、详情请求数等于去重后详情数、并发耗时低于串行，任一不满足即非零退出。
