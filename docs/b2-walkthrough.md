# B2 结对学习：从安装位置还原依赖关系

## 先运行，再读代码

项目根 PowerShell：

```powershell
.venv/Scripts/python.exe tools/demo_npm.py
.venv/Scripts/python.exe -m unittest discover -s tests -v
```

样例在 `tests/fixtures/npm/hoisted-v3.json`，是人工构造样例，不是真实生产项目。
输出 4 个实例、2 条包间依赖边、2 个直接依赖，coverage=complete。

```text
项目
├── app-a@1.0.0          直接依赖，depth=0
│   ├── helper@2.0.0    app-a 内部嵌套安装，depth=1
│   └── shared@1.0.0    顶层安装，但仍是传递依赖，depth=1
└── helper@1.0.0        直接依赖，depth=0
```

根项目不作为漏洞组件；它的出边由 direct_ids 表示，所以图中只有两条包间边。

## 一起读的三处代码

1. `src/sbom_scanner/parsers/npm.py` 的 `_resolve`：先查自身的 node_modules，然后逐级向父安装范围查找，最后查根。
2. `parse_package_lock`：先收集声明并登记实例，再建边；输入顺序不影响结果。v2 的 legacy dependencies 不重复读取。
3. `src/sbom_scanner/graph.py` 的 `shortest_paths`：BFS 首次到达即最短，访问记录防止循环；同长路径按字典序稳定选择。

不要把安装目录层数直接当 depth。shared 在顶层，但根没有声明它，因此仍是 app-a 引入的传递依赖。

## 可以亲手做的三个实验

先复制样例后修改，保留测试 fixture 原本不动：

```powershell
Copy-Item tests/fixtures/npm/hoisted-v3.json .build-tmp/my-lock.json
.venv/Scripts/python.exe tools/demo_npm.py .build-tmp/my-lock.json
```

1. 在根 `dependencies` 加上 `shared: "1.0.0"`：它变成直接依赖，最短深度从 1 到 0，app-a → shared 的边依然存在。
2. 删除嵌套 helper 的 version 字段：输出 partial，不能绕过坏记录使用顶层 helper@1。
3. 给 app-a 加上 `peerDependencies: {"react": "*"}`：仍能看清已支持的关系，但输出明确的 unsupported 提示。

第 2 个实验展示“保守判定”的价值：不知道时明确说不知道，不伪造一个看似完整的图。

## 当前能力边界

支持普通 npm v2/v3、scoped 包、嵌套/提升安装、根 devDependencies、optional 覆盖、循环图最短路径。
workspace/link/peer/alias、嵌套 shrinkwrap 等未完整求解，显式 partial；alias 不伪造真实包名。
返回的是锁定清单，不是当前操作系统实际安装清单，不校验 semver 约束相容性。
来源均为 UNKNOWN，不能据此向 OSV 自动上传私有包名。尚未查询任何漏洞。
多份锁文件结果暂不直接合并：实例 id 当前是单锁文件内的位置。
8 MiB 文本输入上限；demo 仅有只读文件访问，不执行目标代码。

## 本机对照记录（2026-12-09）

对本项目 package-lock.json 进行只读解析，并与以下离线命令输出比较：

```powershell
npm.cmd ls --all --json --package-lock-only --offline --ignore-scripts
```

结果：58 个实例，57 个不同包版本，66 条已解析包间边，1 个直接依赖。
双方包名＋版本集合各 57 项，差集为空。由于 @inquirer/external-editor 声明 peer，覆盖为 partial。
这是一个仓库的清单对照，不是独立真值评测、完整图一致性证明或总体准确率。

参考：https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/
查找位置语义：https://nodejs.org/api/modules.html#loading-from-node_modules-folders
