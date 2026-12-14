# 第三方材料及归属

本项目原创部分的版权归 returnto10 所有，采用 [MIT 许可](LICENSE)。以下材料由各自的作者和权利人提供，保留各自的署名、许可和声明。随项目复制这些材料时，请一并保留适用的声明和许可。

## 依赖清单样本

`benchmarks/samples/real/` 中收录了下列公开项目指定标签的 package-lock.json，用于解析和可重复评测。各样本的 provenance.json 保留来源、时间和 SHA-256。下表许可文本取自同一标签，保留原文。清单只描述依赖，未捆绑清单列出的 npm 包源码。各依赖有各自的许可。

| 取样项目 | 标签 | 随附许可原文 | 核对依据 |
|---|---|---|---|
| [axios/axios](https://github.com/axios/axios/blob/v1.6.0/package-lock.json) | v1.6.0 | [MIT](third_party/licenses/real-axios.txt) | [上游许可](https://github.com/axios/axios/blob/v1.6.0/LICENSE) · [取样记录](benchmarks/samples/real/real-axios/provenance.json) |
| [date-fns/date-fns](https://github.com/date-fns/date-fns/blob/v3.0.0/package-lock.json) | v3.0.0 | [MIT](third_party/licenses/real-date-fns.txt) | [上游许可](https://github.com/date-fns/date-fns/blob/v3.0.0/LICENSE.md) · [取样记录](benchmarks/samples/real/real-date-fns/provenance.json) |
| [handlebars-lang/handlebars.js](https://github.com/handlebars-lang/handlebars.js/blob/v4.7.8/package-lock.json) | v4.7.8 | [MIT](third_party/licenses/real-handlebars.txt) | [上游许可](https://github.com/handlebars-lang/handlebars.js/blob/v4.7.8/LICENSE) · [取样记录](benchmarks/samples/real/real-handlebars/provenance.json) |
| [highlightjs/highlight.js](https://github.com/highlightjs/highlight.js/blob/11.9.0/package-lock.json) | 11.9.0 | [BSD-3-Clause](third_party/licenses/real-highlightjs.txt) | [上游许可](https://github.com/highlightjs/highlight.js/blob/11.9.0/LICENSE) · [取样记录](benchmarks/samples/real/real-highlightjs/provenance.json) |
| [koajs/koa](https://github.com/koajs/koa/blob/2.14.2/package-lock.json) | 2.14.2 | [MIT](third_party/licenses/real-koa.txt) | [上游许可](https://github.com/koajs/koa/blob/2.14.2/LICENSE) · [取样记录](benchmarks/samples/real/real-koa/provenance.json) |
| [moment/luxon](https://github.com/moment/luxon/blob/3.4.4/package-lock.json) | 3.4.4 | [MIT](third_party/licenses/real-luxon.txt) | [上游许可](https://github.com/moment/luxon/blob/3.4.4/LICENSE.md) · [取样记录](benchmarks/samples/real/real-luxon/provenance.json) |
| [markedjs/marked](https://github.com/markedjs/marked/blob/v9.1.6/package-lock.json) | v9.1.6 | [MIT](third_party/licenses/real-marked.txt) | [上游许可](https://github.com/markedjs/marked/blob/v9.1.6/LICENSE.md) · [取样记录](benchmarks/samples/real/real-marked/provenance.json) |
| [mochajs/mocha](https://github.com/mochajs/mocha/blob/v10.2.0/package-lock.json) | v10.2.0 | [MIT](third_party/licenses/real-mocha.txt) | [上游许可](https://github.com/mochajs/mocha/blob/v10.2.0/LICENSE) · [取样记录](benchmarks/samples/real/real-mocha/provenance.json) |
| [socketio/socket.io](https://github.com/socketio/socket.io/blob/4.7.2/package-lock.json) | 4.7.2 | [MIT](third_party/licenses/real-socketio.txt) | [上游许可](https://github.com/socketio/socket.io/blob/4.7.2/LICENSE) · [取样记录](benchmarks/samples/real/real-socketio/provenance.json) |
| [tailwindlabs/tailwindcss](https://github.com/tailwindlabs/tailwindcss/blob/v3.3.6/package-lock.json) | v3.3.6 | [MIT](third_party/licenses/real-tailwindcss.txt) | [上游许可](https://github.com/tailwindlabs/tailwindcss/blob/v3.3.6/LICENSE) · [取样记录](benchmarks/samples/real/real-tailwindcss/provenance.json) |

## 漏洞公告和评测衍生数据

- GHSA 公告来自 GitHub 及其贡献者维护的 [GitHub Advisory Database](https://github.com/github/advisory-database)，按 [CC BY 4.0](third_party/licenses/github-advisory-database.txt) 提供。[上游许可](https://github.com/github/advisory-database/blob/main/LICENSE.md)
- PYSEC 公告来自 Python Packaging Authority 及其贡献者维护的 [Python Packaging Advisory Database](https://github.com/pypa/advisory-database)，按 [CC BY 4.0](third_party/licenses/pypa-advisory-database.txt) 提供。[上游许可](https://github.com/pypa/advisory-database/blob/main/LICENSE)
- 本项目通过 [OSV](https://osv.dev/) 获取归档数据。在 `benchmarks/fixtures/` 和 `docs/validation/` 保存响应、查询索引或快照，涉及压缩、编码和格式转换。报告、正文标签和对照表选择了部分字段，进行摘要、区间转写、匿名包名映射或统计。上述公告内容及其改编部分按 [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) 标注，变更由 returnto10 项目完成。原公告可按报告中的 ID 在 OSV 检索。结论仅对应归档时点，上游未为本工具或评分背书。
- [版本存在性样本](benchmarks/accuracy/releases.json) 使用 npm registry 和 PyPI 公开的发行版本元数据。保留采集信息，未收录发行包。虚构清单和故障注入仅用于受控实验。

## 标准与格式

- SARIF 2.1.0 Errata 01 的 JSON Schema 来自 OASIS，见 [OASIS 声明](tests/schemas/LICENSE-SARIF.md)。
- CycloneDX 1.6 及其引用的 SPDX、JSF Schema 取自 CycloneDX 规范仓库。保留文件自身声明和 [Apache-2.0 许可](tests/schemas/LICENSE-CycloneDX.txt)。
- [标准文件清单](tests/schemas/manifest.json) 记录具体来源和摘要，另见[离线校验说明](tests/schemas/README.md)。

## 运行与开发工具

网页版同时分发未改动的 [Pyodide 0.29.3 运行时](https://github.com/pyodide/pyodide/tree/0.29.3)（[MPL-2.0](third_party/licenses/mpl.txt)）和其中的 [CPython](third_party/licenses/cpython.txt)。原始代码见对应上游发布版本。浏览器归档 scanner.zip 保留了 [packaging](https://github.com/pypa/packaging)、[semver](https://github.com/python-semver/python-semver) 和 [packageurl-python](https://github.com/package-url/packageurl-python) 的署名与许可文件或源码注释。本项目网页源码随仓库提供，未修改以上库的实现。

Python 依赖见 [pyproject.toml](pyproject.toml) 与 [开发依赖](requirements-dev.txt)。PostgreSQL、Node.js、npm 及其依赖由使用者按需安装，各自适用上游条款。Trellis 0.6.17 是独立开发工具，其 npm 包声明 AGPL-3.0-only。首次发布包只携带依赖声明、锁文件和项目自己的规范文档，不捆绑 Trellis 工具代码、生成的代理脚本或 node_modules。
