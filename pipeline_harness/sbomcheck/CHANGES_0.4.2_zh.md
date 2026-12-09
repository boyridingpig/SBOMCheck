# sbomcheck 0.4.2 变更说明

基线：0.4.1。范围：第二次本地验收（2026-11-17）指出的两个引用判定问题，以及对应的回归测试和重跑的检查。
没有重新实现已有功能，没有增加依赖恢复、生成器或部署方式。CLI、目录布局、输出文件、退出码的含义不变。
这是本地适配，没有向 SafeIoT 官方仓库提交 PR，也没有被官方合并或部署。

## 1. 两个问题的处理

| # | 问题 | 原因 | 修正 | 验收反例现在的结果 |
|---|---|---|---|---|
| 1 | `dependsOn` 指向 license 或 supplier 组织的 `bom-ref` 被接受 | 0.4.1 只要求目标 `bom-ref` 在文档里存在；而且收集器让嵌套对象继承父节点的类型，组件里的 supplier 被记成 component | 引用注册表记录每个声明对象自身的类型；`dependencies[].ref`、`dependsOn`、`provides` 只解析到 component 或 service | `dependency-to-license.json`、`dependency-to-supplier.json`：各 1 条错误 `C-DANGLING-DEP`，位置 `/dependencies/0/dependsOn/0`，退出 1 |
| 2 | 工具组件被整体排除在唯一性检查之外 | 0.4.1 为了不让 cdxgen 的 SBOM 报错，只在清单里的组件和 service 之间比较 | 唯一性检查覆盖文档里声明的全部 `bom-ref`，与"关系目标类型"的检查分开 | `duplicate-tool-component-ref.json`：`C-DUP-REF` 错误，两个声明位置 `/components/0/bom-ref`、`/metadata/tools/components/0/bom-ref` 都在报告里，退出 1 |

正向对照 `nested-service-valid.json`：没有错误，退出 0。四份验收文档原样写进了单元测试（经命令行运行，同时检查 SARIF）。

问题 1 是 0.4.1 引入的回归：0.4.0 和 0.3.0+local.2 会报这三种情况，因为它们只认识组件和顶层 service 的声明。

## 2. 做法：带类型的引用注册表，两个互相独立的检查

**注册表。** 按文档声明的 CycloneDX 版本，取官方 schema，与文档同步遍历。每遇到一个 `bom-ref`，记录三项：值、JSON Pointer、
声明对象在 schema 里的类型（`component`、`service`、`license`、`organizationalEntity`、`vulnerability`、`annotations`、
`compositions` 等）。类型来自对象自身在 schema 中的定义，不来自它所在的列表或父节点。所以：

- 组件的 `supplier` 是 organization，组件的 `licenses[].license` 是 license；
- `metadata.tools.components[]` 和 `annotations[].annotator.component` 是 component，`metadata.tools.services[]` 和任意层嵌套的
  service 是 service；
- 该版本 schema 没有定义 `bom-ref` 的位置（例如 CycloneDX 1.4 的 license）不算声明，由 `FMT-SCHEMA` 另行报告。

**检查一：唯一性（`C-DUP-REF`，错误）。** 对注册表里的全部声明两两比较，不管对象是什么类型；每个声明位置各报一条。

**检查二：解析（`C-DANGLING-DEP`，错误）。** 按关系各自的目标类型解析。CycloneDX 的 `dependencies[].ref`、`dependsOn`、`provides`
按规范引用的是"a component or service"，所以只解析到这两种类型的声明，位置不限（嵌套 service、主组件下的嵌套组件、工具组件都可以）。
只有别的类型声明了这个引用时，报告里写明是谁声明的、在哪里，例如：

> /dependencies/0/dependsOn/0: 'supplier-org' (the reference is declared by an organization at /components/0/supplier; a dependsOn target must be a component or a service)

没有为此新增规则号：稳定的规则号仍是 `C-DANGLING-DEP`，含义从"没有元素声明"扩为"解析不到该关系可以引用的元素"，规则映射表已改写。
SPDX 不变：关系可以引用文档里的任何元素。

## 3. 需要你确认的一处解读：`C-RESTATED-REF`

唯一性改成全量比较后，12 份 cdxgen SBOM 里那一对重复会重新出现：cdxgen 把自己写在 `metadata.tools.components` 下，
又原样写成 annotation 的 annotator，两处同一个 `bom-ref`。我逐份读了原始 JSON：12 份文档里这两个对象每个字段都相同，
除此之外只有 fledge 的 `pkg:generic/Fledge` 被声明了两次（R06、R07，本来就是 `C-DUP-REF`）。

0.4.2 的处理是把这一种情况单独成一条规则，而不是豁免某一类对象：

- **`C-DUP-REF`（错误）**：两个不同的对象共用一个引用，不论类型。验收的反例属于这一类。两个清单条目（`components`、
  `metadata.component`、`services` 下的对象）共用一个引用也属于这一类，即使它们逐字段相同。
- **`C-RESTATED-REF`（警告，新规则）**：同一类型、每个字段都相同的对象出现在多处，且其中至多一处是清单条目。
  引用仍然只指向一个元素。每个位置各报一条。

按 schema 字面（"Every bom-ref must be unique within the BOM"），第二种情况同样违反。报成警告是 sbomcheck 的解读，规则映射表里写明了这一点。
**如果你认为应按字面处理**：把 `data/rules.yaml` 里 `C-RESTATED-REF` 的 `level` 改成 `error` 即可（一行），代价是 12 份 cdxgen SBOM 全部退出 1。
带标签样例里对应的文档（`boundary-tool-restated-as-annotator`）标为不计分。

## 4. 报告的一处变化

`report.md` 和 SARIF 里 `C-DANGLING-DEP` 的示例，在位置和原始值后面加了原因（"没有任何元素声明"还是"由某个不能被引用的对象声明"）。
其他规则的展示不变。`report.json` 的实例结构不变。

## 5. 结果的变化

带标签样例从 103 个增加到 110 个（新增 7 个，全部是 CycloneDX：5 个违规、1 个合法边界、1 个不计分），计分规则仍是 30 条：

| 版本 | 命中 | 漏报 | 误报 |
|---|---|---|---|
| 0.4.2 | 170 | 0 | 0 |
| 0.4.1 | 165 | 5 | 0 |
| 0.4.0 | 162 | 8 | 2 |
| 0.3.0+local.2 | 87 | 54 | 13 |

0.4.1 的 5 个漏报就是这次验收指出的两个问题（依赖指向 license、组织、vulnerability 各 1 个；工具组件、license 与清单组件共用引用各 1 个）。
0.4.2 在 684 个标注位置上全部定位，没有未标注的报告，24 组跨格式事实判断一致。

外部基线在新样例集上重跑：共有规则上 sbomqs 2.1.3 命中 77、漏报 33、误报 2（sbomcheck 110 / 0 / 0）；
ntia-conformance-checker 6.0.0 命中 8、漏报 7、误报 1（sbomcheck 15 / 0 / 0）。
文档有效性与官方校验器一致：cyclonedx-cli 62/62，spdx-tools 43/43，sbom-utility 104/105（差别仍是闰秒）。
这些外部工具都不实现 CycloneDX 上的这两条引用规则，JSON Schema 也表达不了，所以这两条规则上没有外部基线可比。

真实 SBOM 62 份，0.4.2 与 0.4.1 相比：951 个（SBOM, 规则）结论里 939 个完全相同，另外 12 个是 12 份 cdxgen SBOM 上新增的
`C-RESTATED-REF` 警告。没有新增或消失的错误，没有退出码变化：`C-DUP-REF` 仍是 2 份文档 4 处，`C-DANGLING-DEP` 仍是 10 份文档 254 处。
这次修正的两种情况在这 62 份文档里没有出现。

运行时间没有可测的变化（样例中位数 0.4.2 为 1.07 秒，0.4.1 为 1.06 秒；真实 SBOM 最大的一份 3.7 秒）。

## 6. 对评测结论的修正

连续两次：交付时与全部标签一致（0.4.0 是 151/151，0.4.1 是 165/165），独立验收随后在样例之外找到误判（三个、两个）。
0.4.2 的 170/170 性质相同：它说明检查器在这 110 个文档上与规则映射表一致，不说明没有别的误判。评测结果的 README 开头写明了这一点。

## 7. 测试和复验

测试 519 项（0.4.1 为 489 项），在 Python 3.9.25、3.11.18、3.12.3、3.13.18 上全部通过。改了 0.4.1 的两个测试：它们断言的正是这次被指出的行为
（工具组件不参与唯一性比较；与清单外对象重复不算重复），现在按新的规则重写。其余旧测试的预期没有改动。

用 0.4.2 重跑的检查：验收的四份文档（经命令行）；单元测试；带标签样例评测（含 0.4.1、0.4.0、0.3.0+local.2 和四个外部工具）；
62 份真实 SBOM 与 0.4.1、0.4.0、0.3.0+local.2 的对比；30 份样例 SBOM 经 `run.sh check`；示例流程（提交的示例已重新生成）；
交付包在带空格的新路径下解包、建环境、跑测试、离线示例和四份验收文档；`run.sh evaluate rules`。

## 8. 未验证

- **0.4.2 没有重跑生成器。** ORT、ScanCode.io 的 26 次真实项目运行、Fledge 源码包的六次运行、`run.sh setup`、
  `run.sh evaluate generators`、五种失败情形都是 0.4.1 的结果；0.4.2 没有改动生成器和安装部分的代码。那 26 份 SBOM 用 0.4.2 重新检查过，结论相同。
  `4_analysis_output/sbomcheck/evaluation/source_generators/` 里的报告仍是 0.4.1 生成的。
- 0.4.2 没有在 WSL Ubuntu 20.04 上运行过。
- CycloneDX 里其他按 `bom-ref` 引用的字段（`compositions[].assemblies` 和 `dependencies`、`vulnerabilities[].affects[].ref`、
  `annotations[].subjects`、`evidence.identity.tools` 等）没有做目标类型检查。这次只处理了验收指出的 `dependencies`；注册表已经带类型，
  以后要加是在同一处按关系补约束。
- 0.4.1 说明里列出的未验证项不变：`codeload.github.com` 的实际下载、ORT 对 Mercurial / Subversion / Git-Repo 目录、
  本机一次装齐五个生成器（验证机连不上 nodejs.org）、ORT 解析 Go 和带锁文件的 npm、`uv` 下载 Python 解释器、Docker、CI、macOS、非 x86_64。

## 9. 复现

```bash
./pipeline_harness/sbomcheck/run.sh test
./pipeline_harness/sbomcheck/run.sh check reference-cases/dependency-to-license.json --out-dir <目录>
./pipeline_harness/sbomcheck/run.sh check reference-cases/duplicate-tool-component-ref.json --out-dir <目录>
./pipeline_harness/sbomcheck/run.sh rules C-RESTATED-REF      # 同样可查 C-DUP-REF、C-DANGLING-DEP
SBOMCHECK_PREVIOUS_SRC=<0.4.1 的 src>:<0.4.0 的 src>:<0.3.0+local.2 的 src> ./pipeline_harness/sbomcheck/run.sh evaluate rules
```
