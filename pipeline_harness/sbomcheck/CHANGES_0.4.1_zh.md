# sbomcheck 0.4.1 变更说明

基线：0.4.0。范围：本地验收（2026-11-17）指出的四个问题，以及为它们补的正反例和重跑的检查。
没有增加依赖恢复、额外生成器或新的部署方式。CLI、目录布局、输出文件、退出码不变。
这是本地适配，没有向 SafeIoT 官方仓库提交 PR，也没有被官方合并或部署。

## 1. 四个问题的处理

| # | 问题 | 原因 | 修正 | 验收样例现在的结果 |
|---|---|---|---|---|
| 1 | 501 个格式错误之后的无效 signature 被判为结构有效 | `schema_check.py` 只保留前 500 条 schema 错误，`signature_state()` 用的是截断后的列表 | 去掉截断：判定用完整的 schema 结果。`report.json` 的实例也不再有上限（原来每条规则最多 2000 条）。只有 `report.md` 和 SARIF 限制展示数量 | `signature-after-501-errors.json`：`structure_valid=false`，`CISA-AUTHOR-SIGNATURE` 为 MALFORMED；`FMT-SCHEMA` 502 条实例全部在 JSON 里 |
| 2 | 嵌套 service 的引用被报为悬空 | `sbom_load.py` 只收集顶层 `services[]` 的 `bom-ref` | 文档里任何带 `bom-ref` 的元素（任意层嵌套的 service、tools 等）都记录自己的 JSON Pointer，都可以被关系引用 | `nested-service-reference.json`：没有 `C-DANGLING-DEP`，退出 0 |
| 3 | 主组件没有进入 PURL / 哈希一致性检查 | `check_consistency()` 的这几段只遍历 `sbom['components']` | 一致性检查覆盖全部组件：列出的组件、主组件、主组件下的嵌套组件。SPDX 被描述的包同样受影响，一并修正 | `root-purl-version.json`：`C-PURL-VERSION`，位置 `/metadata/component/purl` |
| 4 | ORT 对 Fledge 源码包失败 | ORT 99.0.0 把每个项目的版本控制信息与被分析目录的状态比对；源码包没有版本控制，而 Fledge 的 Python 项目在元数据里写了仓库地址，两者对不上，Analyzer 抛异常 | 源码没有版本控制上下文时，给 ORT 一份带最少 Git 上下文的副本（见第 2 节） | 同一个源码包（SHA-256 `e4a1b804…edea6cf`）：CycloneDX、SPDX 均生成 SBOM 并完成检查；解包后的普通目录同样完成 |

三份验收样例和 `expected.json` 的预期逐项一致。问题 1–3 的正反例已写入单元测试和带标签样例。

## 2. ORT 的无 Git 上下文适配

做法：把源码复制一份（硬链接，不改动原目录或解包目录），在副本里放一个只包含两项内容的 `.git`：

- 远程地址 `https://sbomcheck.invalid/source-without-version-control/<名称>`。`.invalid` 是保留域名，永远不会解析，
  地址本身说明这不是真实仓库。sbomcheck 不知道一个源码包来自哪里，也不去猜。
- 版本号：压缩包自己记录的提交号。`git archive` 生成的压缩包（GitHub、GitLab 的源码包即是）在 tar 的 pax 头或 zip 注释里带有提交号，
  读出来交给 ORT。压缩包没有记录，或输入是普通目录时，不给版本号。

副本里没有任何 Git 对象和历史。受版本控制的目录（自身或上级目录有 `.git`、`.hg`、`.svn`、`.repo`）按原样分析，不做处理。

验证（Fledge，提交 `a20fc6dce1bf`）：

| 输入 | CycloneDX | SPDX |
|---|---|---|
| 验收用的源码包（与 codeload 下载的文件 SHA-256 相同） | 完成，88 个组件 | 完成，215 个包 |
| 该源码包解包后的普通目录 | 完成，88 个组件 | 完成，215 个包 |
| git 检出的目录 | 完成（与 0.4.0 相同，原样分析），88 个组件 | 完成，215 个包 |

六次运行都生成了 SBOM 并写出报告，退出码是 1 而不是 2：ORT 自己的 SBOM 里有一个没有任何组件声明的引用
（`pyjwt[crypto]`，真实案例 R04、R05），检查器报 `C-DANGLING-DEP`。这是检查发现的错误，不是运行失败。

四个真实项目（fledge、ocre-runtime、ekuiper、openleadr-rs）上，ORT 从源码包生成的 SBOM 与从 git 检出生成的 SBOM 相比，
组件的名称、版本、purl 完全相同（两种格式共 8 组对比）；差别只有仓库地址。源码包记录的提交号与检出的提交号在四个项目上都一致。

需要知道的代价：

- **占位地址会出现在 SBOM 里**，位置是 ORT 原本写仓库信息的地方（CycloneDX：主组件的 `bom-ref`、文档的 `externalReferences`、
  `dependencies` 的根条目）。这是 sbomcheck 提供的值，不是生成器得出的。`report.md`（"Source version control" 一行）、
  `report.json`（`run.generator.source_context`）和 `generator.log` 开头都写明。
- 版本号取自压缩包自己的记录，没有和任何仓库核对。
- 普通目录没有提交记录，ORT 读不到版本号：Fledge 里靠版本号当版本的 3 个项目（`apt`、`docs`、`fledge`）没有版本，其余与检出一致。
- 只适配了"缺少版本控制上下文"这一个失败原因，在上述四个项目上验证过；不能据此断言 ORT 能处理所有源码压缩包。

验证机连不上 `codeload.github.com`。用 `git archive --format=tar --prefix=fledge-<提交>/ <提交> | gzip -n -6` 从检出生成的文件
SHA-256 与验收记录的 `e4a1b8041b0fde3e5cb2a1912c09c23abe94bf84457bac2f188b91872edea6cf` 相同，验证用的是这个文件。

## 3. 修问题 2 时做的一个取舍

收集"所有带 `bom-ref` 的元素"之后，如果对全部元素检查唯一性，12 份 cdxgen SBOM 都会新增一条 `C-DUP-REF` 错误：
cdxgen 把自己写在 `metadata.tools` 下，又以同一个 `bom-ref` 写成 annotation 的 annotator。按 schema 字面（"Every bom-ref must be unique
within the BOM"）这是重复。现在的规则是：**唯一性只在组件和 service 之间比较**（它们是依赖关系引用的对象，任意层嵌套都算）；
其他带 `bom-ref` 的元素只用来解析引用，不比较。这是 sbomcheck 的解读，写在规则映射表 `C-DUP-REF` 里，真实案例复核表里记为 R11。
如果你认为应按字面全部比较，改动很小，但所有 cdxgen SBOM 会因此退出 1。

## 4. 结果的变化

带标签样例从 96 个增加到 103 个（新增 7 个，覆盖问题 1–3，含合法边界和违规两类），计分规则仍是 30 条：

| 版本 | 命中 | 漏报 | 误报 |
|---|---|---|---|
| 0.4.1 | 165 | 0 | 0 |
| 0.4.0 | 159 | 6 | 1 |
| 0.3.0+local.2 | 84 | 52 | 12 |

0.4.0 的 6 个漏报和 1 个误报就是验收指出的三个问题（主组件的 purl 语法和哈希长度各 2 个，嵌套 service 的重复引用 1 个，
signature 1 个；误报是嵌套 service 的悬空引用）。0.4.1 在 676 个标注位置上全部定位，24 组跨格式事实判断一致。

外部基线在新样例集上重跑：共有规则上 sbomqs 2.1.3 命中 77、漏报 33、误报 2（sbomcheck 110 / 0 / 0）；
ntia-conformance-checker 6.0.0 命中 8、漏报 7、误报 1（sbomcheck 15 / 0 / 0）。
文档有效性与官方校验器一致：cyclonedx-cli 55/55，spdx-tools 43/43，sbom-utility 97/98（差别仍是闰秒）。

真实 SBOM 62 份（原 36 份 + ORT / ScanCode.io 26 份）：0.4.1 与 0.4.0 相比没有任何结论变化，只有 5 个计数加 1
（ORT 的 5 份 SPDX 里，`Q-NOT-IN-GRAPH` 现在把被描述的包也算进去）。这三个缺陷对应的情况在这 62 份文档里没有出现。

运行时间没有可测的变化（样例中位数 0.4.1 为 1.13 秒，0.4.0 为 1.11 秒）。

## 5. 对评测结论的修正

0.4.0 的说明里写了"100% 不是通用准确率，样例和检查器是同一个作者"。这次验收证明了这一点：0.4.0 在交付的 96 个样例上是
151/151，独立验收仍然找到了三个样例之外的误判。0.4.1 的 165/165 性质相同——它说明检查器在这 103 个文档上与规则映射表一致，
不说明没有别的误判。评测结果的 README 开头现在直接写明这件事。

## 6. 测试和复验

测试 489 项，在 Python 3.9.25、3.11.18、3.12.3、3.13.18 上全部通过。没有修改任何旧测试的预期，只有两个 ORT 命令测试的输入从不存在的
`/src` 改成带 `.git` 的临时目录（现在会先判断输入有没有版本控制）。

重跑的检查：三份验收样例（结果与 `expected.json` 一致）；30 份样例 SBOM；示例流程；`run.sh setup --tools ort,scancodeio`
装入空缓存（57 秒）并复用（3 秒）；ORT、ScanCode.io 各两种格式处理仓库外的普通目录；五种失败情形（退出 2，不留 SBOM、进程和工作目录）；
`run.sh evaluate rules` 和 `run.sh evaluate generators`；交付包在带空格的新路径下解包、建环境、跑测试和离线示例。

## 7. 未验证

- `codeload.github.com` 的实际下载（验证机不可达；用字节相同的文件代替，见第 2 节）。
- ORT 对 Mercurial、Subversion、Git-Repo 管理的目录（只按标记文件判断"有版本控制"，没有实跑）。
- 0.4.0 说明里列出的未验证项不变：一次装齐五个生成器（验证机连不上 nodejs.org；你的验收已在 WSL 上装齐并复用缓存）、
  ORT 解析 Go 和带锁文件的 npm、`uv` 下载 Python 解释器、Docker、CI、macOS、非 x86_64。

## 8. 复现

```bash
./pipeline_harness/sbomcheck/run.sh test
./pipeline_harness/sbomcheck/run.sh check <验收样例>.json --out-dir <目录>
./pipeline_harness/sbomcheck/run.sh check fledge-a20fc6d.tar.gz --tool ort --format cyclonedx --out-dir <目录>
SBOMCHECK_PREVIOUS_SRC=<0.4.0 的 src>:<0.3.0+local.2 的 src> ./pipeline_harness/sbomcheck/run.sh evaluate rules
./pipeline_harness/sbomcheck/run.sh evaluate generators fledge
```
