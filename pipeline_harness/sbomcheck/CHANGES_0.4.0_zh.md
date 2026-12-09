# sbomcheck 0.4.0 变更说明

基线：`sbomcheck-0.3.0-safeiot-integration.zip` + `sbomcheck-0.3.0-linux-local-fixes.patch`（0.3.0+local.2）。
Linux CLI、目录布局、输出文件、退出码和本机修订全部保留。验证环境：Ubuntu 24.04.5，x86_64，2026-11-17。
这是本地适配，没有向 SafeIoT 官方仓库提交 PR，也没有被官方合并或部署。

## 1. 修复的误判

| 问题 | 0.3.0+local.2 | 0.4.0 |
|---|---|---|
| 两个没有 `bom-ref`、name@version 相同的组件 | 报 `C-DUP-REF` | 内部定位用 JSON Pointer，文档声明的引用单独保存；没有声明引用就不参与重复判断 |
| CycloneDX `provides` | 并入依赖 | 与 `dependsOn` 分开，不算依赖 |
| SPDX `BUILD_TOOL_OF`、`DEV_DEPENDENCY_OF` 等 | 类型和方向丢失 | 保留类型、方向和类别（依赖 / 包含 / 构建工具 / 描述 / 派生），只用文档明确声明的关系 |
| SPDX 关系目标为 `NONE` / `NOASSERTION` | 报 `C-DANGLING-DEP` | `NONE`＝明确没有，`NOASSERTION`＝未声明（报 unspecified）；`NONE` 出现在主语位置才算错误；已声明的 `DocumentRef-…:` 外部引用不算悬空 |
| supplier / manufacturer / publisher / author | 互相替代 | 各自保留。NTIA Supplier 只认 supplier；CISA Producer 认创建方（manufacturer / originator）或 supplier；publisher、author 都不算 |
| `metadata.supplier`、`metadata.manufacture` | 被当作 SBOM author | 不是 author。CycloneDX 1.6 起的 `metadata.manufacturer`（创建 BOM 的组织）才是 |
| 时间戳 `2026-99-99T25:61:61Z` | present | 存在但无效（MALFORMED），另报 `FMT-TIMESTAMP`。CycloneDX 按 RFC 3339，SPDX 按 6.9 节的 `…Z` 形式 |
| `signature={"unexpected":"value"}` | present | 分三项报告：存在、结构有效（按官方 schema）、密码学验证（不做，明确写"not performed"） |
| 版本识别 | 按前缀匹配，SPDX 2.2、CycloneDX 1.3 也照检 | 只读 CycloneDX 1.4–1.7、SPDX 2.3，各用自己的 schema 和字段映射；其他版本拒绝，SPDX 3.x 不会按 2.x 读 |
| 字段类型错误 | 内部错误退出，或静默丢弃 | 报 `FMT-SCHEMA`，带 JSON Pointer 和原始值，检查继续 |
| 嵌在 `metadata.component` 下的组件 | 不参与引用比较 | 参与 |
| 只有一个解析不了的 purl、SHA-256 长度不对的哈希 | 最小元素算满足 | 最小元素为 MALFORMED（对比 sbomqs 后发现并修正） |

另外，被描述的组件（`metadata.component`、`documentDescribes`）现在和其他组件一样计入组件级字段。
依据：两份标准的数据字段都是针对每个组件的，没有把主组件排除在外。

## 2. 证据链

- 每条规则有稳定 ID：`NTIA-…`、`CISA-…`、`FMT-SCHEMA`、`FMT-TIMESTAMP`，以及原有的 `C-…`、`Q-…`；SBC 类别保留，新增 `SBC013`（格式约束）。
- 规则映射表 `data/rules.yaml`（`sbomcheck rules`，文档版 `docs/rules.md`）：标准及版本、状态、章节和官方来源、
  两种格式读取的字段、触发条件、类型（标准要求 / 标准建议 / 格式约束 / 启发式）。属于 sbomcheck 自己解读的地方单独标出。
- `report.json` 列出全部实例：规则、状态、JSON Pointer、行号、原始值、原因；字段缺失时给父对象的 Pointer 和期望字段名。
  `report.md` 给数量和代表性实例。`report.sarif` 的 `ruleId` 是具体规则 ID，位置含行号和 JSON Pointer。

## 3. 新增生成器

`--tool ort`（ORT 99.0.0，只跑 Analyzer 和 Reporter）和 `--tool scancodeio`（ScanCode.io 38.2.0，源码流水线，本机虚拟环境运行）。
两者都支持 CycloneDX JSON 和 SPDX 2.3 JSON，只接收源码目录或压缩包。`run.sh setup` 一次准备全部五个生成器及其运行时
（ORT 的 JRE 25 和 python-inspector、ScanCode.io 的虚拟环境）。生成器的输入、输出格式及版本、运行依赖、参数集中在一张能力表
（`generators.GENERATORS`，`sbomcheck tools`，`docs/generators.md`）。cdxgen 的 SPDX 输出记录为 SPDX 3.0.1，检查器不读，该组合在运行前拒绝。

实际运行：4 个真实项目 × 2 个生成器 × 2 种格式共 16 次全部完成并进入检查；3 个没有包清单的 C 项目记为"不适用"（12 次，未运行）；
ORT 对解压出来的源码包失败 1 次（预期，已记录原因）。ORT 实际解析了 Python 和 Rust；ScanCode.io 读了 Python、Go、Rust、npm 清单。

## 4. 结果的变化

带标签样例（96 个，30 条计分规则）：0.3.0+local.2 命中 84、漏报 40、误报 11，另有 2 个样例因类型错误内部报错；
0.4.0 命中 151、漏报 0、误报 0，160 个标注位置全部定位到，22 组跨格式等价事实判断一致，4 个不支持的版本全部拒绝。

真实 SBOM（52 份）：770 个（SBOM，规则）结论中 80 个结果不同，280 个只是计数不同。原因：
主组件计入（67 个）；ScanCode.io 的 4 份 SPDX 时间戳写成 `+00:00`（12 个）；cdxgen 12.8.6 的 fledge SBOM 里重复的 `bom-ref`（1 个）。
人工复核 10 个案例：8 个确认，1 个属于解读，1 项是与官方校验器一致（未逐份人工读）。

修改了预期的旧测试及依据：

| 旧预期 | 新预期 | 依据 |
|---|---|---|
| CycloneDX 时间戳带 RFC 9557 方括号后缀算有效 | 报 `FMT-TIMESTAMP` | CycloneDX schema 规定 `format: date-time`，即 RFC 3339，没有方括号后缀 |
| 组件级字段不含主组件（如 "1 of 2 components"，标识符 present） | 含主组件（"1 of 3 components"，标识符 PARTIAL） | 两份标准的字段针对每个组件 |
| 报告第 4 节标题 "Internal consistency"；表格无 Rule 列 | "Format and internal consistency"；表格多一列 Rule | 证据链要求每行可追溯到规则 |
| 测试用的 SBOM 样例本身不符合官方 schema | 改成符合 schema（UUID 形式的 serialNumber，SPDX 的 dataLicense、downloadLocation、文件 checksums） | 现在会按官方 schema 校验 |

其余旧测试不变。测试共 447 项，在 Python 3.9、3.11、3.12、3.13 上全部通过。

每次运行比 0.3.0+local.2 多约 1.1 秒，几乎全是启动时加载官方 schema 校验库的时间（样例中位数 1.19 秒，原为 0.10 秒）。

## 5. 基线对比能支持什么结论

外部工具：sbomqs 2.1.3、ntia-conformance-checker 6.0.0、cyclonedx-cli 0.33.1、sbom-utility 0.18.1。只在各自实现了的规则上比较；
没实现的规则不计漏报，读不了的样例不计入。

可以支持：

- 在与 sbomqs 共有的规则上（1955 个样例-规则对），sbomqs 命中 72、漏报 31、误报 2；sbomcheck 0.4.0 命中 103、无漏报无误报。
  与 ntia-conformance-checker 共有的规则上（253 对），对方命中 8、漏报 6、误报 1；sbomcheck 命中 14。
  对方的漏报大多来自解读更宽或粒度更粗（依赖关系只按整份文档判断一次，占 37 个漏报中的 17 个）。
- 文档有效性判断与官方校验器一致：cyclonedx-cli 50/50，spdx-tools 41/41，sbom-utility 90/91（唯一的差别是闰秒，RFC 3339 允许）。
  在 52 份真实 SBOM 上，凡校验器能表达的约束，结论与 sbomcheck 全部一致。
- 0.4.0 相比 0.3.0+local.2 的改进是可复现的：同一批样例上漏报从 40 降到 0，误报从 11 降到 0。

不能支持：

- **不是通用准确率。** 样例和检查器是同一个作者写的，标准文本留有余地的地方两者解读相同。100% 说明检查器的行为与规则映射表一致，
  不说明这些解读一定正确。其中 13 对明显属于解读的没有计分。对比 sbomqs 之后改过两处标签和实现，说明这种共同盲区确实存在。
- 样例小、是合成的；真实 SBOM 没有标签，只有人工复核的个案，没有准确率。
- 不涉及依赖是否完整。生成器数量和组件数量不作为检查器准确性的证据；`--coverage` 的结果不计入任何准确率。

## 6. 未验证

- `run.sh setup` 一次装齐五个生成器：验证机连不上 nodejs.org，cdxgen 所需的 Node.js 无法在那里下载；Syft、Trivy、ORT、ScanCode.io 实际安装并运行过。
- ORT 解析 Go（验证机连不上 Go 模块代理）和带锁文件的 npm 项目。
- 本机没有 Python 3.12–3.14 时由 `uv` **下载**解释器（验证时 `uv` 用的是机器上已有的 3.13），以及从 PyPI 安装 `uv` 本身。
- WSL、Docker、CI（`ci/` 目录下的文件）、macOS、x86_64 以外的架构。
- ORT 官方不发布 release 校验值，代码里记录的 SHA-256 是 2026-11-17 下载到的文件的值。

## 7. 复现

```bash
./pipeline_harness/sbomcheck/run.sh setup
./pipeline_harness/sbomcheck/run.sh test
SBOMCHECK_PREVIOUS_SRC=<0.3.0+local.2 的 src 目录> ./pipeline_harness/sbomcheck/run.sh evaluate rules
./pipeline_harness/sbomcheck/run.sh evaluate generators
```

结果说明：`4_analysis_output/sbomcheck/evaluation/README.md`。
