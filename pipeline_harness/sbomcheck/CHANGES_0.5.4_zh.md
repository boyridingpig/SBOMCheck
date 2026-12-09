# sbomcheck 0.5.4 变更说明

基线：0.5.3。只改一处默认行为和相应的报告输出：把"项目依赖引入方式与生成器文档支持情况的对照"从可选改为默认开启，并把结果完整写进报告。识别规则、引入方式目录、生成器支持表、合规检查规则都没有改；没有新增生成器、LLM 或依赖恢复。

## 一、行为

| 输入 | 0.5.3 | 0.5.4 |
|---|---|---|
| 源码目录或源码压缩包 | 加 `--coverage` 才对照 | 默认对照 |
| SBOM + `--source 目录` | 加 `--coverage` 才对照 | 默认对照；生成器和版本从 SBOM 里读 |
| 只有 SBOM | 不对照，报告里没有任何说明 | 合规检查照常；报告写 `Not evaluated: no source tree was given` |
| 支持表没有收录的生成器（ORT、ScanCode.io 或其他），或 SBOM 没写生成器 | 认识的生成器逐行标 `unknown-tool`；不认识的只在终端提示一句 | 列出识别到的引入方式和证据，报告写明"未对照"和原因 |
| `--no-coverage` | 没有这个选项 | 关闭对照；报告写 `Not run` |

`--coverage` 保留，旧命令照常可用（现在写不写效果相同）；它和 `--no-coverage` 不能同时给。`--source` 指向不存在的目录时退出码 2。

## 二、报告内容

`report.md` 新的一节 "Dependency mechanisms of the project and the generator's documentation"，`report.json` 的 `coverage` 块，内容一致：

- 生成器和版本；所依据的文档版本（仓库、tag、commit、文档类型）。支持表里没有这个确切版本时，写明实际读的是哪个版本的文档。
- 每种识别到的引入方式：源码证据（文件路径，有行号时带行号；`report.md` 列前三处，`report.json` 列前八处并带原文片段）、文件数、文档的声明、文档依据。
- 结果分类沿用原有的：`yes`、`partial`、`not-declared`、`no`、`needs-build`、`not-in-dir-scan`、`unknown-tool`。
- `coverage.status`：`evaluated`、`not_compared`（列出了引入方式，但支持表没有该生成器）、`not_evaluated`（没有源码）、`off`；`coverage.reason` 是原因。
- 终端汇总多一行 `mechanisms`。

措辞上的约束：

- 报告写明这是源码与文档的对照：文档未声明，不代表生成器一定不支持，也不代表 SBOM 漏了某个依赖；不枚举具体依赖。
- `SBC001` 原来的一句 "Dependencies brought in this way may be absent from the SBOM" 改为 "This is a statement about the documentation; whether the SBOM holds what is brought in this way was not checked"。
- 这一节不计入 NTIA/CISA 最低要素：同一份 SBOM，开和关对照，每个最低要素的结果完全相同（有测试）。

## 三、需要知道的一点

对照产生的发现（`SBC001`–`SBC005`、`SBC030`）和以前一样列在发现清单里。默认的 `--fail-on error` 下它们不会改变退出码（都是 warning 或 note）；用 `--fail-on warning` 时，源码输入会比 0.5.3 多出这些 warning，退出码可能从 0 变成 1。不想要就加 `--no-coverage`。只有 SBOM、没有源码时不产生任何新发现。

## 四、回归测试

通过正常命令行入口（安装后的 `sbomcheck` 命令，Ubuntu 24.04，Syft 1.57.1 真实运行，样例源码 `1_analysis_object/sbomcheck/samples/source/demo-iot-gateway`）：

| 场景 | 结果 |
|---|---|
| 源码目录 | 对照已执行：3 种引入方式，Syft 1.57.1 文档声明 1 种、未声明 2 种；0 error、18 warning、1 note |
| 源码压缩包 | 同上，引入方式和证据与目录输入相同 |
| 已有 SBOM + `--source` | 同上；最低要素结果与"只有 SBOM"逐项相同 |
| 只有 SBOM | `Not evaluated`；0 error、15 warning、1 note，与 `--no-coverage` 的发现相同 |
| 源码目录 + `--no-coverage` | `Not run`；0 error、15 warning、1 note |
| 源码目录 + `--coverage`（旧命令） | 与不写时相同 |

五种情况的 NTIA 2021 都是 2/7、CISA 2026 都是 7/17。

自动测试：新增 10 项，替换原来"默认关闭"的 1 项（都经 `cli.main` 入口），覆盖上面各场景，以及支持表没有该确切版本、支持表没有该生成器（三种情况）、两个开关互斥、`--source` 不存在。测试套件 587 项，在 Python 3.9.25、3.11.18、3.12.3、3.13.18 上全部通过。三个示例流程用 0.5.4 跑完，仓库里的示例运行已更新。

不写 `--coverage` 复现报告的命令（在仓库根目录）：

```bash
./pipeline_harness/sbomcheck/run.sh check 1_analysis_object/sbomcheck/samples/source/demo-iot-gateway \
    --tool syft --tool-version 1.57.1 --format cyclonedx --out-dir /tmp/sbomcheck-demo
```

## 五、未执行的验证

- 0.5.4 没有在 WSL Ubuntu-20.04 上运行过。
- 真实运行只用了 Syft 1.57.1；Trivy、cdxgen、ORT、ScanCode.io 的真实生成没有重跑（支持表没收录生成器的情况用测试覆盖）。
- 规则评估、真实 SBOM 评估、SBOM 比较没有重跑：检查规则和比较没有改动。评估脚本对源码输入的后续运行会默认带上对照结果。
