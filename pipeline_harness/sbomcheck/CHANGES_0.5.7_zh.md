# sbomcheck 0.5.7 变更说明

基线：0.5.6。只改 `report.md` 的展示文字，共五处。检查规则、触发条件、评分、命令行参数都没有改。

## 一、改动

| # | 位置 | 0.5.6 | 0.5.7 |
|---|---|---|---|
| 1 | NTIA、CISA 两张表的 Result 列 | `present`、`no components` 是小写，其余大写 | 全部大写：`PRESENT`、`NO COMPONENTS`；`PARTIAL`、`MISSING`、`MALFORMED`、`UNSPECIFIED`、`NOT EXPRESSIBLE` 不变 |
| 2 | 第 4 节标题 | Format and internal consistency | Format Issues |
| 3 | `Q-DEFAULT-AUTHOR` 的提示 | SBOM author is the generator's default value (Anchore, Inc), not the party that produced this SBOM | The recorded SBOM author matches the generator's default organization name (Anchore, Inc). |
| 4 | Dependency mechanisms 一节末尾 | "Each row compares the source tree with documentation. …" 一段 | 删除 |
| 5 | Findings 一节末尾 | "A field counted as present was not compared with the source code; …" 一段 | 删除 |

说明：

- **第 1 项只动表格里的那一列。** `report.json` 里的状态值仍是小写（`present`、`no components`），发现列表正文里的 "missing"、"marked NOASSERTION" 等措辞也没动。
- **第 2 项**：章节编号仍是自动的（只选一个标准时是第 3 节），表格和空结果提示 "No issue found." 不变。
- **第 3 项**：括号里是这份 SBOM 里实际记录的名字（Syft 是 `Anchore, Inc`，Trivy 是 `aquasecurity`，cdxgen 是 `OWASP Foundation`）。规则仍是 `suspicious`、warning，触发条件和 Count 不变。同一句话出现在三处：`report.json` 的 `consistency[].message`、第 4 节的表格、Findings 列表；Findings 那一行按所有发现的统一写法在句子后面接个数和示例，即 `… (Anchore, Inc) (1). For example …`。`report.sarif` 用的是 Findings 的那句。代码里用的是直撇号（`generator's`），与报告其余文字一致。
- **第 4 项**保留的内容：机制表、源码文件和行号、读的是哪一版生成器文档、`yes` / `not-declared` / `(review)` 的图例、判断逻辑。`SBC001` 发现里的那句 "This is a statement about the documentation; whether the SBOM holds what is brought in this way was not checked" 也还在。
- **第 5 项**保留的内容：每条发现，以及指向 `report.json` 的定位说明。报告现在以这句定位说明结尾。

## 二、验收

环境：Ubuntu 24.04.5，x86_64，Python 3.13.18，2026-11-27（UTC）。没有在 WSL 或服务器上运行过。

**实际生成的报告。** 用真实的 Syft 1.57.1 对仓库里的 `demo-iot-gateway` 源码目录生成 SPDX 格式的 SBOM（作者一栏是 `Organization: Anchore, Inc`，会触发 `Q-DEFAULT-AUTHOR`）并检查：

```bash
./pipeline_harness/sbomcheck/run.sh check 1_analysis_object/sbomcheck/samples/source/demo-iot-gateway \
    --tool syft --tool-version 1.57.1 --format spdx --out-dir <输出目录>
```

| 核对项 | 结果 |
|---|---|
| Result 列 | 28 行（NTIA 11，CISA 17）全是大写；出现了 `PRESENT`、`PARTIAL`、`MISSING`、`UNSPECIFIED`、`NOT EXPRESSIBLE` |
| 第 4 节标题 | `## 4. Format Issues` |
| 作者提示 | 第 4 节和 Findings（`F013`）都是新句子，Count 为 1，Kind 为 `suspicious` |
| 两处段落 | 都不在报告里；图例和定位说明还在 |

**同一份 SBOM，0.5.6 与 0.5.7 对比。** `report.json` 只有四处不同：`Q-DEFAULT-AUTHOR` 的两条 message（`consistency` 和 `findings` 各一条）、版本号、日期。两版都是 0 个 error、12 个 warning、4 个 note。`report.md` 的差异就是上表五处。

**全部样本，0.5.6 与 0.5.7 对比。** 126 个带标签样本加 62 份真实 SBOM，共 188 个文件，两版各检查一遍，比较完整的 `report.json`（去掉版本号和日期）和退出码：164 个完全相同；另外 24 个命中了 `Q-DEFAULT-AUTHOR`，只有那句 message 不同。没有别的差异。

**测试。** Python 3.9、3.11、3.12、3.13 各 698 个通过：原有 688 个，加新增的 10 个（`tests/test_report_wording.py`）。原有测试里有 3 处断言写的是旧文字，已改成新文字。

## 三、修改的文件

| 文件 | 改动 |
|---|---|
| `3_security_analysis/sbomcheck/src/sbomcheck/report.py` | 第 1、2、4、5 项；Findings 拼接个数时去掉句末的句号 |
| `3_security_analysis/sbomcheck/src/sbomcheck/conformance.py` | 第 3 项：`Q-DEFAULT-AUTHOR` 的 message 和它上面的注释。触发条件那一行没动 |
| `3_security_analysis/sbomcheck/tests/test_report_wording.py` | 新文件，10 个测试 |
| `3_security_analysis/sbomcheck/tests/test_sbom_and_scan.py` | 3 处断言改成新文字 |
| `3_security_analysis/sbomcheck/README.md` | 补一句：`report.md` 的 Result 列大写，`report.json` 小写 |
| `pipeline_harness/sbomcheck/README.md`、`README_zh.md` | 版本和验证记录 |
| `pyproject.toml`、`__init__.py` | 版本号 0.5.7 |
| `pipeline_harness/sbomcheck/CHANGES_0.5.7_zh.md` | 本文件 |

没有改动：`rules.yaml`、`docs/rules.md`、生成器适配、对照逻辑、评测脚本、样本、评测结果。仓库里已提交的示例报告（`example_run`）仍是 0.5.4 生成的，文字是旧的，没有重跑。
