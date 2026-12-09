# sbomcheck 0.5.12 变更说明

基于 0.5.11，只改一件事：SBOM 里只有根项目时，组件级元素怎么判、怎么提示、组件数怎么显示。补了回归测试，用 468 份现成的 SBOM 重跑并和 0.5.11 的报告逐项对比。

命令行、退出码逻辑、其他字段规则、文档支持表、生成器适配、相似度算法都没有改。没有新增任何依赖枚举或恢复功能。没有重新运行任何 SBOM 生成器。

## 1. 改了什么

### 1.1 只有根项目：按根项目自己的字段判

**原来的问题。** 0.5.11 已经把根项目当组件逐项检查，缺字段会产生 `SBC011`，位置指向 `/metadata/component`。但只要没有别的组件，汇总就把所有组件级结果覆盖成 `no components`。于是表里写 `NO COMPONENTS`，findings 里写 `missing on 1 of 1 components`；根项目有名字，Component Name 也不算满足。

**依据。** 根项目是组件：NTIA《Framing Software Component Transparency》第二版（2021）把 product 视为 component 的一种，即 SBOM 的 primary component；CISA 2026 的组件数据适用于 target component 和所有列出的子组件。

**现在的行为**（`conformance.py::_field_row`）：

| 文档里有什么 | 组件级元素的结果 |
|---|---|
| 只有根项目 | 按根项目的实际字段：`present`、`missing`、`malformed`、`unspecified` 或 `not expressible`。单个组件不会是 `partial` |
| 根项目和其他组件都没有 | `no components`（JSON 小写，报告里 `NO COMPONENTS`），不产生任何指向组件的 finding。这个判断排在 `not expressible` 之前 |
| 有其他组件（含根项目下的嵌套组件） | 和 0.5.11 完全一样 |

字段本身的判定规则没有动：缺版本仍是 `missing`，只有文档里写了 `NOASSERTION` 这类值才是 `unspecified`，不会替文档补值。依赖关系也按原规则：什么都没声明是 `missing`，声明了空的 `dependsOn` 是 `present`。

### 1.2 新提示 `Q-ROOT-ONLY`

| 项 | 值 |
|---|---|
| ID | `Q-ROOT-ONLY` |
| class | `SBC022` |
| level | note |
| kind | heuristic |
| 消息 | `Only the root component is listed in the component inventory.` |

文档有根项目、且没有任何其他组件（包括根项目下的嵌套组件）时触发。每份文档只报一次，和运行几个 profile 无关；位置指向根记录；出现在 Markdown、JSON 和 SARIF 里。它不计入 minimum element，不是六类 validity error 之一，不依赖 `--source`。真正没有任何组件时不触发。

用 note，是因为只有根项目本身不能证明缺了依赖。消息不说“项目没有依赖”，也不说“SBOM 不完整”。

规则总数从 41 变成 42（启发式规则 6 条变 7 条）。六条 error 规则不变。

### 1.3 组件数量的显示

终端摘要和 `report.md` 统一写成“总数（root，additional）”：

```
Components: 1 (root: 1, additional: 0)
Components: 22 (root: 1, additional: 21)
Components: 0 (root: 0, additional: 0)
```

总数仍然包含根项目。`additional` 是根项目之外所有被检查的组件，包括嵌套组件；不叫 dependencies，因为组件记录不一定有已声明的依赖关系。

`report.json` 的 `sbom_summary.components` 保持原来的整数和含义，新增 `root_components`、`additional_components`，三者满足 `components = root_components + additional_components`。`described_component` 等字段不变。

## 2. 测试

| 环境 | 命令 | 结果 |
|---|---|---|
| Python 3.9.25 | `python -m pytest -q` | 840 passed |
| Python 3.11.18 | `python -m pytest -q` | 840 passed |
| Python 3.12.3 | `python -m pytest -q` | 840 passed |
| Python 3.13.18 | `python -m pytest -q` | 840 passed |

840 = 0.5.11 的 816 + 新增 24（`tests/test_root_only.py`）。24 个新测试里有 20 个在 0.5.11 上失败。

新测试覆盖：CycloneDX 1.6 和 SPDX 2.3 只有根项目（都实际运行）；根项目字段 malformed；`NOASSERTION`；CycloneDX 1.4、1.5 不能表达的字段；根项目字段齐全并声明无依赖；真正的空文档（CycloneDX 和 SPDX）；顶层为空但根项目下有嵌套组件；根项目加其他组件；没有根项目但有其他组件；一个或两个 profile 下提示只出现一次；三种报告格式和终端摘要一致。

**改了两个旧测试的样本，断言没动。** `test_an_sbom_without_components_reads_no_components_in_capitals` 和 `test_empty_sbom_has_no_components_to_check` 原来用的样本保留了 `metadata.component`，只是按旧逻辑才算“空”。现在样本同时去掉 `metadata.component`，成为真正的空文档。

**126 个标注样本没有动。** 没有改标签，没有新增样本（126 个里没有只有根项目或空清单的）。用 `eval/run_rule_cases.py --previous` 对 0.5.11 和 0.5.12 各跑一遍，结果相同：186 个违规全部报出，无误报，700 个标注位置全部命中。新增的覆盖都在单元测试里，`Q-ROOT-ONLY` 不进入检出率计算。

## 3. 468 份 SBOM 重跑

输入是 `sbomcheck-0.5.12-review-inputs.zip` 里的 468 份原始 SBOM 和它们的 0.5.11 报告。没有重新生成 SBOM。新报告另存，没有覆盖旧报告。

| 核对项 | 结果 |
|---|---|
| SHA-256（清单、0.5.11 报告里的记录、实际文件三方一致） | 468 / 468 |
| 运行状态 | 468 份全部完成，退出码都是 1（有 finding），和 0.5.11 相同；没有执行失败 |
| 有其他组件的 385 份 | 每个字段的结果和 Detail、每条 finding（按规则、profile、级别、位置比较）全部相同 |
| 只有根项目的 83 份（23 个仓库） | 组件级结果从 `no components` 改为根项目的实际结果；每份新增一条 `Q-ROOT-ONLY`；没有 finding 消失 |
| 真正没有任何组件 | 0 份 |
| 六类 validity 规则 | 逐份相同：schema 2、时间戳 52、重复标识 5、悬空引用 32、哈希长度 0、PURL 语法 0；合计 91 份不同的文档 |

83 份的分布和交付前的核对一致：Syft 4/4，Trivy 21/21，ORT 0/4，ScanCode.io 17/12（CycloneDX/SPDX）。

**83 份重新分类的结果**（不是简单给 Missing 加 83）：

| 元素 | present | missing | unspecified |
|---|---|---|---|
| Component Name | 83 | 0 | 0 |
| Component Version | 4 | 79 | 0 |
| Supplier Name（NTIA） | 0 | 79 | 4 |
| Component Producer（CISA） | 0 | 83 | 0 |
| Identifiers | 0 | 83 | 0 |
| Hash Value / Hash Algorithm | 0 | 83 | 0 |
| License | 0 | 42 | 41 |
| Dependency Relationship | 38 | 45 | 0 |

- 版本 present 的 4 份都是 ORT 的 SPDX，写的是 git commit。
- 依赖关系 present 的 38 份是 Trivy 的 CycloneDX（21 份，根项目的 `dependsOn` 是空数组）和 ScanCode.io 的 CycloneDX（17 份，根项目有一条不带 `dependsOn` 的依赖项）。按现有规则，这是文档声明“根项目没有依赖”，算满足。

## 4. 对论文的影响

以下数字都来自这次重跑。

| 论文里的内容 | 0.5.11 | 0.5.12 |
|---|---|---|
| NTIA 满足元素数的中位数 | 2 / 7 | **3 / 7** |
| CISA 满足元素数的中位数 | 7 / 17 | 7 / 17 |
| 单份文档最多满足 | 6 / 7，11 / 17 | 不变 |
| “没有文档满足任一基线的全部元素” | 成立 | 仍成立 |
| validity 的 91 份及表 6 | — | 不变 |
| 表 4 组件级各行 | 四列合计 385 | 每个元素七种状态合计 468 |
| 表 5 NanoMQ | Component Name / Version：NO COMPONENTS | Name：PRESENT；Version：MISSING |
| 表 5 Fledge | — | 不变 |

表 4 中变化的行（Full / Partial / Missing）：

| 元素 | 0.5.11 | 0.5.12 |
|---|---|---|
| Supplier Name | 1 / 70 / 308 | 1 / 70 / 387 |
| Component Name | 379 / 6 / 0 | 462 / 6 / 0 |
| Component Version | 39 / 338 / 8 | 43 / 338 / 87 |
| Identifiers | 49 / 335 / 1 | 49 / 335 / 84 |
| Dependency Relationship | 174 / 177 / 34 | 212 / 177 / 79 |
| Hash Value、Hash Algorithm | 0 / 130 / 255 | 0 / 130 / 338 |
| License | 2 / 143 / 137 | 2 / 143 / 179 |
| Component Producer | 1 / 70 / 314 | 1 / 70 / 397 |

文档级元素的各行没有变化。表里不显示的状态：Supplier Name 有 10 份 unspecified，License 有 144 份 unspecified，Author Signature 和 SBOM Version 各有 208 份 not expressible（SPDX 2.3）。

Fledge 和 NanoMQ 两份案例报告用本地的同一 commit 源码（GitHub 归档）带 `--source` 重跑：机制对照的行与原报告逐行相同；Fledge 的字段结果不变；NanoMQ 的组件级结果如上表，并多一条 `Q-ROOT-ONLY`。

## 5. 没有做、没有验证的

- 没有在 WSL 或你的服务器上运行，以上都在沙箱（Ubuntu 24.04，x86_64）里完成。
- sbomqs、sbom-tools 没有重跑；本次改动不涉及它们的结果。
- `4_analysis_output/sbomcheck/evaluation/` 下库内存放的旧评估结果（六个 LF Edge 项目，由更早的版本生成）没有重新生成，其中“SBOM 没有组件”一列仍是旧口径。
- 97 / 260 的机制对照没有重跑；本次改动不涉及机制识别和支持表。
