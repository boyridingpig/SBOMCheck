# sbomcheck 0.5.10 变更说明

基于 0.5.9。只做一件事：把 ORT 和 ScanCode.io 补进“依赖引入方式与生成器文档对照”用的文档支持表，并对已有数据集按五个生成器重跑这项对照。

命令行、SBOM 生成流程、NTIA / CISA 检查、两个 SBOM 的相似度算法、退出码都没有改。没有新增生成器，没有任何依赖恢复功能。此前评估过的两处修复（`check` 与 `setup` 对手动指定生成器路径的行为、`generator.emits`）不在这个版本里。

## 1. 版本和输入

版本取自已有的生成记录，脚本不自己选：

| 生成器 | 版本 | 记录 |
|---|---|---|
| Syft | 1.57.1 | `4_analysis_output/sbomcheck/evaluation/pipeline_summary.csv` |
| Trivy | 0.76.2 | 同上 |
| cdxgen | 12.8.6、13.8.0 | 同上 |
| ORT | 99.0.0 | `evaluation/source_generators/source_generators.csv` |
| ScanCode.io | 38.2.0 | 同上 |

运行记录（`status.json`）里 ScanCode.io 使用的流水线是 `inspect_packages:StaticResolver`。ScanCode.io 38.2.0 的 `pyproject.toml` 第 62 行固定 `scancode-toolkit[packages]==32.5.0`；当时安装的环境里也是 32.5.0。

输入是 `manifest.tsv` 中七个项目的固定 commit 的源码归档。脚本会核对归档里记录的 commit 与 manifest 一致，不一致就停。

0.5.9 的默认版本（ORT 99.2.0、ScanCode.io 38.3.2 等）没有用来替换历史版本，也没有补其他版本。

## 2. 支持表

`src/sbomcheck/data/tool_support.yaml` 新增两个条目，结构、机制 ID、状态含义不变。原有三个工具的八个版本一字未动（文件只增加了 2,131 行，没有删改行）。

新条目由 `src/sbomcheck/tools/extract_tool_support.py` 从固定 tag 的上游仓库生成，只读文件，不执行其中任何代码。新增的 `--merge` 选项只增加或替换指定的版本，其余条目原样写回：

```bash
python -m sbomcheck.tools.extract_tool_support --cache /tmp/tooldocs --merge \
    --out src/sbomcheck/data/tool_support.yaml ort@99.0.0 scancodeio@v38.2.0
```

已验证：在全新的克隆上重新提取，得到的文件与随版本交付的逐字节相同。

### ORT 99.0.0（`oss-review-toolkit/ort`，tag `99.0.0`，commit `dbd50cd75509`）

读了三处：

- `website/docs/tools/analyzer.md`：Analyzer 文档列出的包管理器及其写明的限制；
- `plugins/package-managers/*/src/main/kotlin/**/*.kt`：每个包管理器插件声明的定义文件（`globsForDefinitionFiles`）；
- `model/src/main/kotlin/config/AnalyzerConfiguration.kt:49`：Analyzer 默认启用的 32 个包管理器。

一个文件算“声明支持”，要同时满足：是某个包管理器的定义文件，该包管理器在 Analyzer 文档中列出，且默认启用。共 34 个包管理器条目进表。

### ScanCode.io 38.2.0（`aboutcode-org/scancode.io`，tag `v38.2.0`，commit `07f65237559b`）

- `scanpipe/pipelines/inspect_packages.py`：流水线的包扫描步骤调用 `scan_for_application_packages`；文档字符串写明它读取清单和锁文件、不解析依赖，并指向 ScanCode Toolkit 的包解析器列表；
- `scanpipe/pipes/scancode.py:266`：该函数调用 Toolkit 的 `scancode.api.get_package_data`；
- ScanCode Toolkit `v32.5.0`（commit `abd87fb81609`）的 `src/scancode/api.py`：这个函数默认只用应用包处理器，不用系统包处理器；
- Toolkit 的 `docs/source/reference/scancode-supported-packages.rst`：官方的“支持的包清单与数据文件”页。

这一页有 135 行，其中 112 行属于应用包处理器，进表；另外 23 行是该流水线不调用的处理器（系统包等），不进表。这条依据链逐条记在表里（`evidence`，10 条，每条带文件和行号）。

### 两个工具对 34 种引入方式的判定

没有列出的都是 `not-declared`。两个工具没有任何一项是 `no`。

| 引入方式 | ORT 99.0.0 | ScanCode.io 38.2.0 |
|---|---|---|
| `go_mod` | yes | yes |
| `python_requirements` | yes | yes |
| `python_setup_py` | yes | yes |
| `python_pyproject` | not-declared | yes |
| `python_lock` | partial | partial |
| `rust_cargo_lock` | yes | yes |
| `rust_cargo_toml`（没有 lock 的 Cargo.toml） | partial | yes |
| `npm_lock` | yes | yes |
| `npm_package_json`（没有 lock 的 package.json） | partial | yes |
| `conanfile_txt` | partial | not-declared |
| `conanfile_py` | partial | yes |
| `conan_lock` | partial | not-declared |
| `bazel_module` | partial | not-declared |
| 其余 21 种（CMake 的五种、Meson、autotools、git submodule、vendored 目录、Zephyr west、ESP-IDF、PlatformIO、Yocto、vcpkg、Spack、脚本下载等） | not-declared | not-declared |

### 需要你过目的判定

下面几项不是简单的文件名匹配，是我读了上游文件后定的，依据都写在表的 `basis` 和 `note` 里：

1. **ORT 的 `partial`（没有 lock 时）。** ORT 的多个包管理器在找不到锁文件时会停止分析，除非设置 `ort.analyzer.allowDynamicVersions`（默认关闭）。官方教程 `website/docs/getting-started/tutorial.md:99` 用 `package.json` 演示了这个报错；Cargo 和 Conan 的同一行为在插件源码里（`Cargo.kt:130`、`Conan.kt:213`）。所以 `rust_cargo_toml`、`npm_package_json`、`conanfile_txt`、`conanfile_py` 标为 `partial`。
2. **ORT 的 `python_lock`、ScanCode.io 的 `python_lock`** 是 `partial`：两者都声明 `Pipfile.lock` 和 `poetry.lock`，都没有声明 `uv.lock` 和 `pdm.lock`。
3. **ORT 的 `bazel_module`** 是 `partial`：Analyzer 文档列出 Bazel 时注明“limitations: see open tasks”，定义文件是 `MODULE` 和 `MODULE.bazel`，不含 `WORKSPACE`。
4. **ORT 的 `conan_lock`** 是 `partial`：只有在 Conan 的选项 `lockfileName` 指定时才读。
5. **ORT 的 `python_setup_py`** 是 `yes`，备注里写明是否执行该文件取决于 PIP 选项 `analyzeSetupPyInsecurely`。已有的运行记录里这个选项被设为 `false`。
6. **ScanCode.io 的 `autotools_pkgconfig`** 是 `not-declared`：Toolkit 页面把 `configure` 和 `configure.ac` 列为 autotools 包的数据文件，但对应的处理器只用目录名作包名，不读其中的库检查（`src/packagedcode/build.py`）。
7. **ORT 的 `git_submodule`** 是 `not-declared`：文档里出现的 `git submodule` 是构建 ORT 自身时的命令。
8. **ORT 的 Unmanaged** 没有对应到 `vendored_dir`：它的作用是让不属于任何包管理器的文件有处可挂，不识别 vendored 的第三方代码。

### 读取代码

- `support.py`：支持表按 SBOM 里的工具名查条目。ORT 的 CycloneDX 写的是 `OSS Review Toolkit`，ScanCode.io 写的是 `ScanCode.io`，这两个名字记在表里（`names`）。原三个工具没有这一项，查法不变。
- `coverage.py`：ScanCode.io 的对照结果里多带流水线名和 Toolkit 的 tag、commit。
- `report.py`：`report.md` 的“Documentation read”一行，对 ScanCode.io 会写出 Toolkit 的版本和 commit。

## 3. 一处必须随之改的地方

`cli.py` 里从 SBOM 识别生成器的函数原来用子串匹配，`ort` 这三个字母会命中 `Acme SBOM Exporter`、`...report...` 之类的名字。0.5.9 里这只会让报告写成“支持表没有 ort 的数据”；支持表有了 ORT 之后，它会把别的工具拿去和 ORT 的文档对照，写出错误的结论。所以这次把 `ort` 改成只认名字本身（`ort`），其余四个工具的匹配方式没有动。有测试覆盖。

这是此前记在待办里的问题。本来不在这次范围内，但不改的话这次的改动会引入错误，所以一并改了；除此之外没有做别的修复。

## 4. 五个生成器的对照结果

新脚本 `3_security_analysis/sbomcheck/eval/run_mechanism_docs.py`。它对每个项目解包固定 commit 的归档，用 `check` 所用的同一个源码扫描（`detect_rules.detect`）和同一个对照函数（`coverage.coverage`），按生成记录中的每个生成器版本各比一次。不运行生成器，不读也不写 SBOM。

结果在 `4_analysis_output/sbomcheck/evaluation/mechanism_docs/`：

| 文件 | 内容 |
|---|---|
| `mechanism_docs.csv` | 138 行，每行一个（项目，生成器版本，引入方式）：项目 commit、归档校验和、生成器及版本、生成记录、实际采用的文档版本及其 tag 和 commit（ScanCode.io 另有 Toolkit 的）、检测到的引入方式、文件数、源码中的第一个位置、文档判定、依据、备注 |
| `mechanism_locations.csv` | 每种引入方式在源码中的全部位置（路径、行号、匹配到的文本） |
| `summary.csv` | 每个（项目，生成器版本）一行 |
| `environment.json` | sbomcheck 版本、支持表校验和、各生成器版本及其出处、实际采用的文档版本 |
| `README.md` | 说明和下面这些表 |

六个版本在表里都有自己的条目，**没有用到版本回退**（每一行的 `docs_exact_version` 都是 `True`）。

六个 LF Edge 项目共 20 个（项目，引入方式）组合，其中 16 个属于 C/C++ 或 IoT 构建系统：

| 生成器 | 声明支持 | 部分支持 | 未声明 | 16 个 C/C++ 与 IoT 组合中：声明 / 部分 |
|---|---|---|---|---|
| Syft 1.57.1 | 4 | 0 | 16 | 0 / 0 |
| Trivy 0.76.2 | 2 | 0 | 18 | 0 / 0 |
| cdxgen 12.8.6 | 4 | 4 | 12 | 0 / 4 |
| cdxgen 13.8.0 | 7 | 5 | 8 | 3 / 5 |
| ORT 99.0.0 | 4 | 0 | 16 | 0 / 0 |
| ScanCode.io 38.2.0 | 4 | 0 | 16 | 0 / 0 |

ORT 和 ScanCode.io 声明的 4 个是 fledge 的 `requirements` 和 `setup.py`、ekuiper 的 `setup.py` 和 `go.mod`。逐项的表见结果目录的 README。第七个项目 openleadr-rs（Rust，属于 LF Energy）也在 CSV 里，不计入上表。

“未声明”的意思是该版本的文档没有提到这种引入方式，不等于工具不支持。

## 5. 跳过记录

生成器评估脚本此前在调用 ORT、ScanCode.io 之前跳过了 `nanomq`、`client-sdk-fidoiot`、`device-sdk-c`，记录为 `not applicable`。这次：

- 这三个项目照常做了文档对照（各有源码），共 6 个（项目，生成器）组合；
- 原生成记录一字未改，仍是 `not applicable`；
- 结果的 `generation_record` 一列对这 6 个组合写的是 `not applicable (generator not run on this project)`，其余写 `completed (n runs)`；
- 这 6 个组合不计入生成器实测次数，结果里没有任何关于它们的 SBOM 的说法。

Syft、Trivy、cdxgen 没有在 openleadr-rs 上运行过，对应的 4 行写的是 `no record`。

## 6. 对原有三个工具的影响

- 支持表中三个工具的 272 条判定与 0.5.9 相同（有测试用校验和固定）。
- 批处理结果：用 0.5.9 的表和 0.5.10 的表各跑一次，三个工具的 92 行完全相同；六个 LF Edge 项目的 80 行与 `check` 对已存 SBOM 给出的结果相同。
- 把已存的 62 份 SBOM 用 0.5.9 和 0.5.10 各带 `--source` 检查一遍：三个工具的 36 份报告里 32 份完全相同；4 份（Trivy 的 fledge 和 ekuiper，两种格式）只有一处不同：`setup.py` 那条发现末尾的“Declared by”名单多了 `ort 99.0.0+, scancodeio 38.2.0+`。判定、级别、数量都没变。

## 7. 对 ORT、ScanCode.io 的 SBOM 的影响

带 `--source` 检查这两个工具的 SBOM 时，文档对照一节从“未比较”变成有结果，因此会出现此前只有另外三个工具才有的发现（`SBC001` 至 `SBC004`）。26 份已存 SBOM 上每份多 0 到 4 条 warning、0 到 2 条 note，没有新的 error；报告的其他部分逐项相同。

其中一条值得注意：ekuiper 的 4 份 ORT SBOM 报 `SBC004`（文档声明支持 `go.mod`，SBOM 里却没有 Go 组件）。我核对了原始 SBOM 和运行记录：这些 SBOM 里只有 5 个代表 `go.mod` 文件本身的条目，没有任何 Go 依赖；当时 ORT 的 Go 包管理器报错 `go: download go1.26.11 ...: toolchain not available`。也就是说，已有数据集中 ekuiper 的 ORT SBOM 缺 Go 依赖，是运行环境的 Go 版本造成的。写论文用到这几份 SBOM 时要知道这一点。

## 8. 验收

| 项目 | 结果 |
|---|---|
| 单元测试 | Python 3.9.25、3.11.18、3.12.3、3.13.18 上各 791 个通过（0.5.9 的 740 个加新增的 51 个） |
| 两个版本命中各自的文档表 | `ort 99.0.0`、`OSS Review Toolkit 99.0.0`、`scancodeio 38.2.0`、`ScanCode.io 38.2.0` 都命中，tag 和 commit 与上面一致 |
| 从源码证据到最终判定（ORT） | 临时源码树里放 `go.mod` → 扫描得到 `go_mod` 及其位置 → 判定 `yes` / `declared`，依据 `plugins/package-managers/go/src/main/kotlin/GoMod.kt:117 (GoMod; analyzer.md:33)` |
| 从源码证据到最终判定（ScanCode.io） | 放 `requirements.txt` → `python_requirements` → `yes` / `declared`，依据 `scancode-toolkit@v32.5.0:docs/source/reference/scancode-supported-packages.rst:745 (pip_requirements)` |
| `check` 整条流程 | 两个工具各一份 SBOM 加 `--source`，对照一节有结果，报告写出所读文档的版本 |
| 其他版本的回退 | `ort 99.2.0`、`scancodeio 38.3.2` 回退到 99.0.0、38.2.0，并标明不是精确版本（沿用已有逻辑） |
| 名字里只是含有 `ort` 的工具 | 不与 ORT 的文档对照 |
| 原三个工具 | 见第 6 节 |
| 重新提取 | 全新克隆上重新提取，表文件逐字节相同；Python 3.9 上也能运行 |

## 9. 复现

```bash
./pipeline_harness/sbomcheck/run.sh tools >/dev/null && 1_analysis_object/sbomcheck/fetch_samples.sh \
  && 3_security_analysis/sbomcheck/.venv/bin/python 3_security_analysis/sbomcheck/eval/run_mechanism_docs.py
```

第一段只是让 `run.sh` 建好 Python 环境，第二段按 manifest 取回固定 commit 的源码（需要能访问 github.com），第三段是批处理本身，结果写到 `4_analysis_output/sbomcheck/runs/mechanism-docs-<时间>/`；也可以在最后加一个目录名指定输出位置。

## 10. 没有做的和局限

- 没有重新运行任何生成器，没有重新生成 SBOM。
- 没有补 ORT、ScanCode.io 的其他版本，也没有补 Syft 1.57.2 等 0.5.9 默认版本的文档。
- 没有做“文档声明与实际输出是否一致”的核对；第 7 节那一条是 `check` 的已有规则报出来后我去核实的，不是系统的核对。
- 这个版本没有在 WSL 或你的服务器上运行过（**未验证**）。

## 修改的文件

```
3_security_analysis/sbomcheck/src/sbomcheck/data/tool_support.yaml          新增 ORT、ScanCode.io 两个条目
3_security_analysis/sbomcheck/src/sbomcheck/tools/extract_tool_support.py   两个工具的提取，--merge
3_security_analysis/sbomcheck/src/sbomcheck/support.py                      按 SBOM 中的工具名查条目
3_security_analysis/sbomcheck/src/sbomcheck/coverage.py                     对照结果带流水线和 Toolkit 版本
3_security_analysis/sbomcheck/src/sbomcheck/report.py                       报告写出 Toolkit 版本
3_security_analysis/sbomcheck/src/sbomcheck/cli.py                          `ort` 只认名字本身
3_security_analysis/sbomcheck/src/sbomcheck/__init__.py, pyproject.toml     版本号
3_security_analysis/sbomcheck/eval/run_mechanism_docs.py                    新增：批处理
3_security_analysis/sbomcheck/tests/test_support_ort_scancodeio.py          新增：51 个测试
3_security_analysis/sbomcheck/tests/test_sbom_and_scan.py                   一个用例的预期文字
3_security_analysis/sbomcheck/README.md
4_analysis_output/sbomcheck/evaluation/README.md
4_analysis_output/sbomcheck/evaluation/mechanism_docs/                      新增：结果和说明
pipeline_harness/sbomcheck/README.md, README_zh.md, CHANGES_0.5.10_zh.md
```
