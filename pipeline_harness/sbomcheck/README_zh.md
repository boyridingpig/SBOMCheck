# sbomcheck 在 Linux 上的使用说明（0.5.12）

sbomcheck 是 SBOM **检查器**，不是生成器。给它一份 SBOM，它判断四件事，并为每个结论给出证据：

1. SBOM 是否满足指定标准（**NTIA 2021**、**CISA 2026** 最小元素）；
2. 字段值在它声明的格式版本下是否有效；
3. SBOM 内部是否自相矛盾；
4. 每个结论对应 SBOM 里的哪个位置、哪个原始值。

输入可以是已有的 SBOM（CycloneDX 1.4–1.7 JSON、SPDX 2.3 JSON），也可以是源码目录或源码压缩包；
给源码时，先用你指定的生成器、版本和格式生成 SBOM，再检查。

它不枚举依赖，不恢复缺失的依赖，不判断依赖是否列全，不把多个生成器的输出合并成"标准答案"；
不分析镜像、固件、二进制或运行环境；不做签名的密码学验证；没有 CBOM 和 AI-BOM 的专门检查。

## 1. 准备

- Linux，bash，GNU tar，gzip
- Python 3.9 及以上，带 `venv` 模块（Debian/Ubuntu：`sudo apt install python3-venv`）
- 首次运行需要联网：PyPI，以及所选生成器的下载地址
- 输入是仓库地址时、以及跑评测时需要 `git`

脚本不改动系统的 Python、Java、Node.js。虚拟环境在 `3_security_analysis/sbomcheck/.venv`，
生成器放在 `~/.cache/sbomcheck/tools`。

检查之前不需要先做任何准备：第一次运行 `check`、`tools` 或 `--version` 时自动建好 Python 环境，
`check` 用到哪个生成器版本就自动下载哪个。

```bash
./pipeline_harness/sbomcheck/run.sh tools                                # 默认版本、已下载版本、支持的版本
./pipeline_harness/sbomcheck/run.sh setup                                # 可选：提前下载全部五个生成器的默认版本
./pipeline_harness/sbomcheck/run.sh setup --tools syft,trivy             # 可选：只下载这两个的默认版本
./pipeline_harness/sbomcheck/run.sh setup --tools syft --version 1.56.0  # 可选：只下载 Syft 1.56.0
```

`run.sh tools` 输出两张版本表，查看时不需要联网：

- **default**：不写 `--version` 时实际运行的版本，即内置清单里该生成器已验证的最高版本：
  Syft 1.57.2、Trivy 0.76.2、cdxgen 13.8.0、ORT 99.2.0、ScanCode.io 38.3.2。`tools`、`check`、`setup` 都从同一份清单取这个值。
- **downloaded versions**：已经下载到本机缓存里的版本。
- **supported versions**：其余已验证的版本，从新到旧。两张表合起来是全部 43 个已验证版本。

版本选择的规则：

- 不写 `--version`：用默认版本，本机没有就下载。缓存里或 PATH 上有旧版本也不会拿来顶替。
- 写了 `--version`：用指定的版本。
- PATH 上的生成器只有恰好是所选版本时才会被复用。
- 加了 `--no-download` 而所选版本本机没有：报错。
- `setup` 带 `--version` 时必须用 `--tools` 指定恰好一个生成器，否则在下载前就报错。

| 生成器 | 默认版本 | 下载的内容 | 占用磁盘 |
|---|---|---|---|
| Syft | 1.57.2 | release 二进制，按 release 校验文件核对 | 88 MB |
| Trivy | 0.76.2 | release 二进制，按 release 校验文件核对 | 169 MB |
| cdxgen | 13.8.0 | npm 包；本机没有符合要求的 Node.js 时，另外下载一个独立的 Node.js 24.22.3 | 59 MB + Node.js |
| ORT | 99.2.0 | release 压缩包（核对 SHA-256）、独立的 Temurin JRE 25.0.5、独立虚拟环境里的 python-inspector 0.15.2 | 515 MB |
| ScanCode.io | 38.3.2 | 独立虚拟环境，用本机的 Python 3.12–3.14 建立 | 1.2 GB |

ScanCode.io 在本机虚拟环境里运行，没有使用容器镜像。本机没有 Python 3.12–3.14 时会用 `uv` 提供一个
（PATH 上的 `uv`，没有则从 PyPI 装到缓存里）；也可用 `SBOMCHECK_SCANCODEIO_PYTHON` 指定解释器。

0.5.9 删除了三个选项，再用会报参数错误（退出码 2）：`setup --python-only`、`setup --all-tools`、`check --coverage`。
`--tool-version` 改名为 `--version`，旧名字同样报错。

## 2. 运行示例

```bash
./pipeline_harness/sbomcheck/run.sh
```

不带参数时运行一个标明为"示例"的流程，共三次检查：已有的 CycloneDX SBOM、已有的 SPDX 2.3 SBOM、
示例源码压缩包 → Syft（默认版本）→ CycloneDX SBOM → 检查。三步都以退出码 1 结束（这些样本有 warning），
流程末尾的汇总会区分"报告已生成"和"运行失败"；只要没有运行失败，整个流程的退出码是 0。不想联网时用 `run.sh demo --offline`，只跑前两步。
结果在 `4_analysis_output/sbomcheck/runs/demo-<时间>-<进程号>/` 下。

## 3. 检查自己的输入

```bash
# 已有的 SBOM
./pipeline_harness/sbomcheck/run.sh check /path/to/sbom.json --out-dir /path/to/results

# 源码压缩包或源码目录：生成器和格式由你指定，生成器用默认版本
./pipeline_harness/sbomcheck/run.sh check /path/to/app.zip --tool syft --format cyclonedx

# 换一个生成器版本
./pipeline_harness/sbomcheck/run.sh check /path/to/app.zip \
    --tool syft --version 1.56.0 --format cyclonedx --out-dir /path/to/results

# ORT 和 ScanCode.io，两种格式都可以；输入可以是 git 检出的目录、普通目录或源码压缩包
./pipeline_harness/sbomcheck/run.sh check /path/to/checkout --tool ort --format spdx
./pipeline_harness/sbomcheck/run.sh check /path/to/app.tar.gz --tool ort --format cyclonedx
./pipeline_harness/sbomcheck/run.sh check /path/to/app.tar.gz --tool scancodeio --format cyclonedx

# 公开的 GitHub 仓库，直接给地址，不用先 git clone（0.5.6 起）
./pipeline_harness/sbomcheck/run.sh check https://github.com/lf-edge/ekuiper --tool syft --format spdx
```

`--out-dir` 可以不写，结果会放到 `4_analysis_output/sbomcheck/runs/` 下的新目录，运行结束时终端最后一行会打印这个目录。

走哪条流程由输入决定：`.json` 是 SBOM；`.zip`、`.tar`、`.tar.gz`、`.tgz`、`.tar.bz2`、`.tar.xz`
和目录是软件；`https://github.com/<owner>/<repo>`（末尾可带 `/` 或 `.git`）是先下载再按源码目录处理的软件。

仓库地址只支持公开的 GitHub 仓库、HTTPS、默认分支。工具用 `git clone --depth 1` 把源码下载到本次运行自己的临时目录，
之后和本地源码目录走同一套流程（生成器、版本、格式任选，引入方式对照照常），结束后删除临时目录（`--keep-workdir` 保留）。
`report.json` 的 `run.source` 记录原始地址和实际检出的完整 commit SHA。下载失败时退出码为 2，`status.json` 里
`failed_step` 为 `source-download`，`error` 是 Git 报告的原因。需要本机有 `git`；不下载子模块；不读取也不修改
`manifest.tsv`，不依赖 `fetch_samples.sh`。

| 选项 | 含义 |
|---|---|
| `--tool` | `syft`、`trivy`、`cdxgen`、`ort`、`scancodeio` |
| `--version` | 生成器版本，如 `1.56.0`。不写时用该生成器的默认版本（见 `run.sh tools`），本机没有就自动下载。`run.sh --version`（写在命令前面）显示 sbomcheck 自身的版本 |
| `--format` | `cyclonedx` 或 `spdx`（SPDX 2.3）。cdxgen 只能选 `cyclonedx`（它的 SPDX 输出是 3.0.1，本工具不读） |
| `--out-dir` | 结果目录。不写时放在 `4_analysis_output/sbomcheck/runs/` 下的新目录 |
| `--fail-on` | 达到哪个级别的发现时退出码为 1：`error`、`warning`（默认）、`note`、`never`。报告都照常生成 |
| `--source`、`--no-coverage` | 有源码时（输入是源码目录或压缩包，或输入是 SBOM 并用 `--source 目录` 给出源码），默认把"项目用到的依赖引入方式"和"生成器文档声明的支持情况"对照一遍，写进报告；不计入 NTIA/CISA 最低要素的结果。只有 SBOM 时报告写"未评估：未提供源码"。`--no-coverage` 关闭；旧的 `--coverage` 仍可使用 |
| `--profile` | 只按一个标准检查：`ntia-2021` 或 `cisa-2026`。默认两个都查 |
| `--no-download` | 不下载生成器；本机没有所要的版本就报错 |
| `--quiet` | 只输出一行结果 |

五个生成器都只接收源码目录或源码压缩包，只读源码，不安装被分析项目的依赖，不构建。

- **ORT** 只运行 Analyzer 和 Reporter 两步。Analyzer 会调用项目的包管理器解析依赖，可能联网取包的元数据；
  某个包管理器缺失或某个清单解析不了时，ORT 记为 issue 并照常输出，sbomcheck 把这些 issue 写进
  `generator.log` 和 `report.json`。
- **ORT 与没有版本控制的源码**：ORT 99.0.0 会把每个项目的版本控制信息与被分析目录的版本控制状态比对。源码压缩包或普通目录没有这个状态，
  如果项目自己的元数据里写了仓库地址（例如 `setup.py` 的 `url`），Analyzer 会报 `VcsInfo ... cannot be found in Repository` 并退出。
  遇到这种输入，sbomcheck 把源码复制一份（硬链接，不改动原目录），只补上 ORT 需要的最少 Git 上下文再交给 ORT：
  远程地址写成 `https://sbomcheck.invalid/source-without-version-control/<名称>`（`.invalid` 是保留域名，不会解析，表明这不是真实仓库）；
  版本号用压缩包自己记录的提交号（`git archive` 生成的压缩包都有，GitHub、GitLab 的源码包即是），没有就留空。
  这两个值会出现在 SBOM 里 ORT 原本写仓库信息的位置，`report.md`（"Source version control" 一行）、`report.json`
  （`run.generator.source_context`）和 `generator.log` 开头都会写明。受版本控制的目录按原样分析，不做任何处理。
- **ScanCode.io** 默认用只读清单和锁文件的流水线（eKuiper 上 81 秒）。设
  `SBOMCHECK_SCANCODEIO_PIPELINE=scan_codebase` 可改用逐文件扫描许可证的流水线（同一项目 1411 秒）。
  这里用的是 ScanCode.io，不是 ScanCode Toolkit。

也可以不用脚本，自己安装后直接用命令：

```bash
python3 -m venv venv && . venv/bin/activate
pip install ./3_security_analysis/sbomcheck
sbomcheck check /path/to/sbom.json --out-dir results
```

## 4. 结果、证据和退出码

| 文件 | 内容 |
|---|---|
| `report.md` | 给人看的报告：每个标准一张表，每行带规则 ID；每条发现给出数量和代表性位置 |
| `report.json` | 完整结果：每条发现的全部实例，含 JSON Pointer、行号、原始值、原因；输入的 SHA-256、工具和生成器版本、实际命令 |
| `report.sarif` | SARIF 2.1.0：`ruleId` 是具体规则 ID，位置含行号和 JSON Pointer |
| `status.json` | 本次运行的状态。运行失败时也会写 |
| `sbom.<工具>-<版本>.<cdx 或 spdx>.json` | 生成的 SBOM（输入为软件时） |
| `generator.log` | 生成器的命令行、输出和 ORT 记录的 issue（输入为软件时） |

每条规则有稳定的 ID（如 `NTIA-SUPPLIER-NAME`、`CISA-PRODUCER`、`FMT-TIMESTAMP`、`C-DANGLING-DEP`）。
规则依据哪份标准的哪一节、读哪个字段、什么条件下报告，见规则映射表：

```bash
./pipeline_harness/sbomcheck/run.sh rules                  # 全部规则
./pipeline_harness/sbomcheck/run.sh rules C-DANGLING-DEP   # 一条规则
```

表里的"类型"说明规则的依据：标准要求、标准建议（只进表格，不产生发现）、格式约束、启发式（sbomcheck 自己的观察）。
文档版见 `3_security_analysis/sbomcheck/docs/rules.md`。

"存在"和"有效"分开统计。例如时间戳 `2026-99-99T25:61:61Z` 是"存在但无效"（MALFORMED）；
`signature` 分别报告是否存在、结构是否有效、是否做了密码学验证（本工具不做验证）。
格式版本不在支持范围内的 SBOM（如 CycloneDX 1.3、SPDX 2.2、SPDX 3.x）直接拒绝，不会按别的版本去读。

| 退出码 | 含义 |
|---|---|
| `0` | 运行完成，没有达到 `--fail-on` 级别的发现。默认（`warning`）下即：没有发现，或只有 note |
| `1` | 运行完成，有达到 `--fail-on` 级别的发现。默认下即：有 warning 或 error。报告照常保留 |
| `2` | 运行失败：输入有误、SBOM 版本不支持、生成器缺失或失败、SBOM 读不了等。不产生报告，原因和失败步骤写在 `status.json` |
| `129`、`130`、`143` | 被 SIGHUP、SIGINT、SIGTERM 中断 |

没有终端时不会等待输入：缺少 `--tool` 或 `--format` 直接报错退出。

## 5. 其他命令

```bash
./pipeline_harness/sbomcheck/run.sh tools                 # 每个生成器的默认版本、已下载版本、支持的版本
./pipeline_harness/sbomcheck/run.sh test                  # 运行单元测试
./pipeline_harness/sbomcheck/run.sh evaluate rules        # 规则判断评测：带标签样例，对比旧版本和外部检查器
./pipeline_harness/sbomcheck/run.sh evaluate generators   # 在真实项目上跑 ORT 和 ScanCode.io，两种格式，逐个检查
./pipeline_harness/sbomcheck/run.sh evaluate compare      # 同一项目的 SBOM 在不同生成器、版本、格式、输入之间对比
./pipeline_harness/sbomcheck/run.sh compare a.json b.json # 对比两个 SBOM，输出 compare.json 和 compare.md
./pipeline_harness/sbomcheck/run.sh evaluate              # 0.3.0 的 Syft / Trivy / cdxgen 矩阵
./pipeline_harness/sbomcheck/run.sh help
```

`evaluate rules` 要对比旧版本时，把 `SBOMCHECK_PREVIOUS_SRC` 设为旧版本的 `src/` 目录。
评测结果和它们能说明什么、不能说明什么，见 `4_analysis_output/sbomcheck/evaluation/README.md`。

## 6. 常见问题

| 现象 | 处理 |
|---|---|
| `the Python modules venv and ensurepip are missing` | `sudo apt install python3-venv` |
| `could not install sbomcheck` | 首次运行需要能访问 PyPI |
| `... is not installed and downloads are disabled` | 去掉 `--no-download`，或先执行 `run.sh setup --tools <生成器>` |
| `unsupported SBOM: ...` | SBOM 的格式版本不在支持范围内（CycloneDX 1.4–1.7、SPDX 2.3） |
| `cdxgen ... declares Node.js >=24, but node on PATH is ...` | 执行 `run.sh setup`，或换用符合要求的 Node.js |
| ORT 的结果里某个生态没有组件 | 看 `generator.log` 里的 issue：对应的包管理器没装、没有锁文件，或者连不上包仓库 |
| ScanCode.io 提示 `needs Python 3.12 to 3.14 ... uv could not fetch one` | 安装一个 Python 3.12–3.14，并设置 `SBOMCHECK_SCANCODEIO_PYTHON=/path/to/python3.12` |
| 仓库目录只读 | 设置 `SBOMCHECK_VENV=/可写目录/.venv` 和 `SBOMCHECK_RUNS_DIR=/可写目录/runs`。安装时仍会在源码目录写入 `*.egg-info`，只读检出的情况没有验证 |
| 想用已安装的生成器 | 设置 `SBOMCHECK_SYFT_BIN`、`SBOMCHECK_TRIVY_BIN`、`SBOMCHECK_CDXGEN_BIN`、`SBOMCHECK_ORT_BIN`、`SBOMCHECK_SCANCODEIO_BIN`；ORT 用的 Java 可用 `SBOMCHECK_JAVA_HOME` 指定（需 25 及以上） |

## 7. 本机部署说明

0.3.0+local.2 的本机修订全部保留：入口自动选择可用的 Python（系统 Python 3.8 不够时复用已建立的虚拟环境或
Anaconda/Miniconda 的 Python）；输出路径会覆盖输入文件时在写入前拒绝；缓存里的生成器必须报告出指定版本。

0.4.0 已由使用者在 WSL Ubuntu 20.04 上验收：`run.sh setup` 一次装齐五个生成器并复用缓存，带标签样例和外部基线的结果复现，
ORT 和 ScanCode.io 对 Python、JavaScript 源码生成两种格式。0.4.1 修正了那次验收指出的四个问题（见
[CHANGES_0.4.1_zh.md](CHANGES_0.4.1_zh.md)），也已在同一环境验收：补丁与压缩包一致、五个生成器统一安装、489 个测试、
三个反例、ORT 对 Fledge 源码包和普通目录、规则评测数字都已复现。那次验收又指出两个引用判定问题，0.4.2 修正了它们（见
[CHANGES_0.4.2_zh.md](CHANGES_0.4.2_zh.md)）。0.5.0 新增两个 SBOM 的比较（`sbomcheck compare`、
`run.sh evaluate compare`，见 [CHANGES_0.5.0_zh.md](CHANGES_0.5.0_zh.md)），检查部分不变；0.5.0 已在 WSL 上验收，
验收找出的比较功能的五个问题由 0.5.1 修正（见 [CHANGES_0.5.1_zh.md](CHANGES_0.5.1_zh.md)）。0.5.1 已在 WSL 上验收，四项通过；
剩下的一项（批量评估漏记生成器启动前失败的运行）由 0.5.2 修正（见 [CHANGES_0.5.2_zh.md](CHANGES_0.5.2_zh.md)）。0.5.2 与 sbomqs 2.1.3 的 CISA 2026 模式对比后，
发现两处规则解读不成立、评估脚本有一处排除的前提不成立，由 0.5.3 修正（见 [CHANGES_0.5.3_zh.md](CHANGES_0.5.3_zh.md)）：
CISA 的 Component Producer 只认创建方（CycloneDX `manufacturer`、SPDX `originator`），不再用 supplier 代替；
SPDX 2.3 的 SBOM Generation Context 从 `creationInfo.comment` 读取。0.5.4 把依赖引入方式与生成器文档的对照改为默认开启
（见 [CHANGES_0.5.4_zh.md](CHANGES_0.5.4_zh.md)），识别规则、支持表和检查规则都没有改。0.5.5 校验 CPE 的格式：
此前组件唯一的标识符即使是格式错误的 CPE（比如字符串 `foo`）也算"有标识符"（见 [CHANGES_0.5.5_zh.md](CHANGES_0.5.5_zh.md)）。
0.5.6 让 `check` 直接接受公开 GitHub 仓库的地址（见 [CHANGES_0.5.6_zh.md](CHANGES_0.5.6_zh.md)），检查规则没有改。
0.5.7 只改 `report.md` 的展示文字（见 [CHANGES_0.5.7_zh.md](CHANGES_0.5.7_zh.md)），检查规则、触发条件、评分和命令行参数都没有改。
0.5.8 在 `run.sh tools` 里列出每个生成器可选的多个版本（见 [CHANGES_0.5.8_zh.md](CHANGES_0.5.8_zh.md)），`check` 的行为没有改。
0.5.9 改了命令行：`--version`、默认版本、`tools` 的两张表、`help`、默认退出阈值（见 [CHANGES_0.5.9_zh.md](CHANGES_0.5.9_zh.md)），检查规则没有改。
0.5.3 至 0.5.12 没有在 WSL 上运行过。0.5.12 改了只有根项目的 SBOM 的判断：组件级元素按根项目自己的字段给结果，不再一律显示 `NO COMPONENTS`；另加一条提示 `Q-ROOT-ONLY`，组件数写成“总数（root，additional）”，见 [CHANGES_0.5.12_zh.md](CHANGES_0.5.12_zh.md)。0.5.11 修正了 Cargo 工作区锁文件的判断和 ORT 99.0.0 对 `pyproject.toml` 的条件支持，见 [CHANGES_0.5.11_zh.md](CHANGES_0.5.11_zh.md)。0.5.10 把 ORT 99.0.0 和 ScanCode.io 38.2.0 补进了依赖引入方式的文档支持表，命令行不变，见 [CHANGES_0.5.10_zh.md](CHANGES_0.5.10_zh.md)。

仍然**未验证**：ORT 解析 Go 和带锁文件的 npm 项目；本机没有 Python 3.12–3.14 时由 `uv` 下载解释器；
ORT 对 Mercurial、Subversion 管理的目录；Docker、CI。详见 [README.md](README.md) 的 "What was verified"。

这是本地适配，没有向 SafeIoT 官方仓库提交，也没有被官方合并或部署。

更完整的说明（英文）：[README.md](README.md)。
