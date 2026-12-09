# sbomcheck 0.5.9 变更说明

基线：0.5.8。改四处：`tools` 的两张版本表、版本参数和默认版本选择、`help`、`check` 的默认退出阈值。检查规则、各规则的严重级别、findings、NTIA/CISA 字段判定都没有改。

以下命令都在 `pipeline_harness/sbomcheck/` 目录下执行。

## 一、`./run.sh tools`

```
generator   default   downloaded versions
syft        1.57.2    1.57.2, 1.57.1
trivy       0.76.2    -
cdxgen      13.8.0    -
ort         99.2.0    -
scancodeio  38.3.2    -

generator   supported versions
syft        1.57.1, 1.56.0, 1.55.0, 1.54.1, 1.52.0, 1.50.0, 1.45.1, 1.40.1, 1.30.0, 1.20.0, 1.10.0, 1.0.1, 1.0.0
trivy       0.76.1, 0.76.0, 0.75.0, 0.74.0, 0.73.0, 0.72.0, 0.71.2, 0.70.0, 0.69.3
cdxgen      13.7.0, 13.6.0, 13.5.0, 13.4.0, 13.0.0, 12.9.3, 12.8.6, 12.0.0, 11.11.0
ort         99.1.0, 99.0.0, 98.0.0, 97.3.0
scancodeio  38.3.1, 38.3.0, 38.2.0
```

- 第一张表：`default` 是不写 `--version` 时实际运行的版本；`downloaded versions` 只列已下载到本机缓存的版本，从新到旧，没有则是 `-`。`on PATH` 一列已删除。
- 第二张表：其余已验证的版本，从新到旧，不重复列默认版本。两张表合起来是 0.5.8 清单里的全部 43 个版本。
- 后面的格式兼容表、`tools --json`、`tools --markdown` 都保留。查看 `tools` 不联网。`--json` 里 `pinned` 改为 `default`，并多了 `downloaded`。

## 二、`--version` 和默认版本

| 命令 | 行为 |
|---|---|
| `./run.sh --version` | 显示 sbomcheck 自身的版本 |
| `./run.sh check 项目 --tool syft --format spdx` | 用 Syft 的默认版本 |
| `./run.sh check 项目 --tool syft --version 1.56.0 --format spdx` | 用 Syft 1.56.0 |
| `./run.sh setup` | 准备全部五个生成器的默认版本 |
| `./run.sh setup --tools syft,trivy` | 只准备这两个的默认版本 |
| `./run.sh setup --tools syft --version 1.56.0` | 只准备 Syft 1.56.0 |

**默认版本只有一处定义。** 它是内置清单（`data/generator_versions.yaml`）里该生成器已验证的最高版本：Syft 1.57.2、Trivy 0.76.2、cdxgen 13.8.0、ORT 99.2.0、ScanCode.io 38.3.2。代码里原来各生成器写死的 `pinned` 已删除，`tools`、`check`、`setup` 都从这份清单取值。以后往清单里补一个更新的已验证版本，默认版本随之改变。

**选择规则：**

- 不写 `--version`：用默认版本，本机没有就下载并使用。缓存里或 PATH 上有旧版本也不会拿来顶替。
- 写了 `--version`：用指定的版本。
- PATH 上的生成器只有恰好是所选版本时才被复用。
- `--no-download` 下所选版本本机没有：退出码 2，`status.json` 写明原因，例如 `syft 1.57.2 (the default version) is not installed (syft on PATH is 1.57.1, which is not the default version) and downloads are disabled (--no-download)`。
- `setup` 带 `--version` 时必须用 `--tools` 指定恰好一个生成器；没选或选了多个，在建 Python 环境和下载之前就报错。
- 直接运行 `check` 不需要先 `setup`。cdxgen 需要 Node.js：本机没有符合要求的 Node.js 时，`check` 会自己下载一个独立的 Node.js（原来只有 `setup` 做这件事）。

**参数变化：**

- `--tool-version` 改名为 `--version`。旧名字不再接受，报错并提示新名字。
- 删除 `setup --python-only`、`setup --all-tools`、`check --coverage`。再用会报参数错误（退出码 2）；`setup --python-only` 在做任何安装之前就退出，不会触发全量安装。
- 首次运行 `check`、`tools` 或 `--version` 时仍然自动建好 Python 环境。有源码时仍然默认做引入方式对照，`--no-coverage` 和 `--source` 保留。

## 三、`./run.sh help`

```
sbomcheck: check an SBOM against the NTIA 2021 and CISA 2026 minimum elements.

  # check an SBOM you already have
  ./run.sh check ../../1_analysis_object/sbomcheck/samples/sboms/nanomq.syft.spdx.json

  # fetch the source from GitHub, write an SPDX SBOM with the default version of Syft, check it
  ./run.sh check https://github.com/lf-edge/ekuiper --tool syft --format spdx

  Another version of the generator: add --version 1.56.0. The versions there are: ./run.sh tools
  --out-dir can be left out: the run prints where the report is when it ends.
  Every option of check: ./run.sh check --help
  The exit code is 1 when the check finds a warning or an error; the report is written all the same.

Commands
  check INPUT [options]         check an SBOM, a source directory or archive, or a public GitHub repository
  tools                         each generator's default version, downloaded versions and supported versions
  setup [--tools a,b] [--version V]   download generators ahead of time (optional; --version with one generator)
  compare A B                   compare two SBOMs
  rules                         the rules, with their identifiers and levels
  demo [--offline]              three example runs on the bundled samples; run.sh without arguments does the same
  test [pytest options]         the unit tests
  evaluate [rules|generators|compare]   the evaluations described in README.md
  --version                     the version of sbomcheck
  help                          this text

More in README.md next to this script.
```

帮助文字是英文，与工具其余输出一致。实验用法、环境变量、仓库阶段说明在 README 里。原来的帮助是从脚本头部注释里截取固定行数，会在句子中间断开；现在是完整的一段文字。`./run.sh check --help` 不再顺带创建一个空的输出目录。

## 四、默认有 warning 或 error 就返回 1

`check` 的默认阈值从 `--fail-on error` 改为 `--fail-on warning`。

| 结果 | 退出码 |
|---|---|
| 检查完成，没有发现或只有 note | 0 |
| 检查完成，有 warning 或 error（四个报告文件照常写出） | 1 |
| 运行故障：输入无效、生成器启动失败、SBOM 读不了等（不写报告） | 2 |

`--fail-on error|warning|note|never` 保留，显式指定时覆盖默认值。终端摘要的 result 一行和 `status.json` 的 `config.fail_on`、`exit_code` 反映实际阈值和退出码。

示例流程和评估脚本：示例流程（`./run.sh` 不带参数）三步都返回 1，汇总里写 "report written; the check found warnings or errors"，运行失败才写 "RUN FAILED"，整个流程的退出码是 0。评估脚本原来就显式传 `--fail-on never` 或按报告是否存在判断，不受默认值影响；`run_pipeline.py` 的判断改成了"2 是失败，其余是完成"。

## 五、实测结果

环境：Ubuntu 24.04.5，x86_64，Python 3.13.18，2026-11-27（UTC）。**没有在 WSL 或服务器上运行过。**

**1. 只缓存了 Syft 1.57.1 的环境**（先用 `setup --tools syft --version 1.57.1` 造出这个状态），对演示源码运行：

| 步骤 | 结果 |
|---|---|
| `check <源码> --tool syft --format spdx`（不写版本） | 下载并使用 1.57.2。终端：`generator : syft 1.57.2 (default version), spdx (binary from download, 1.6 s)`；`report.json` 和 `status.json` 记录 1.57.2；生成的文件是 `sbom.syft-1.57.2.spdx.json` |
| 同一条命令加 `--version 1.57.1` | 使用缓存里的 1.57.1，没有下载 |
| `tools` | `syft        1.57.2    1.57.2, 1.57.1` |

**2. `setup` 的三种用法**

| 命令 | 准备的版本 |
|---|---|
| `setup` | Syft 1.57.2、Trivy 0.76.2、cdxgen 13.8.0、ORT 99.2.0、ScanCode.io 38.3.2 |
| `setup --tools syft,trivy` | Syft 1.57.2、Trivy 0.76.2 |
| `setup --tools syft --version 1.56.0` | Syft 1.56.0 |
| `setup --version 1.56.0` | 退出码 2：`--version 1.56.0 needs one generator` |
| `setup --tools syft,trivy --version 1.56.0` | 退出码 2：`goes with exactly one generator, not with 'syft,trivy'` |
| `setup --python-only`、`setup --all-tools` | 退出码 2，提示已删除；没有建虚拟环境，没有下载 |

另外用 `check` 不写版本跑了 cdxgen、ORT、ScanCode.io 的默认版本（13.8.0、99.2.0、38.3.2），都完成。

**3. NanoMQ SPDX 样本检查两次**（`samples/sboms/nanomq.syft.spdx.json`，写入不同目录）

| | 默认 | `--fail-on error` |
|---|---|---|
| 退出码 | 1 | 0 |
| findings | 0 error，9 warning，4 note | 相同 |
| 写出的文件 | `report.json`、`report.md`、`report.sarif`、`status.json` | 相同 |
| `status.json` | `completed`，`exit_code` 1，`fail_on` `warning` | `completed`，`exit_code` 0，`fail_on` `error` |

两次的 findings、字段判定、格式问题逐项相同；`report.md` 只有检查时间一行不同。

**4. 测试**：Python 3.9、3.11、3.12、3.13 各 740 个通过（0.5.8 是 711 个）。新增的覆盖：只有 note 返回 0、有 warning 返回 1、有 error 返回 1、运行失败返回 2、显式阈值覆盖默认值、已删除的参数报错、默认版本选择、`setup` 的版本选择、`help` 的内容。原有测试里凡是依赖"有 warning 也返回 0"的，都改成显式写 `--fail-on error`。规则评估在新默认值下重跑，结果与 0.5.5 相同（186/186，700/700，31/31）。没有重跑 43 个生成器版本。

## 六、修改的文件

| 文件 | 改动 |
|---|---|
| `pipeline_harness/sbomcheck/run.sh` | `help`；`setup` 的参数和提前拒绝；`check --help`；示例流程不再写死 Syft 版本；删除 PATH 激活文件的读取 |
| `src/sbomcheck/generators.py` | 默认版本从清单派生；版本选择规则；cdxgen 的 Node.js 按需下载 |
| `src/sbomcheck/cli.py` | `--version`；已删除选项的报错；默认阈值；`tools` 的两张表；终端摘要标出默认版本 |
| `src/sbomcheck/tools/bootstrap.py` | `setup` 的版本计划；不再写 PATH 激活文件 |
| `src/sbomcheck/provision.py` | 记录 ORT 99.2.0 的 SHA-256 |
| `src/sbomcheck/data/generator_versions.yaml` | 只改注释 |
| `eval/run_pipeline.py`、`eval/run_checks.py`、`eval/run_source_generators.py` | 新参数名；去掉 `--coverage`；ORT、ScanCode.io 的评估显式写明版本 |
| `ci/Dockerfile`、`ci/github-workflow.example.yml` | 新参数名；去掉 `--fail-on error` |
| `docs/generators.md` | 重新生成 |
| `tests/` | 新增 `test_cli_defaults.py`（30 个测试）；其余按新行为更新 |
| 三个 README | 版本选择、选项表、退出码、已删除的选项 |

## 七、需要知道的几点

- **默认版本变了，结果可能跟着变。** 不写版本时，Syft 从 1.57.1 变成 1.57.2，ORT 从 99.0.0 变成 99.2.0，ScanCode.io 从 38.2.0 变成 38.3.2。要复现以前的结果，写明 `--version`。生成器评估脚本已经写明 ORT 99.0.0 和 ScanCode.io 38.2.0，与仓库里已提交的结果一致。
- **引入方式对照读的文档表没有 Syft 1.57.2。** 用默认的 Syft 时，对照会改用 1.57.1 的文档，并在报告里多一条 note（`SBC030`）说明。Trivy 0.76.2、cdxgen 13.8.0 在表里；ORT、ScanCode.io 本来就不在。
- **CI 里的行为变了。** 以前"缺最低要素"只是 warning、退出码 0；现在退出码是 1，会让流水线的这一步失败。要保持原来的行为，加 `--fail-on error`。
- **`SBOMCHECK_SYFT_BIN` 这类环境变量**指定的生成器按原样使用：不写 `--version` 时用它自己的版本，不去下载默认版本。这是用户明确指定了程序的情况。
- **ORT 99.2.0 的 SHA-256** 是这次下载时记录的（`488996cf…9562`），以后下载会与它比对。ORT 项目不发布校验文件，无法与官方值核对。
- **未验证：** cdxgen 自带 Node.js 的下载。测试机访问不了 nodejs.org，`setup` 里的 cdxgen 是用机器上已有的 Node.js 24 完成的；下载这段代码与 0.5.8 相同，只是多了"按需调用"，这部分只有单元测试覆盖。
