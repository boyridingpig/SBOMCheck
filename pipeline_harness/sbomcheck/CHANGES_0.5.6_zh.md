# sbomcheck 0.5.6 变更说明

基线：0.5.5。只加一个功能：`check` 直接接受公开 GitHub 仓库的地址，工具自己下载源码，之后沿用现有流程生成并检查 SBOM。检查规则、评分、生成器适配和实验数据集都没有改。

## 一、用法

```bash
./pipeline_harness/sbomcheck/run.sh check https://github.com/lf-edge/ekuiper \
    --tool syft --tool-version 1.57.1 --format cyclonedx --out-dir ~/results/ekuiper-syft
```

不用先 `git clone`，也不用把项目加进 `manifest.tsv`。生成器、版本、格式照旧由命令行指定。

## 二、行为

**1. 地址。** 现有的输入参数接受 `https://github.com/<owner>/<repo>`，末尾可以带 `/` 或 `.git`。只支持公开的 GitHub 仓库、HTTPS、默认分支。其他写法（`http://`、SSH、别的站点、`/tree/<分支>`、带用户名密码、带 `?` 或 `#`）不会被当成文件名，直接报"不支持的地址"，退出码 2。

**2. 下载。** `git clone --depth 1 --quiet -- <地址> <临时目录>/<repo>`，以参数列表调用，不经过 shell。临时目录每次运行新建一个（`sbomcheck-` 前缀，在系统临时目录下）。设了 `GIT_TERMINAL_PROMPT=0`，仓库不存在或不公开时 Git 不会停下来问密码。超时 30 分钟。不下载子模块。不读取也不修改 `manifest.tsv`，不调用 `fetch_samples.sh`。

**3. 之后与本地源码目录相同。** 检出目录交给现有的"本地源码目录"流程：生成器准备、版本选择、输出格式、引入方式对照、报告都是原来的代码，`input_kind` 仍是 `directory`。没有为仓库输入写死任何生成器或版本。

**4. 记录。** `report.json` 的运行信息里：

| 字段 | 内容 |
|---|---|
| `run.input` | 用户给的地址，原样 |
| `run.source.url` | 同上 |
| `run.source.clone_url` | 实际克隆的地址（规范形式，带 `.git`） |
| `run.source.commit` | 实际检出的完整 commit SHA |
| `run.source.branch` | 默认分支名 |
| `run.input_identity` | `commit`，以及工作区的 `tree_sha256`、文件数、字节数（不含 `.git`，同一个 commit 每次克隆得到相同的值） |

`status.json` 有同样的 `source`。`report.md` 第 1 节多两行：Source、Commit。SBOM、本地目录、压缩包输入时 `run.source` 为 `null`，其余字段不变。

**5. 失败。** 下载失败走现有的失败处理：退出码 2，不写报告，`status.json` 里 `status` 为 `failed`、`failed_step` 为 `source-download`、`error` 以 `source download failed:` 开头并带上 Git 的原话；Git 报告要用户名或 404 时，补一句"仓库不存在或不公开"。`source.url` 照常记录，`commit` 为 `null`。没装 `git`、克隆超时同样处理。

**6. 清理。** 运行结束（成功或失败）删除临时目录，结果只留在用户指定的输出目录。`--keep-workdir` 保留，与压缩包输入一致。

## 三、验收结果

环境：Ubuntu 24.04.5，x86_64，Python 3.13.18，git 2.43，2026-11-26（UTC）。**以下带"真实"字样的都是对 github.com 实际运行的结果。没有在 WSL 或服务器上运行过。**

| 用例 | 结果 |
|---|---|
| 真实：上面那条 ekuiper 命令，原样 | 退出码 0，约 10 秒。记录的 commit `6a59e248660d4e7c65afc215706bce9d49788f40`，与当时 `git ls-remote … HEAD` 一致；511 个组件；NTIA 2/7，CISA 7/17；引入方式 3 种（2 种文档已声明，1 种未声明）；临时目录已删除 |
| 真实：`https://github.com/DaveGamble/cJSON`（不在 `manifest.tsv` 里），Syft 1.57.1，CycloneDX | 退出码 0，commit `6d9f2443ab071f86e5d9b43025a40929ec41c46c`，与 `git ls-remote` 一致 |
| 真实：`https://github.com/DaveGamble/cJSON.git/`，Trivy 0.76.2，SPDX | 退出码 0，同一个 commit，同一个 `tree_sha256` |
| 真实：不存在的仓库 `https://github.com/lf-edge/no-such-repository-sbomcheck-test` | 退出码 2；`failed_step: source-download`；`error` 含 Git 原话和"仓库不存在或不公开"；输出目录只有 `status.json`；临时目录已删除 |
| 不支持的地址 5 种（`http://`、GitLab、`/tree/master`、SSH、只有 owner） | 都是退出码 2，`failed_step: input`，没有发起下载 |
| 仓库地址但没给 `--tool` | 退出码 2，`failed_step: input`，没有发起下载 |
| SBOM、SBOM 加 `--source`、源码目录、源码压缩包，0.5.5 与 0.5.6 各跑一次 | 结论相同。报告只在日期、耗时、输出路径和生成的 SBOM 自带的序列号、时间戳上不同 |
| 单元测试 | Python 3.9、3.11、3.12、3.13 各 688 个通过：0.5.5 原有的 645 个，加新增的 43 个 |

新增的自动化测试在 `tests/test_repository_input.py`，不联网：用只对测试生效的 Git 配置（`url.<本地目录>.insteadOf = https://github.com/`）把 github.com 换成本地临时仓库，产品代码执行的是和真实运行一模一样的命令。覆盖：三种地址写法、URL 和 commit SHA 写入 `report.json` 与 `status.json`、生成器确实跑在检出目录上、引入方式对照照常执行、临时目录清理、`--keep-workdir`、克隆失败（退出码 2、状态文件、清理、生成器未运行）、Git 的参数列表、超时、未安装 `git`、19 种不支持的地址。

## 四、修改的文件

| 文件 | 改动 |
|---|---|
| `3_security_analysis/sbomcheck/src/sbomcheck/intake.py` | 新增 `repository()`（识别地址）、`clone()`（下载）；`identify()` 增加 `skip_top` 参数 |
| `3_security_analysis/sbomcheck/src/sbomcheck/cli.py` | `check` 接入上面两个函数；新步骤 `source-download`；`run.source`；帮助文字 |
| `3_security_analysis/sbomcheck/src/sbomcheck/report.py` | `report.md` 第 1 节的 Source、Commit 两行 |
| `3_security_analysis/sbomcheck/tests/test_repository_input.py` | 新文件，43 个测试 |
| `3_security_analysis/sbomcheck/README.md`、`pipeline_harness/sbomcheck/README.md`、`README_zh.md` | `check` 用法里各加一条 GitHub 地址示例和说明 |
| `pyproject.toml`、`__init__.py` | 版本号 0.5.6 |
| `pipeline_harness/sbomcheck/CHANGES_0.5.6_zh.md` | 本文件 |

没有改动：`conformance.py`、`rules.yaml`、`generators.py`、`coverage.py`、`detect_rules.py`、`data/tool_support.yaml`、评测脚本、`manifest.tsv`、`fetch_samples.sh`、样本和评测结果。

## 五、已知限制

- 只取默认分支的最新提交，不能指定分支、标签或 commit。
- 不下载子模块。项目用 Git 子模块引入的依赖，源码不在检出目录里；`.gitmodules` 仍在，引入方式对照能识别出"用了子模块"。
- 用仓库地址实际跑过的生成器是 Syft 和 Trivy。cdxgen、ORT、ScanCode.io 走的是同一段代码，但没有用仓库地址跑过（未验证）。浅克隆不带标签，ORT 读取版本控制状态时的表现没有核对过。
- 运行的机器要有 `git`，并且能访问 github.com。
