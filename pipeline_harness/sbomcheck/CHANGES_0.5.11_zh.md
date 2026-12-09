# sbomcheck 0.5.11 变更说明

基于 0.5.10，只修两处：Cargo 工作区锁文件的判断，ORT 99.0.0 对 `pyproject.toml` 的条件支持。补了回归测试，重跑了受影响的文档对照。

其他引入方式的识别规则、命令行、NTIA / CISA 检查、相似度算法、退出码都没有改。没有重新运行任何 SBOM 生成器。`npm_package_json` 按你的决定保持现状。

## 1. `rust_cargo_toml`：按项目或工作区判断适用的锁文件

**原来的问题。** 这个机制的含义是“没有 lock 的 Cargo.toml”，但规则是文件名等于 `Cargo.toml` 就命中。OpenLEADR-rs 根目录有 `Cargo.lock`，三个成员共享它，4 个清单却全被报成“无锁”。

**现在的规则**（`detect_rules.py`）：

| 清单 | 适用的锁文件 |
|---|---|
| 自己带 `[workspace]` 表（工作区根，或自成工作区的项目） | 同目录的 `Cargo.lock` |
| `[package]` 里写了 `workspace = "路径"` | 该路径指向的工作区根目录的 `Cargo.lock` |
| 位于某个工作区根目录之下，且在 `members` 中（支持 `crates/*` 这类通配），或是根清单或某个成员的路径依赖 | 工作区根目录的 `Cargo.lock` |
| 位于工作区根目录之下，但在 `exclude` 中 | 同目录的 `Cargo.lock`（独立项目） |
| 不属于任何工作区 | 同目录的 `Cargo.lock` |

只有适用的锁文件不存在时，才报告 `rust_cargo_toml`。因此：

- 成员目录里没有锁文件，不会被报成“无锁”；
- 仓库别处有锁文件，不会抑制独立项目的判定；
- 成员目录里自己放了一个 `Cargo.lock` 而工作区根目录没有，仍然报“无锁”（Cargo 不用成员目录里的那个）。

`rust_cargo_lock` 的检测没有动。仍然是纯源码扫描，不调用 Cargo，不生成任何文件（有测试确认扫描前后目录内容相同）。

被报告的清单现在带一句原因，写在结果的 `detail` 里：`no Cargo.lock beside it`，或 `member of the workspace at <目录>/, which has no Cargo.lock`。

**这是近似，不是 Cargo 的完整行为。** 工具要支持 Python 3.9，标准库里没有 TOML 解析器，清单是按文本读的，只认上表列出的几种写法。有一种情况需要你知道我的处理：清单在工作区根目录之下，但既不在 `members` 里、不在 `exclude` 里，也不是任何成员的路径依赖。Cargo 遇到这种清单会报错；工具把它当作独立项目，按它自己目录下有没有 `Cargo.lock` 判断。

## 2. ORT 99.0.0 的 `python_pyproject`：`not-declared` 改为 `partial`

**依据**（ORT tag `99.0.0`，commit `dbd50cd75509`，文件 `plugins/package-managers/python/src/main/kotlin/Poetry.kt`）：

| 行 | 内容 |
|---|---|
| 81 | Poetry 包管理器的定义文件是 `poetry.lock` |
| 91 | 读取 `poetry.lock` 同目录的 `pyproject.toml`，取依赖分组名 |
| 143 | 再读它取 Python 版本约束 |

**表里现在的写法：**

- `declared`：`partial`
- `basis`：上面三行各带一句说明，末尾是 `@ commit dbd50cd75509`
- `note`：只在同目录有 `poetry.lock` 时才读；`poetry.lock` 是定义文件，`pyproject.toml` 只用来取依赖分组名和 Python 版本约束；ORT 在这个 tag 没有声明能单凭 `pyproject.toml` 发现项目或从中取依赖。

**怎么生成的。** 改的是提取脚本 `extract_tool_support.py` 的映射逻辑，不是手改 YAML。新增了一种“依据由多行组成”的条目：每一行都用正则在固定 tag 的上游文件里定位，三行全部找到才成立，提交号在提取时写进 `basis` 和 `note`。然后用 `--merge ... ort@99.0.0` 重新生成。支持表的差异只有这一个条目（7 行增、3 行删），ScanCode.io 和原三个工具的条目没有变。在全新的克隆上用 Python 3.9 重新提取，文件逐字节相同。

**一个要说明的地方。** 支持表按引入方式记，不看具体项目里有没有 `poetry.lock`。所以只有 `pyproject.toml`、没有 `poetry.lock` 的项目，这一行同样显示 `partial`，条件写在报告的发现里（`SBC002`）。两种情况都有测试，都检查条件说明还在。

## 3. 重跑结果：修复前后的实际变化

输入不变：同样的固定 commit、同样的六个生成器版本、同样的生成记录。结果已更新到 `4_analysis_output/sbomcheck/evaluation/mechanism_docs/`。

| 文件 | 0.5.10 | 0.5.11 | 变化 |
|---|---|---|---|
| `mechanism_docs.csv` | 138 行 | 132 行 | 少 6 行：OpenLEADR-rs 在六个生成器版本下各一行 `rust_cargo_toml` |
| `mechanism_locations.csv` | 69 行 | 65 行 | 少 4 行：OpenLEADR-rs 的 4 个 `Cargo.toml` |
| `summary.csv` | 42 行 | 42 行 | OpenLEADR-rs 的 6 行变了，见下表 |

没有新增行，也没有其他行的内容改变。

OpenLEADR-rs 的汇总（引入方式数 / 声明 / 部分 / 未声明）：

| 生成器 | 0.5.10 | 0.5.11 |
|---|---|---|
| Syft 1.57.1 | 3 / 1 / 0 / 2 | 2 / 1 / 0 / 1 |
| Trivy 0.76.2 | 3 / 1 / 0 / 2 | 2 / 1 / 0 / 1 |
| cdxgen 12.8.6 | 3 / 2 / 0 / 1 | 2 / 1 / 0 / 1 |
| cdxgen 13.8.0 | 3 / 2 / 0 / 1 | 2 / 1 / 0 / 1 |
| ORT 99.0.0 | 3 / 1 / 1 / 1 | 2 / 1 / 0 / 1 |
| ScanCode.io 38.2.0 | 3 / 2 / 0 / 1 | 2 / 1 / 0 / 1 |

重点核对的两点：

- OpenLEADR-rs 在六个生成器版本下都不再有 `rust_cargo_toml` 行；
- 它的 `rust_cargo_lock` 行六个版本都还在，判定都是 `yes`。

**六个 LF Edge 项目的汇总保持一致**：120 行明细、63 条源码位置、36 行汇总与 0.5.10 逐行相同。0.5.10 说明里那张“20 个组合”的表不用改。

第 2 处修复对数据集的结果没有影响：七个项目里没有 `pyproject.toml`，也没有 `poetry.lock`。

三个 C 项目（`nanomq`、`client-sdk-fidoiot`、`device-sdk-c`）对 ORT、ScanCode.io 的“生成器未运行”记录原样保留，`generation_record` 一列仍是 `not applicable (generator not run on this project)`。

**对已存 SBOM 的检查。** 把 62 份已存 SBOM 用 0.5.10 和 0.5.11 各带 `--source` 检查一遍：56 份报告完全相同；OpenLEADR-rs 的 6 份（ORT 4 份、ScanCode.io 2 份）少了 `Cargo.toml without lock` 那一行，其中 ORT 的 4 份同时少一条 note（`SBC002`）。

**更正上一版说明里的一句话。** 0.5.10 的结果说明把 OpenLEADR-rs 的 `rust_cargo_toml` 写成“旁边没有 `Cargo.lock` 的 `Cargo.toml`”，这对根清单不成立。结果目录的 README 已改。

## 4. 测试

| 项目 | 结果 |
|---|---|
| 完整测试 | Python 3.9.25、3.11.18、3.12.3、3.13.18 上各 816 个通过（0.5.10 的 791 个加新增的 25 个） |
| 新测试在 0.5.10 上 | 25 个里 22 个失败，说明它们确实针对这两处问题 |
| 带根锁文件的多成员工作区 | 根清单和三个成员都不报“无锁”，根锁文件仍被识别 |
| 同一工作区移除根锁文件 | 4 个清单都报“无锁”，带原因 |
| 另有不属于该工作区的无锁独立项目 | 仍报“无锁”。四种位置都测了：工作区之外、在 `exclude` 中、自带 `[workspace]`、在工作区目录下但不是成员 |
| 其他 | 独立项目自带锁文件不报；成员目录里的锁文件不算数；路径依赖算成员；`package.workspace` 指向根；注释掉的 `members` 和 `[workspace.metadata]` 里的同名键不算；不调用 Cargo、不写文件；`package.json` 的规则未变 |
| 六个生成器版本 | 带锁工作区在每个版本下都只有一行 `rust_cargo_lock` |
| ORT 的 `pyproject.toml` | 从含 `poetry.lock` 和 `pyproject.toml` 的源码样本到 `check` 的最终报告：该行显示 `partial`，报告里有 `Poetry.kt` 的三处行号和提交号，发现里有条件说明；只有 `pyproject.toml` 的样本同样如此 |

## 5. 复现

```bash
./pipeline_harness/sbomcheck/run.sh tools >/dev/null && 1_analysis_object/sbomcheck/fetch_samples.sh \
  && 3_security_analysis/sbomcheck/.venv/bin/python 3_security_analysis/sbomcheck/eval/run_mechanism_docs.py
```

与 0.5.10 相同。结果写到 `4_analysis_output/sbomcheck/runs/mechanism-docs-<时间>/`，应与交付的三个 CSV 逐字节相同。

重新生成 ORT 的表条目：

```bash
python -m sbomcheck.tools.extract_tool_support --cache /tmp/tooldocs --merge \
    --out src/sbomcheck/data/tool_support.yaml ort@99.0.0
```

## 6. 已知问题和没有做的

- `npm_package_json`（“没有 lock 的 package.json”）和修复前的 Cargo 规则有同样的问题：见到 `package.json` 就命中。按你的决定这次没有改，已写进工具 README。数据集的结果里没有这一项。
- Cargo 的判断是文本近似，见第 1 节。
- 此前评估过的两处修复（`check` 与 `setup` 对手动指定生成器路径的行为、`generator.emits`）仍未实现。
- 这个版本没有在 WSL 或你的服务器上运行过（**未验证**）。

## 修改的文件

```
3_security_analysis/sbomcheck/src/sbomcheck/detect_rules.py                 Cargo 锁文件的判断
3_security_analysis/sbomcheck/src/sbomcheck/tools/extract_tool_support.py   ORT python_pyproject 的映射；多行依据
3_security_analysis/sbomcheck/src/sbomcheck/data/tool_support.yaml          重新生成，只有一个条目变化
3_security_analysis/sbomcheck/src/sbomcheck/__init__.py, pyproject.toml     版本号
3_security_analysis/sbomcheck/tests/test_cargo_lock_and_ort_pyproject.py    新增：25 个测试
3_security_analysis/sbomcheck/tests/test_support_ort_scancodeio.py          一个用例的预期值
3_security_analysis/sbomcheck/README.md
4_analysis_output/sbomcheck/evaluation/mechanism_docs/                      三个 CSV、environment.json、README.md
pipeline_harness/sbomcheck/README.md, README_zh.md, CHANGES_0.5.11_zh.md
```
