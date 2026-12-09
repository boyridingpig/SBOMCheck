# sbomcheck 0.5.2 变更说明

基线：0.5.1。只修复 0.5.1 验收中剩下的一项：批量评估漏记在生成器启动前就失败的运行。其余代码、公式、规则、CLI 和流水线入口不变。

## 一、修复

**问题：** 运行在生成器启动之前失败时（例如 `generator-setup` 阶段找不到指定版本的工具），CLI 写出的 `status.json` 里 `generator` 为 `null`。批量脚本看到 `generator` 为空就把这次运行当作"不是生成器运行"跳过，失败的项目因此不出现在未计入项里。

**修改：** `eval/run_comparisons.py` 的 `discover()`。当记录满足下面三个条件时，从 `config` 读取 `tool`、`tool_version`、`format`，把这次运行按请求的生成器、版本和格式归位：

- `pipeline` 为 `generate-and-check`；
- `status` 为 `failed`；
- `generator` 为空。

归位之后走原有的失败处理：所在的比较行标为未计入，原因写明失败的步骤和错误的第一行，不给数值，不进入平均，项目计入 `projects_not_counted`。

检查已有 SBOM 的运行（`pipeline` 为 `check-only`）仍然不算生成器运行。

## 二、回归测试结果

新增 2 项测试（`tests/test_compare.py`）：

| 测试 | 0.5.1 | 0.5.2 |
|---|---|---|
| 用验收提供的真实失败记录（`tests/data/failed-generator-setup-status.json`，内容与上传文件一致）：两个项目各有 syft 和 trivy，其中一个项目的 trivy 在 `generator-setup` 失败。结果为 4 次运行、1 个项目计入、1 个未计入，未计入的原因是记录里的那条错误 | 失败 | 通过 |
| 检查已有 SBOM 失败的记录（`check-only`，`generator` 为空）不算生成器运行 | 通过 | 通过 |

原有的失败运行测试给记录填了 `generator`，所以没有覆盖到这种情况。那项测试保留不动。

## 三、实际执行的测试和示例流程

- **测试套件**：545 项（原有 543 项，加新增 2 项），在 Python 3.9.25、3.11.18、3.12.3、3.13.18 上全部通过。
- **端到端复现**：按验收的做法，用示例源码包建两个项目，各跑 syft 1.57.1 和 trivy 0.76.2，其中一次 trivy 用空的工具目录加 `--no-download`，在 `generator-setup` 失败、只留下 `status.json`。批量评估找到 4 次运行，汇总为 1 个项目计入（S = 0.75）、1 个未计入，原因是 "B: the run failed at step generator-setup: trivy 0.76.2 is not installed and downloads are disabled (--no-download)"。
- **示例流程**：`run.sh demo` 的三个流程用 0.5.2 跑完。仓库里提交的示例运行没有更新。
- **普通 compare**：生成了 `compare.json` 和 `compare.md`，结果与 0.5.1 相同（S = 0.439）。
- **已有比较结果**：用 0.5.2 在同一批 62 次运行上重算，`pairs.csv` 和 `summary.csv` 与 0.5.1 提交的逐字节相同（这批运行里没有失败的）。提交的结果文件没有改动。
- **交付包**：增量补丁应用到干净的 0.5.1 上、完整补丁应用到官方基准提交上，得到的文件内容和可执行权限都与 ZIP 一致。ZIP 在带空格的新路径下解包后，建立环境、运行测试都通过。

## 四、未执行的验证

- 0.5.2 没有在 WSL Ubuntu-20.04 上运行过。
- 没有重新安装生成工具，也没有重跑 62 次生成实验。
- 规则评测、真实 SBOM 的检查结果没有重跑，因为检查部分没有改动。
- 有一种相近的情况没有处理：运行在 `input` 阶段就失败（例如输入文件不存在）时，`status.json` 里没有 `pipeline`、输入形式和源码标识，批量脚本仍会跳过它。这种记录无法判断属于哪种输入，本次按要求只补 `generate-and-check` 这一处。
