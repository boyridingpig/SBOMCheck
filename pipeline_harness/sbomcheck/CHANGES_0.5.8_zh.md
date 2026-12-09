# sbomcheck 0.5.8 变更说明

基线：0.5.7。只加一项：工具内置五个生成器各自的多个可用版本，`./run.sh tools` 直接列出来。`check` 的行为、检查规则、评分、报告都没有改。

## 一、改动

此前 `run.sh tools` 只显示每个生成器的默认版本（pinned）和本机已下载的版本，用户不知道 `--tool-version` 还能填什么。现在多一段：

```
generator   versions for --tool-version, newest first (each was run with sbomcheck)
syft        1.57.2, 1.57.1, 1.56.0, 1.55.0, 1.54.1, 1.52.0, 1.50.0, 1.45.1, 1.40.1, 1.30.0, 1.20.0, 1.10.0, 1.0.1, 1.0.0
trivy       0.76.2, 0.76.1, 0.76.0, 0.75.0, 0.74.0, 0.73.0, 0.72.0, 0.71.2, 0.70.0, 0.69.3
cdxgen      13.8.0, 13.7.0, 13.6.0, 13.5.0, 13.4.0, 13.0.0, 12.9.3, 12.8.6, 12.0.0, 11.11.0
ort         99.2.0, 99.1.0, 99.0.0, 98.0.0, 97.3.0
scancodeio  38.3.2, 38.3.1, 38.3.0, 38.2.0
```

- **清单内置在工具里**（`src/sbomcheck/data/generator_versions.yaml`），查看时不联网。
- **清单里的每个版本都实际跑通过**，共 43 个：Syft 14，Trivy 10，cdxgen 10，ORT 5，ScanCode.io 4。
- **用法不变**：`--tool-version` 填清单里任何一个即可；本机没有的版本在第一次用到时自动下载。`setup` 仍然只预先准备默认版本。
- **清单不是限制**：清单之外的已发布版本照样可以填，只是没有用 sbomcheck 跑过。
- `tools --json` 里每个生成器多了 `versions`，带每个版本实际写出的格式版本；`tools --markdown`（`docs/generators.md`）多了 Versions 一节。

## 二、清单是怎么来的

对每个候选版本执行：

```bash
./pipeline_harness/sbomcheck/run.sh check 1_analysis_object/sbomcheck/samples/source/demo-iot-gateway \
    --tool <生成器> --tool-version <版本> --format <cyclonedx|spdx> --out-dir <输出目录>
```

生成器支持的每种格式各跑一次（cdxgen 只有 CycloneDX），共 76 次。收进清单的条件：能从官方渠道下载，运行完成并写出报告，生成器报告的版本号与要求的一致。

环境：Ubuntu 24.04.5，x86_64，2026-11-27（UTC）。cdxgen 用的是 Node.js 24.22.1。**没有在 WSL 或服务器上运行过。**

| 生成器 | 收进清单 | 说明 |
|---|---|---|
| Syft | 14 个，1.0.0 到 1.57.2 | 1.0.x 写出 CycloneDX 1.5，1.10 到 1.45 写出 1.6，1.50 起写出 1.7；SPDX 都是 2.3 |
| Trivy | 10 个，0.69.3 到 0.76.2 | 0.68 及更早的版本，官方发布页上的下载文件已经不在（404），所以没有更早的 |
| cdxgen | 10 个，11.11.0 到 13.8.0 | 13.x 要求 Node.js 24 及以上；12.x 声明支持 Node.js 20、22、24 |
| ORT | 5 个，97.3.0 到 99.2.0 | 只有默认版本 99.0.0 的下载文件有内置校验和可比对；其他版本只记录校验和，不比对（原有行为） |
| ScanCode.io | 4 个，38.2.0 到 38.3.2 | 另外试了 38.1.0、38.0.0、37.2.0，都没能生成 SBOM（按现在 pip 解析出的依赖安装后，扫描在 plugincode 里因 pluggy 报错而中止），所以没有收 |

两点要知道：

- 能力表里 "writes" 一列写的是默认版本写出的格式。老版本可能写出更早的 CycloneDX 版本（1.5、1.6），检查器都能读。每个版本实际写出什么，见 `tools --json` 或 `docs/generators.md`。
- ScanCode.io 的 SPDX 输出在这四个版本上都有一条 error 级发现（`FMT-TIMESTAMP`，时间戳写成 `+00:00` 而不是 `Z`），所以 `check` 的退出码是 1。这是对 SBOM 内容的发现，不是运行失败，默认版本原来也是这样。

## 三、验收

| 项目 | 结果 |
|---|---|
| `./run.sh tools` | 五个生成器各列出多个版本；原有的两张表不变 |
| 43 个版本、76 次实际运行 | 全部完成并写出报告 |
| 清单外的版本仍可用 | 有测试覆盖：填一个清单里没有的版本号，`check` 照常运行 |
| 单元测试 | Python 3.9、3.11、3.12、3.13 各 711 个通过：原有 698 个，加新增的 13 个 |

## 四、修改的文件

| 文件 | 改动 |
|---|---|
| `3_security_analysis/sbomcheck/src/sbomcheck/data/generator_versions.yaml` | 新文件：版本清单 |
| `3_security_analysis/sbomcheck/src/sbomcheck/generators.py` | 读入清单，挂到能力表上；`known_versions()` |
| `3_security_analysis/sbomcheck/src/sbomcheck/cli.py` | `tools` 的文本、Markdown 输出多出版本清单和说明 |
| `3_security_analysis/sbomcheck/docs/generators.md` | 重新生成，多 Versions 一节 |
| `3_security_analysis/sbomcheck/tests/test_generator_versions.py` | 新文件，13 个测试 |
| 三个 README | `tools` 的说明 |
| `pyproject.toml`、`__init__.py` | 版本号 0.5.8 |
| `pipeline_harness/sbomcheck/CHANGES_0.5.8_zh.md` | 本文件 |

没有改动：下载、运行生成器、检查、报告的代码路径；`rules.yaml`；支持表；评测脚本、样本和评测结果。

## 五、已知限制

- 清单是 2026-11-27 这一天验证的结果，是固定的。生成器以后发布新版本，清单不会自己更新，需要再跑一遍后补进去。
- 验证只在 Linux x86_64 上、对一个小的演示项目做过。它说明这个版本能下载、能运行、输出能被检查器读取，不说明它在大项目上的表现。
- 默认版本没有改：Syft 仍是 1.57.1（已有 1.57.2），ORT 仍是 99.0.0（已有 99.2.0），ScanCode.io 仍是 38.2.0（已有 38.3.2）。
- "引入方式对照"读的生成器文档表只收录了 Syft 1.54.1、1.57.1，Trivy 0.76.0、0.76.2，cdxgen 12.8.6、13.0.0、13.4.0、13.8.0。用清单里的其他版本时，对照会改用同一生成器已收录版本的文档，并在报告里注明（`SBC030`）；ORT 和 ScanCode.io 不在那张表里。
