# sbomcheck 0.5.3 变更说明

基线：0.5.2。只改与 sbomqs 2.1.3 对比后提出的三项，以及直接相关的测试、规则说明和评估结果。CLI、规则编号、报告格式不变；CPE 校验没有动。

## 一、三项修改

**1. SPDX 2.3 的 SBOM Generation Context（`CISA-GENERATION-CONTEXT`）**

0.5.2 认为 SPDX 2.3 没有对应字段，对所有 SPDX 文档报 not expressible。SPDX 2.3.1 Annex L.2.2 把这一项映射到 Creator Comment（`creationInfo.comment`），内容是 Design、Source、Build、Analyzed、Deployed、Runtime 之一。

0.5.3 读取 `creationInfo.comment`，规则只有一条：六个词中任何一个作为独立的词出现（不分大小写）就算声明了阶段；用连字符和别的词连在一起的不算（`pre-build` 不算 Build，`open-source` 不算 Source）。注释里没有这六个词、或没有注释，都报"未声明生成阶段"：前者定位到 `/creationInfo/comment`，后者定位到 `/creationInfo`。CycloneDX 的 lifecycle 规则没有改。

`NTIA-REC-LIFECYCLE`（NTIA 的推荐字段，不计入最低要素）和它读的是同一个字段，在 SPDX 上也改为同样的读法。

**2. Component Producer 不再用 supplier 代替（`CISA-PRODUCER`）**

0.5.2 在没有创建方时接受 supplier。CISA 2026 把 Supplier Name 改名为 Component Producer，正是因为原来的名字会被理解成分销商；SPDX 2.3.1 Annex L.2.2 把 Producer 映射到 Package Originator。

0.5.3 只按声明的角色判断：CycloneDX 1.6、1.7 读 `components[].manufacturer`，SPDX 2.3 读 `packages[].originator`。只有 supplier 时报缺失，原因里写明"supplier 是另一个角色"；不根据名称里的词（如 Distributor）猜测。`NTIA-SUPPLIER-NAME` 不变，仍只读 supplier。"字段缺失"和"明确声明未知"（SPDX `NOASSERTION`）的区别保留，判断对象改为 originator。

CycloneDX 1.4、1.5 没有 `components[].manufacturer`，0.5.3 对这两个版本报 not expressible（0.5.2 用 supplier 判断）。这些样本在评估里原本就标为不计分，现在仍然不计分。

**3. 评估脚本不再排除 sbomqs 的 CycloneDX Producer**

`eval/run_rule_cases.py` 原来把 `(CISA-PRODUCER, CycloneDX)` 整个排除，理由是"sbomqs 对所有 CycloneDX 组件都给 0 分"。实测不成立：sbomqs 2.1.3 对 `valid-base.cdx.json` 的四个组件都给 10 分。排除和说明文字已删除，这一项走普通的逐字段比较（一份 SBOM × 一条规则；任一组件低于 10 分算 sbomqs 报告该规则）。其余排除（sbomqs 无法解析、版本门控、not_expressible、unscored）含义不变。调用 sbomqs 的 CISA 模式改写为 `--cisa-2026`（与原来用的 `--ntia` 是同一份报告）。

## 二、两步验收

**第一步：只修评估脚本，样本、标签用 0.5.2 的 110 个。**

| | 可比较的 CISA 判断 | 其中恢复的 CycloneDX Producer |
|---|---|---|
| 修改前 | 1,557 | 0 |
| 修改后 | 1,613（103 份 SBOM） | 56：5 个标注为异常，51 个正常 |

1,613 个判断逐行与对比包里的 `audit/cisa-rule-outcomes.csv` 核对，键和 sbomqs 的结果全部一致。sbomqs：55 检出、19 漏报、1 误报；sbomcheck 0.5.2：74 检出、0 漏报、0 误报。

**第二步：规则修改、标签更新、新增样本之后重新评估（sbomqs 用 `compliance --cisa-2026 --json`）。**

- 样本 117 个（66 CycloneDX、51 SPDX），比 0.5.2 多 7 个。4 个是版本门控样本，3 个 sbomqs 无法解析，可比较的 110 个（62 CycloneDX、48 SPDX）。
- 可比较的 CISA 判断 1,767 个：75 个违规、5 个未声明、1,687 个正常。分母比第一步多 154，来自三处：新增 7 个样本；SPDX 的 Generation Context 从"只比状态"变成正常计分；`single-supplier-without-creator` 从不计分变成计分。
- sbomcheck 0.5.3：80 检出、0 漏报、0 误报。sbomqs 2.1.3：60 检出、20 漏报、1 误报。
- sbomqs 多出的一个漏报是新样本 `single-generation-context-unrelated-comment.spdx`：注释里没有阶段词，sbomqs 仍判为通过。
- 全部 30 条规则：0.5.3 检出 176 / 176，无误报；0.5.2 在同一批样本上漏 6 个，就是这次改的两处。

预期结果按规则语义写在 `build_cases.py` 里，没有参照 sbomqs 的输出。

## 三、修改前后的典型输出

| 输入 | 规则 | 0.5.2 | 0.5.3 |
|---|---|---|---|
| SPDX，`comment` 为 `Source` | CISA-GENERATION-CONTEXT | not expressible | present（Source） |
| SPDX，`comment` 为 `Lifecycle phase: pre-build. SBOM type: Source` | 同上 | not expressible | present（Source） |
| SPDX，`comment` 为 `Contact the release team for documentation.` | 同上 | not expressible | missing，`/creationInfo/comment` |
| SPDX，没有 `comment` | 同上 | not expressible | missing，`/creationInfo` |
| tinycbor 只有 `supplier`（DifferentCo Distributor, LLC），两种格式 | CISA-PRODUCER | present，4 / 4 | partial，3 / 4；`/components/1`、`/packages/2` |
| 同一文档 | NTIA-SUPPLIER-NAME | present | present |
| tinycbor 有分销商 supplier，也有 manufacturer / originator | 两条规则 | present | present |
| sbomqs 对 `valid-base.cdx.json` 的 Producer（四个组件都是 10 分） | 评估结果 | not comparable | TN |
| sbomqs 对 `single-supplier-without-creator.cdx.json`（一个组件 0 分） | 评估结果 | not comparable | TP |

## 四、样本和测试

- 新增 7 个样本，全部进了 `rule_cases` 和自动测试：SPDX 生成阶段 3 个（句子里声明阶段、无关注释、没有注释；`Source` 这一项就是 SPDX 基础样本本身），Producer 4 个（分销商和创建方并存、只有分销商，各两种格式）。原有的 `single-supplier-without-creator` 从不计分改为计分（违规）。`build_cases.py`、样本、标签一起更新；SPDX 基础样本的预设里去掉了 Generation Context 的 `not_expressible`。
- 评估脚本的两个回归对照用的是 sbomqs 2.1.3 的真实输出（`tests/data/sbomqs-2.1.3-cisa2026-producer-*.json`）：四个组件都是 10 分，计为 TN；恰好一个低于 10 分，计为 TP。
- 测试套件 578 项（0.5.2 为 545 项），在 Python 3.9.25、3.11.18、3.12.3、3.13.18 上全部通过。用 0.5.2 的源码跑同一批测试，有 70 项失败，都是这两处读法的测试和样本。
- 规则评估在 Ubuntu 24.04 上重跑，对比对象是 0.5.2、0.4.1、0.4.0、0.3.0+local.2 和四个外部工具；结果和说明在 `4_analysis_output/sbomcheck/evaluation/rules/`。
- 三个示例流程（`run.sh demo`）用 0.5.3 跑完，仓库里的示例运行已更新。SPDX 示例从 7 个警告、6 个提示变为 9 个警告、4 个提示。

执行的命令：

```bash
cd 3_security_analysis/sbomcheck && .venv/bin/python -m pytest -q
python eval/run_rule_cases.py ../../1_analysis_object/sbomcheck/rule_cases <输出目录> --baselines <外部工具目录> \
    --previous <0.5.2 的 src> --previous <0.4.1 的 src> --previous <0.4.0 的 src> --previous <0.3.0+local.2 的 src>
sbomqs compliance --cisa-2026 --json <样本>
./pipeline_harness/sbomcheck/run.sh demo
```

## 五、对真实 SBOM 的影响和未执行的验证

- 用 0.5.2 和 0.5.3 各检查一遍评估用的 62 份真实 SBOM：25 份 SPDX 的 Generation Context 从 not expressible 变为 missing（都没有 creator comment）；Producer 的行结果 62 份都没变，其中 8 份 syft、trivy 的 SPDX 里 supplier 为 `NOASSERTION` 的包从"未声明"变为"缺失"。每份 SBOM 完整满足的最低要素个数没有变化。
- `evaluation/real_cases/` 的结果文件和人工复核没有重跑，仍是 0.4.2 的结果，README 里加了上面这段说明。
- 0.5.3 没有在 WSL Ubuntu-20.04 上运行过。
- 没有重新安装生成工具，也没有重跑生成实验和 SBOM 比较（比较部分没有改动）。
