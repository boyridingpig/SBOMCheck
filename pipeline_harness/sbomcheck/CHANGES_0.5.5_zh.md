# sbomcheck 0.5.5 变更说明

基线：0.5.4。只修一处已复现的漏报：格式错误的 CPE 被当作有效的组件标识符。没有新增规则编号，CLI 和报告格式不变。

## 一、问题

0.5.4 的 `conformance.py` 在 identifiers 分支只校验 PURL，其他类型的标识符只要非空就算通过。

复现：对照样本 `valid-base.cdx.json` 里 tinycbor 的唯一标识符是 CPE。把 `/components/1/cpe` 改成 `"foo"`，其他字段不动，0.5.4 仍报告 4/4 个组件有标识符，报告里没有任何提示。

## 二、修改

**1. 离线语法校验。** 对 CycloneDX 的 `cpe` 字段和 SPDX 2.3 里 CPE 外部引用的 `referenceLocator` 做校验，不联网、不查 CPE 字典：

- CPE 2.3 格式化字符串：`cpe:2.3:` 后面恰好 11 段；part 是 `a`、`o`、`h`、`*` 或 `-`；各段的字符、转义、通配符位置和语言标签都按规范检查。
- CPE 2.2 URI：`cpe:/` 后面最多 7 段；part 是 `a`、`o`、`h`；各段只允许规定的字符。
- 两个正则取自 SPDX 2.3.1 Annex F.2.1（cpe22Type）和 F.2.2（cpe23Type），即 NIST CPE 命名 schema 的模式。
- CycloneDX 两种写法都接受。SPDX 按声明的类型读：`cpe23Type` 必须是 2.3 格式化字符串，`cpe22Type` 必须是 URI，写反了算无效。

**2. 唯一标识符是无效 CPE 时判为 malformed。** `NTIA-UNIQUE-ID` 和 `CISA-IDENTIFIERS` 都如此。报告给出：

- 状态 `malformed`，`present: true`、`valid: false`（字段已填写，但值无效）。
- JSON Pointer：CycloneDX 是 `/components/N/cpe`；SPDX 是 `/packages/N/externalRefs/M`，与现有 PURL 的定位方式一致。
- 实际值，和具体原因，以 `CPE format invalid:` 开头，例如"既不是 CPE 2.3 格式化字符串也不是 CPE 2.2 URI""cpe:2.3: 后面应有 11 段，这里有 3 段"。
- `report.md` 的发现行里也带上这句原因。PURL 的文案没有改，无效 PURL 仍是原来那句。

**3. 至少一个可用标识符即满足。** 同一组件还有合法 PURL 时，无效 CPE 不影响结果，组件只计一次。空值和缺失沿用原有判定（`missing`）。SWID、SWHID、OmniBOR 仍只检查是否存在。

## 三、验收结果

通过命令行（`sbomcheck check`）运行，0.5.4 与 0.5.5 对比：

| 样本 | 0.5.4 | 0.5.5 |
|---|---|---|
| `valid-base.cdx.json`、`valid-base.spdx.json` | 4/4 | 4/4 |
| CPE 改成 `foo`（CycloneDX） | 4/4，无提示 | 3/4，malformed，`/components/1/cpe` |
| CPE 改成 `foo`（SPDX） | 4/4，无提示 | 3/4，malformed，`/packages/2/externalRefs/0` |
| `cpe:2.3:a:example:tinycbor`（前缀正确、结构错误），两种格式 | 4/4 | 3/4，malformed |
| SPDX：`cpe23Type` 下放了 CPE 2.2 URI | 4/4 | 3/4，malformed |
| 唯一标识符是合法的 CPE 2.2 URI，两种格式 | 4/4 | 4/4 |
| 无效 CPE + 合法 PURL，两种格式 | 4/4 | 4/4 |
| 无效 PURL、缺失标识符（原有样本） | 3/4 | 3/4，文案不变 |

`report.md` 的发现行：

```
[cisa-2026] Component Identifiers: malformed on 1 of 4 components. For example /components/1/cpe (tinycbor):
'foo' (CPE format invalid: it is neither a CPE 2.3 formatted string (cpe:2.3:...) nor a CPE 2.2 URI (cpe:/...);
the component has no other identifier).
```

这两条发现的级别是 warning，默认的 `--fail-on error` 下退出码仍是 0。

## 四、样本、测试、评估

- 现有样本全部保留，标签没有改。新增 9 个样本（共 126 个）：`single-cpe-not-a-cpe`、`single-cpe-wrong-structure`、`boundary-cpe-2.2-uri`、`single-malformed-cpe-beside-valid-purl` 各两种格式，`single-cpe-uri-under-cpe23type` 只有 SPDX。
- 测试套件 645 项（0.5.4 为 587 项），在 Python 3.9.25、3.11.18、3.12.3、3.13.18 上全部通过。用 0.5.4 的源码跑，有 43 项失败，都是 CPE 的测试和样本。
- 规则评估在 126 个样本上重跑：0.5.5 检出 186 / 186，无误报；0.5.4 漏 10 个（5 个样本 × 2 条规则）。原有 117 个样本上，所有工具的结果都没有变化。
- 对评估用的 62 份真实 SBOM：共 2,646 个 CPE 标识符，新校验下全部合法，标识符一项的结果一份都没变。
- 三个示例流程用 0.5.5 跑完，发现和最低要素结果与仓库里的示例相同（只有生成时间和版本号不同），仓库里的示例运行没有更新。

## 五、需要知道的两点

**sbomqs 已经能查出其中大部分。** 5 个异常样本里，`foo` 和结构错误的 4 个 sbomqs 2.1.3 都报了，只有"`cpe23Type` 下放 URI"那 1 个没报。也就是说这个漏报此前和 sbomqs 对比时本该暴露，但当时的样本里没有无效 CPE。与 sbomqs 的 CISA 2026 对比现在是：1,910 个判断（119 个样本），sbomcheck 85 检出、0 漏报、0 误报；sbomqs 64 检出、21 漏报、1 误报。

**还有一个没报的缺陷，按本次范围没有处理。** "无效 CPE + 合法 PURL"时，标识符要素满足，这是按要求做的；但那个无效 CPE 本身不会出现在报告里的任何地方。PURL 有一条独立的 `C-PURL-SYNTAX` 规则，无论组件有没有别的标识符都会报，CPE 没有对应的规则。spdx-tools 把这个 SPDX 样本判为无效文档（规范要求 `cpe23Type` 的值匹配正则），cyclonedx-cli 和 sbom-utility 判为有效。评估里这一对样本的"文档是否有效"不计分，为此评估脚本加了一行（标签里的 `DOCUMENT-VALID` 可以标为不计分）。要补的话是新增一条规则，需要另外决定。

另外：语法合法但不指向任何产品的 CPE（比如 11 段全是 `*`，或只有 `cpe:/`）按规范是合法写法，本次不判为无效。

## 六、未执行的验证

- 0.5.5 没有在 WSL Ubuntu-20.04 上运行过。
- 真实 SBOM 评估（`real_cases/`）的结果文件没有重跑，上面的 62 份只核对了标识符一项。
- 生成实验、SBOM 比较、引入方式对照没有重跑：这些部分没有改动。
