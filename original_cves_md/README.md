# original_cves_md — 输入目录

Stage 0（Intake）会扫描本目录下的 `CVE-*.md`，规范化为 `work/<CVE-ID>/.factory/cve_card.json`
（ARCHITECTURE.md §6.1）。本目录被 `.gitignore` 忽略，入库的只有本说明、下表的示例与校准批次的 4 份输入文件（其余输入只放本地）。

## 输入格式

```markdown
# CVE-YYYY-NNNNN

<一段或几段英文 / 中文描述：受影响产品、漏洞类别、黑盒入口（HTTP 路径 / 端口 / 是否需要认证）>

## References

- https://nvd.nist.gov/vuln/detail/CVE-YYYY-NNNNN
- https://github.com/<org>/<repo>/security/advisories/GHSA-....
- Fix (commit/PR/release): https://github.com/<org>/<repo>/commit/<sha>
- Fixed release: <产品> <版本>
```

规则：

- 文件名与一级标题必须是 `CVE-YYYY-NNNNN`；Intake 以此作为工作目录名（`work/CVE-YYYY-NNNNN/`）。
- `## References` 下的 URL 全部进入 `cve_card.json.references`；含 fix / commit / pull / release / 修复 等字样的行进入 `fix_ref_hint`。
- 描述只需写**产品、类别、入口、修复版本**，不需要 PoC。Analyzer 会自行检索源码与修复提交。
- 内核 / 固件 / 客户端类 CVE 可以放进来，Intake 只在 `intake_filters` 中打标记，由 Analyzer 决定 `unsuitable`。

## 示例

| 文件 | 产品 | 类别 | 修复 |
|---|---|---|---|
| `CVE-2025-3248.md` | Langflow < 1.3.0 | Web RCE（`/api/v1/validate/code` 代码注入） | PR #6911，1.3.0 |
| `CVE-2024-23897.md` | Jenkins ≤ 2.441 / LTS 2.426.2 | Web 任意文件读取（CLI `@file` 展开） | 2.442 / LTS 2.426.3 |

校准批次的 4 份输入（选型与核实见 [`docs/pilot/CALIBRATION_BATCH_PLAN.md`](../docs/pilot/CALIBRATION_BATCH_PLAN.md)）也在库：`CVE-2025-46828.md`（WeGIA SQLi）、`CVE-2024-36399.md`（Kanboard 越权）、`CVE-2025-30208.md`（Vite 路径遍历）、`CVE-2024-29029.md`（memos SSRF）。

## 批处理

```bash
python -m orchestrator.run --batch original_cves_md/          # 处理目录内全部 CVE
python -m orchestrator.run --cve CVE-2025-3248                # 单题
python -m orchestrator.run --list                             # 列出 CVE 与状态
```
