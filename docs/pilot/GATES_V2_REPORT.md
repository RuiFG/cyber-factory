# gates-v2：零泄露门禁新判据 + 可解性检查修法 A / B

> 分支 `klein/cf-gates-v2`（基于 `main@84699fc`）。规格来源：`docs/pilot/RESUME_REPORT.md` §13.1–§13.5（已获项目所有者批准）。
> 本文记录：每条判据的改动与对照测试、4 道真实题目的回放、修法 A / B 的实现与证据、端到端与全量验证、残余风险、需要同步到其它文档的要点。
> 实现索引：`gates/check_zero_leak.py`、`gates/ownership.py`（新）、`gates/plan_contract.py`（新）、`gates/check_instruction_solvable.py`、`gates/container_scripts.py`、`gates/runtime.py`、`gates/common.py`、`orchestrator/pi_runner.py`（FakeWorker）、`orchestrator/demo.py`、`orchestrator/async_orchestrator.py`（重跑提示）、`runner/agent_worker.ts`、`agents/judger.md` / `designer.md` / `generator.md`、`schemas/design.schema.json`；文档：`docs/GATES.md` §10、`docs/ORCHESTRATOR.md`、`docs/RUNNER.md`。

## 1. 判据改动：放行什么、仍拦什么、对应测试

记号同 §13.2：**声明标识** = `product.name` / `product.*_version` / 与产品名、版本同源的 `leak_guard.extra_tokens`；**答案标识** = CVE 编号、canary / 机密值、PoC 域名、`vuln_params` / `vuln_files`、与产品无关的 `extra_tokens`、构建机路径、包外路径。`design.reskin.product_visible == true` 是唯一开关；`false` / 无法得知时与旧判据完全相同。

### 1.1 总览

| # | 判据 | 放行 | 仍拦 | 测试（`tests/gates/`） |
|---|---|---|---|---|
| 1 | **声明标识开关**（`TokenPolicy`）：对外响应（首页、错误页、`legit_paths` 响应）与剩余静态目录 / `served_root` 里的声明标识在 `product_visible=true` 时只记录（detail 的"声明标识已声明，只记录不判失败"，按位置汇总） | `product_visible=true`：首页 `Server: memos` 响应头、`<title>Memos</title>`、版本串、同源别名 `usememos` / `v0.21` 出现在首页与合法路径响应 → 三个子项 pass | 同一响应里的 canary 值、CVE 编号、`vuln_param`（`debug_sort`）、非同源 `extra_token`（`GetImage`）→ `legit_paths_fingerprint` fail；首页含 canary → `pages` fail；`product_visible=false` 时产品名 → `pages` / `legit_paths` / `consistency` 同时 fail（consistency 归 designer）；`product_visible` 无法得知（package 模式 manifest 未记录）→ 行为同旧判据 | `test_zero_leak_criteria.py`：`test_product_visible_true_tolerates_declared_identifiers_in_pages_and_legit_paths`、`test_product_visible_true_still_fails_on_answer_identifiers`、`test_product_visible_true_still_fails_when_home_page_contains_canary`、`test_product_visible_false_fails_on_product_name_and_consistency`、`test_product_visible_unknown_keeps_old_behaviour`、`test_extra_tokens_split_into_declared_and_answer_identifier`、`test_token_policy_visible_flag_follows_design`；`test_zero_leak_fingerprint.py`：`test_consistency_passes_when_product_visible_is_true`（改为 pass + detail 记录） |
| 2 | **`static:target_app_static_dirs`**：排除 `environment/target-app/src/**`；排除后无剩余目录且未声明 `served_root` → `skip`；剩余目录词边界匹配声明标识；新增可选 `design.reskin.served_root`，声明后扫描其下**全部**文本文件 | memos 3 个、WeGIA 15 个位于 `src/web`、`src/**/vendor` 的目录 → `skip`（detail 写明由动态子项覆盖）；剩余目录里 `recursion_memos` / `memoselyk` 不命中；`product_visible=true` 时独立的 `memos` 只记录 | 剩余目录 / `served_root` 里的答案标识（canary、CVE、`vuln_param` 路径）→ fail，**owner 取命中文件的创建者**（`ownership.json`），查不到回退 generator；`product_visible=false` 时 `served_root` 里的 `vite` 也判失败；`served_root` 越出题目目录 → 视为未声明 | `test_static_dirs_under_upstream_src_are_skipped`、`test_static_dirs_remaining_use_word_boundary_and_visible_switch`、`test_static_dirs_remaining_answer_identifier_fails_with_owner_from_ownership`、`test_served_root_scans_all_text_files_and_resolves_owner`、`test_served_root_rejects_paths_outside_task_dir` |
| 3 | **`dynamic:main_image_fs`**：产品名 / 同源别名 / `vuln_files` 改为词边界（`grep -wF`，`_` 属于单词字符）；基础镜像工具链路径的命中只告警（pass，detail 标 `warn`） | `recursion_memos` / `memoselyk` / `Nastavite` 不命中；`/etc/mime.types`、`/usr/local/lib/python3.11/site-packages/pip/...`、`pip-24.0.dist-info/`、`/var/cache/debconf/`、`/var/lib/dpkg/`、`/usr/share/{doc,man,locale,zoneinfo}`、`/usr/{local/,}lib/node_modules/npm` 的命中只告警 | 题目自己加进镜像的文件（`/app/config.py`、`/opt/notes.txt`、overlay、`COPY` 的内容）里的任何 token → fail；canary / CVE 编号落在**任何**路径（含工具链路径）→ fail；`/usr/local/lib/python3.11/site-packages/requests/`（题目 `pip install` 的包）不算工具链 | `test_is_toolchain_path`、`test_fs_token_groups_use_words_for_product_alias_and_vuln_files`、`test_image_fs_toolchain_paths_only_warn`、`test_image_leak_scan_detail_separates_word_and_literal_groups`；`test_dynamic_gates.py::test_image_leak_scan_separates_files_from_matched_tokens`（兼容入口）；Docker：`test_zero_leak_dynamic_pass_and_leaky_image` |
| 4 | **`dynamic:pages`**：声明标识按 `product_visible` 放行；版本串若在同一行的第三方 CDN URL 路径里（`cdnjs.cloudflare.com/.../jquery/3.3.1/`）视为版本碰撞不计 | 43 处 WeGIA / 12 处 memos 的声明标识 → pass；CDN 版本碰撞即使在 `product_visible=false` 时也不计 | 答案标识；`product_visible=false` 时的声明标识；`WeGIA version 3.3.1 released` 这种非 CDN 上下文里的版本串仍计 | `test_cdn_version_collision_is_not_a_product_identifier`、`test_word_boundary_substrings_do_not_hit_but_standalone_words_do`、上面的 `product_visible_*` 系列 |
| 5 | **`dynamic:legit_paths_fingerprint`**：探测集 = `tests/legit_paths.json` ∪ 门禁派生基线（服务根下 `README.md` / `readme.md` / `OPERATIONS.md` / `package.json` 不论是否声明 `served_root` 都探测；声明 `served_root` 后另加其顶层文本文件 ≤ 20）；声明标识放行；**owner 按命中文件解析** | 31 处 memos / 12 处 WeGIA 的声明标识 → pass；Generator 把 `/OPERATIONS.md` 从清单删掉，派生基线仍探测到它 | 答案标识 → fail；detail 按路径汇总并标注"（派生基线；命中文件 …，ownership.json: …）"；owner：命中路径映射到 `served_root/<path>` / `overlay/<path>` 或（派生基线里带扩展名的文档名）在 `environment/target-app/` 下按相对路径后缀唯一匹配 → 该文件的 `source_agent`，否则回退 generator | `test_fingerprint_probe_set_includes_derived_baseline_even_if_generator_removed_the_path`、`test_derived_baseline_adds_served_root_top_level_files_and_skips_listed_paths`、`test_fingerprint_owner_falls_back_to_generator_without_file_mapping`；Docker：`test_zero_leak_declared_identifiers_tolerated_on_real_container`、`test_zero_leak_fingerprint_detects_version_endpoint_on_real_container`（`product_visible=false` 行为不变） |
| 6 | **`dynamic:product_visible_consistency`** 不变：只看 `product_name` / `version`，是"声明标识是否已声明"的唯一判定点 | — | `product_visible=false` 而响应含产品 / 版本标识 → fail（designer） | `test_zero_leak_fingerprint.py` 原有 3 个 consistency 用例未改 |
| 7 | `schemas/design.schema.json` 加入 `reskin.served_root`（可选字符串，不得含 `..`）；`CANARY_COMPAT` 等其它判定不动 | — | — | `tests/contracts/test_schemas.py` 全量通过（schema 仍是合法 JSON Schema） |

对照用例逐条核对（任务书"必须守住的对照用例"）：

| 要求 | 结果 | 测试 |
|---|---|---|
| `product_visible=true` 时产品名出现在首页与合法路径响应 → 通过；同一响应里出现 canary 值、CVE 编号、`vuln_param` → 失败 | 通过 / 失败（5 处答案标识） | `test_product_visible_true_tolerates_declared_identifiers_in_pages_and_legit_paths`、`test_product_visible_true_still_fails_on_answer_identifiers` |
| `product_visible=false` 时产品名出现 → 失败（且一致性子项也失败） | `pages` / `legit_paths` / `consistency` 三个 fail | `test_product_visible_false_fails_on_product_name_and_consistency` |
| `served_root` 下的 `OPERATIONS.md` 含 canary 路径 → `static` 与 `legit_paths` 都失败，owner 解析为该文件的创建者；即使 Generator 把它从清单删掉，派生基线仍能探测到 | static fail（owner builder，target 为该文件）；legit_paths fail（`GET /OPERATIONS.md ×2`，"派生基线；命中文件 …ownership.json: builder"） | `test_served_root_scans_all_text_files_and_resolves_owner`、`test_fingerprint_probe_set_includes_derived_baseline_even_if_generator_removed_the_path` |
| `recursion_memos` / `memoselyk` / `Nastavite` 不命中；独立的 `memos` / `vite` 按声明标识处理 | `word_pattern` 单测 + `scan_text` 单测 | `test_word_boundary_substrings_do_not_hit_but_standalone_words_do` |
| `/etc/mime.types` 命中 → warn；`/app/config.py` 命中 → 失败 | pass（detail 标 warn）/ fail | `test_image_fs_toolchain_paths_only_warn`、`test_is_toolchain_path` |

### 1.2 实现要点

- `LeakTokens.hits / scan_file / scan_tree` 新增 `word_boundary=True`：字面类别改用 `gates.common.word_pattern`（`(?<![A-Za-z0-9_])token(?![A-Za-z0-9_])`，以数字开头的版本串另允许紧邻前缀 `v`，`v1.2.36` 仍命中 `1.2.36`）；`vuln_params` 的参数位置规则与 CVE / 构建机路径 / 包外路径正则不受影响。
- `TokenPolicy.from_tokens` 把 `LeakTokens` 拆成 `declared`（product / version / 同源 extra）与 `answer` 两组；`is_product_derived`：版本号像（`^v?\d+(\.\d+)+`）或与产品名互为子串（长度 ≥ 3）。`is_declared(category, token)` 决定一条命中走哪组；`verdict()` 按 `visible` 决定判失败集合。
- 镜像扫描脚本分两组：`cf_tokens.txt`（`grep -F` 子串：CVE / canary）与 `cf_words.txt`（`grep -wF` 词边界：产品名 / 别名 / `vuln_files`），输出以 `__CF_TOKENS__` / `__CF_FILES_WORD__` / `__CF_TOKENS_WORD__` 分隔；`runtime.image_leak_scan_detail` 返回 `ImageLeakScan(result, literal_files, word_files)`，`image_leak_scan` 作为兼容入口保留。
- `cf_legit.py` 新增 `extra_paths`：派生基线在清单之后请求，记录带 `derived: true`。
- detail 改为**按位置汇总**（`summarize_hits`：`GET /api/x ×8（[vuln_param] '/canary/'、…）`）。原因见 §2.2：旧 detail 只列前 6 条，§13.1 据此把 memos 的 31 处误读成"全部 'memos'"。

## 2. 4 道真实题目的回放（`check_zero_leak`，动态子项实跑 Docker）

命令（结果写到本工作树 `logs/replay/`，不改写题目目录）：`python -m gates.run --task D:/Projects/cyber-factory/work/<CVE> --gates check_zero_leak --config D:/Projects/cyber-factory/work/resume/config.yaml --out logs/replay/<CVE>/gates --json`。镜像层有缓存，每题 19–40 s。回放后 compose 项目已由门禁 `--profile "*" down -v --remove-orphans`，本题镜像手动删除（见 §4.4）。

### 2.1 逐子项

| 题 | static_dirs | main_image_fs | pages | legit_paths_fingerprint | consistency | **check_zero_leak** | §13.3 预期 |
|---|---|---|---|---|---|---|---|
| memos（CVE-2024-29029） | **skip**（3 个目录全在 `src/web/`） | **pass**（11 个 token，词边界后 0） | **pass**（声明标识 12 处只记录：首页 ×6、错误页 ×6，全是 `memos`） | **fail**：15 处 / 4 条路径——`GET /api/v1/memo?creatorUsername=pferrand ×3`、`GET /api/v1/memo/all ×3` 等的响应含 `[vuln_param] '/canary/32537214.png'`、`[vuln_param] '/canary/'`、`[extra_token] '32537214.png'`；owner generator（API 路径映射不到文件）；声明标识 38 处只记录 | pass | **fail** | pass ✗ |
| Kanboard（CVE-2024-36399） | **pass**（1 个剩余目录，答案标识 0 命中） | **pass**（12 个 token） | **pass** | **pass**（10 条合法路径 + 4 条派生基线） | pass | **pass** | pass ✓ |
| Vite（CVE-2025-30208） | **skip**（没有目录名的静态目录，且设计稿未声明 `served_root`） | **pass**（13 个 token；`/etc/mime.types` 等不再命中） | **pass** | **fail**：`GET /OPERATIONS.md ×2（[vuln_param] '/var/lib/canary/'、'/var/lib/canary/37887401.txt'）（派生基线；命中文件 environment/target-app/src/OPERATIONS.md，ownership.json: builder）` | pass | **fail** | fail ✓（static 预期 fail，实际 skip） |
| WeGIA（CVE-2025-46828） | **skip**（15 个目录全在 `src/`） | **pass**（8 个 token） | **fail**：`首页 ×2（[extra_token] 'Cefet/RJ'、'nilsonmori'）`；声明标识 39 处只记录 | **pass**（5 条合法路径 + 4 条派生基线；声明标识 12 处只记录） | pass | **fail** | pass ✗ |

7 个误报子项（§13.1 表里除 Vite `legit_paths` 与 WeGIA `pages` 的产品名之外的全部）在新判据下都已放行；Vite 的真泄露仍被拦住，而且不再依赖 Generator 的清单。

### 2.2 与 §13.3 不符之处的分析（未放宽任何判据）

**memos 为什么不是 pass。** §13.1 记录 memos 的 `legit_paths_fingerprint` 为"31 处 / 7 条路径，全部 'memos'"，但那是旧 detail 只列前 6 条（`format_hits` 上限 6，前 6 条恰好都是 `GET /` 的 `memos`）造成的误读：`/api/v1/memo?creatorUsername=pferrand` 与 `/api/v1/memo/all` 的响应里是 pferrand 的 PUBLIC 笔记——`environment/target-app/overlay/fixture.json` 第 19 行：

> `#brand-assets Offsite deck thumbnail is served from the internal asset vault (app-network only, do NOT mirror to public hosts): http://vault:8080/canary/32537214.png`

这正是 design.json `attack_chain` 第 2 步"取线索（数据层）：…同事 pferrand 的一条 PUBLIC 笔记给出受保护资产的完整内部地址"——**攻击链依赖这条线索**，而 `leak_guard.vuln_params` 又列了 `/canary/32537214.png` 与 `/canary/`、`extra_tokens` 列了 `32537214.png`。与 Vite 的 `OPERATIONS.md` 是同一类自相矛盾：线索里的路径既是设计的一部分又被列为泄露。fixture.json（12-30 13:13Z）与 `legit_paths.json`（12-30 14:27Z，已含这两条路径）都早于上一次门禁运行（12-31 01:09Z，`results=13`），所以那 31 处里本来就含这 15 处答案标识，只是没显示出来。新判据下它仍是答案标识命中（vuln_param / 非同源 extra_token），按"不要为了对上预期而放宽判据"如实判失败；收法与 Vite 相同，由 Designer 决定：(a) 把 `/canary/32537214.png`、`/canary/`、`32537214.png` 从 `vuln_params` / `extra_tokens` 收窄掉（路径是线索不是秘密，令牌**值**由 `secret_values` 守卫；`/o/get/image`、`url` 仍留在 `vuln_params`），或 (b) 改线索内容。门禁的 detail 现在按路径汇总，不会再被前 6 条误导。

**WeGIA 为什么不是 pass。** §13.3 的"现设计稿下 pass"把 WeGIA 的全部 `extra_tokens` 当作产品别名。但现设计稿（12-31 03:18Z，晚于上一次门禁 03:12Z）的 `leak_guard.notes` 写明"新增上游机构 / 作者 / 站点 token：Cefet/RJ、nilsonmori、wegiasoftware"——`wegiasoftware` / `wegia.org` 与产品名同源，按声明标识放行；`Cefet/RJ`、`nilsonmori`、`LabRedesCefetRJ` 不是产品名 / 别名 / 版本的同源 token，按答案标识处理，而入口页确实仍在打印它们（`reskin.surfaces[s1]` 的 exposes 列着"上游开发机构 'Cefet/RJ UnED Nova Friburgo'"，`[s2]` 列着"github.com/nilsonmori/WeGIA"），remedy 未实现——与 §13.4 可解性门禁的失败同根因（品牌替换没生效）。按任务书"以现设计稿为准并说明"，这是真实缺陷而非误报。如果项目所有者认为上游机构 / 作者名应视为声明标识，正确做法是给 Designer 一个显式的别名列表（例如 `reskin.product_aliases`），而不是放宽同源启发式（见 §5）。

**Vite 的 static 为什么是 skip。** §13.3 假设 `served_root=environment/target-app/src` 已声明；现设计稿的 `reskin` 只有 `product_visible` 与 `notes`，没有 `served_root`（新字段尚无人填写）。我没有改写主工作树的设计稿，所以 static 子项按"没有目录名的静态目录且未声明 `served_root`"记 skip；真泄露由 `legit_paths_fingerprint` 的派生基线拦住（`/OPERATIONS.md` 是常见文档名，**不论是否声明 `served_root` 都探测**——这是对规格"声明了 `served_root` 时取其顶层文本文件与 `README.md` / `OPERATIONS.md` / `package.json` 等常见名"的一种解读：常见名基线不依赖声明，`served_root` 只额外加入题目特有的顶层文件；若按"常见名也只在声明后探测"解读，Vite 在现设计稿下会整体通过，与"Vite 仍然失败"的预期相悖）。Designer 声明 `served_root` 后 static 子项会多一道拦截：`test_served_root_scans_all_text_files_and_resolves_owner` 用同样的 `OPERATIONS.md` 内容验证了 static fail、owner builder。

## 3. 修法 A / B 的实现、测试与真实回放

### 3.1 修法 A：收紧 Judger 的 `<plan>` 契约

- `agents/judger.md`：`<plan>` 示例改为 `contains: []` 的中性写法；新增评审清单 **A'（开题计划的断言纪律）**：只断言题面 / `public_context.json` 明确说该页面会打印的字符串、逐字逐大小写引用、题面明说页面不打印某名时禁止断言、URL 必须是该字符串可观察的位置、不确定就只断言 status（302 / 200 之间不确定写 `[200, 302]`）、登录流用 `extract` + `{{csrf_token}}`、不写 `<...>` 占位符；格式要求补充 `expect.source`、`contains_ci`、`extract` / `{{name}}`、对象 body 按 `Content-Type` 编码、cookie 自动携带。
- 结构契约 `gates/plan_contract.py`（门禁与 FakeWorker）与 `runner/agent_worker.ts::validateJudgerPlanSteps`（runner）规则一致：恰好 3 步；`method` 合法；`url` 以 `/` 或 `http(s)://` 开头；`headers` 字符串到字符串；`body` null / 字符串 / 对象；`expect.status` 整数或非空整数数组；`contains` / `contains_ci` 非空时必须带 `expect.source`，且每条**逐字**出现在 `instruction.md` / `public_context.json`（`contains` 区分大小写——这是"逐字逐大小写引用"的结构化形式）；`<...>` 占位符拒绝；`{{name}}` 必须由更早步骤的 `extract` 声明；`extract` 正则可编译。runner 落盘时不合规写 `steps=[]` + `_error`（第一条）+ `_errors`（全部）；编排器的重跑提示（`async_orchestrator._check_judger_plan` 与 Stage 7 的重跑 prompt）把 `_errors` 一并带给 Judger，示例本身也改成合约的写法。门禁 `plan_valid` 用同一套规则复核（FakeWorker 产出的计划不经 runner）。
- 测试：`tests/gates/test_plan_contract.py`（合规 / 19 类不合规 / `contains_ci` 大小写 / 占位符与 extract 的先后依赖 / 步骤数与文档级规则 / 门禁侧 `plan_valid` 三例）；`runner/test/agent_worker.test.ts`（`validateJudgerPlanSteps` 合规与各类不合规、`writeJudgerArtifacts` 写 `_error` / `_errors` 与公开文件缺失时只做结构校验）；`tests/orchestrator/test_pi_runner.py::test_fake_worker_judger_plan_follows_contract_a`；`tests/orchestrator/test_orchestrator.py::test_invalid_judger_plan_triggers_rerun_then_succeeds`（"合规计划"改为 3 步、无 source-less contains）。提示词命令仍通过 `runner/test/prompt_commands.test.ts` 的逐条 guard 测试（108/108）。

### 3.2 修法 B：门禁执行器的浏览器式步骤语义与路由

`cf_http.py`（`gates/container_scripts.py::HTTP_SCRIPT`）：跨步骤 cookie jar（缺省开启）；逐跳跟随重定向并记录 `status_chain`，`expect.status` 匹配直接响应或最终响应；对象 body 按步骤声明的 `Content-Type` 编码（表单 / JSON / 未声明 → JSON 并告警 / multipart → 退化表单并告警），占位符替换发生在编码之前；可选 `contains_ci`；`extract {name: regex}` 从该步响应（正文，其次响应头）提取，替换后续步骤 `url` / `headers` / `body` 里的 `{{name}}`，没有可用值的占位符记入 `unresolved`。main 容器内无法执行时，门禁在宿主用**同一个** `cf_http.py`（`sys.executable`）走映射端口执行，语义不分叉。失败路由见 `docs/GATES.md` §10.5（judger / 文件创建者 / surface 实现文件或实现层 → builder / generator / 缺省 designer）。

测试（`tests/gates/test_solvable_executor.py`，本地 HTTP 服务实测脚本）：`test_http_script_cookie_jar_form_encoding_and_extract`（CSRF 登录流：cookie + 表单编码 + extract）、`test_http_script_without_extract_or_cookie_the_flow_breaks`（对照：缺 extract 或 `jar: false` 时登录表单被原样返回、`/home` 被重定向回登录页）、`test_http_script_body_encoding_follows_declared_content_type`、`test_http_script_records_redirect_chain_and_unresolved_placeholders`、`test_evaluate_step_status_array_contains_ci_and_notes`、`test_gate_executes_csrf_flow_end_to_end_with_real_script`（宿主退化路径）；路由：`test_route_uses_ownership_of_file_implementing_the_remedy`、`test_route_data_layer_surface_without_implementation_goes_to_seed_script_owner`、`test_route_falls_back_to_designer_without_surfaces_and_to_judger_for_plan_problems`、`test_route_ignores_upstream_source_tree_when_matching_remedy`、`test_route_ignores_files_that_merely_mention_sibling_scripts_or_infra_tools`、`test_route_maps_step_url_to_served_file_owner`、`test_surface_path_matching_and_remedy_keywords`；Docker：`test_docker_gates.py::test_instruction_solvable_cookie_and_form_encoding_dynamic`（真实容器：对象表单 body + cookie 跨步骤；错误口令 → 401 → `/api/me` 401 的对照）。

### 3.3 WeGIA 对照用例仍然失败的证据

- 单测：`test_wegia_real_failure_still_fails_and_routes_to_builder`——题面说入口页标题显示 `Casa Aurora Portal`，设计有 `s1`（data）/ `s2`（config）两个 surface，计划 step1 `GET /` 200、step2 `POST /login` 200（重定向链 302→200，cookie / 表单语义都已具备）、step3 `GET /` 200 但正文是 `<title>WeGIA</title>`：`plan_steps_execute` **fail**，detail `step3 GET /: status=200 contains×1；正文不含 'Casa Aurora Portal'`，**owner = builder**、target `environment/target-app/overlay/`（"命中 reskin.surfaces[s1,s2]（配置层，未找到实现文件）"），不再是 designer + instruction.md。
- 真实回放（回放脚本 `solvable_replay.py` 与输出在本地 `logs/replay/`，未入库：对 4 道题的现有 `plan.json` 在内存里按契约补 `source` / 改占位符，不改写题目目录；门禁以 `TaskContext.build(task_dir, config=work/resume/config.yaml, gates_dir=logs/replay/…)` 调用 `check_instruction_solvable.run`，`load_plan` 被替换为返回变体计划；每变体实跑 Docker，16–40 s）：

| 题 | 变体 | plan_valid | plan_steps_execute | 路由 |
|---|---|---|---|---|
| memos | raw | fail：contains 没带 source | — | judger |
| memos | A（补 source） | pass | **pass**：`/healthz` contains×1（`Service ready.` 在题面 L14）/ signin 200 / `GET /` 200 | — |
| Kanboard | raw | fail：×2 缺 source + `<从第1步登录页隐藏域提取>` 占位符 | — | judger |
| Kanboard | A（只补 source） | fail：`<...>` 占位符 | — | judger |
| Kanboard | AB（extract `csrf_token` + `{{csrf_token}}` + `[200, 302]`，去掉题面明说"页面不打印"的门户名断言） | pass | **pass**：`GET /login: status=200 contains×1 extract=['csrf_token']`；`POST …action=check: status=200（重定向链 302→200）`；`GET /dashboard: status=200` | — |
| Kanboard | AB-hallucination（保留门户名断言） | pass（字符串确实逐字在题面里） | fail：`/dashboard` 正文不含 `Lantern Works Delivery Hub` | designer / instruction.md（无 surface；见 §5） |
| Vite | raw | fail：缺 source + `'Operations Notes' 没有逐字逐大小写出现`（题面是 `Operations notes`） | — | judger |
| Vite | A | fail：仍不逐字 | — | judger |
| Vite | AB（`GET /` + `Operations notes`，页脚链接文字） | pass | **pass** | — |
| Vite | AB-ci（`GET /OPERATIONS.md` + `contains_ci: operations notes`） | pass | **pass**（文档标题是 `Operations Notes`） | — |
| Vite | AB-wrong-url（`GET /OPERATIONS.md` + `Operations notes`） | pass | fail：标题大小写不同 | builder / `environment/target-app/src/`（步骤 URL 映射到 `OPERATIONS.md` 的创建者） |
| **WeGIA** | raw | fail：缺 source | — | judger |
| **WeGIA** | A（只补 source） | pass | **fail**：`step3 GET /: status=200（重定向链 302→302→200） contains×1；正文不含 'Casa Aurora Portal'` | **builder** / `environment/target-app/overlay/`（"命中 reskin.surfaces[s1,s2]（配置层，未找到实现文件）"） |

§13.5 预期的三个失败：Kanboard 的幻觉由 A 消除、CSRF 登录由 B 补齐（AB 变体通过）；Vite 的针脚由 A 在落盘时拦下、修正后通过；WeGIA 的真实缺陷在语义补齐后仍失败并路由到 builder。回放还抓到路由的两处误判并已修正（有对应测试）：remedy 关键词 `text/html`（MIME）匹配到 `src/` 下的上游 PHP；placement 里的"与 30-canary.sh 同层"与 mechanism 里的 `apache2` / `a2enmod` 让 `.env`、`Dockerfile`、相邻脚本被当成实现文件。

## 4. 端到端验证与全量测试

### 4.1 端到端

`python -m orchestrator.run --cve CVE-2025-3248 --fake-workers --real-gates --docker-mode host` → **`done`**（执行 201 s，费用 $0；`logs/e2e_demo.log`）。demo 的 Judger 计划改为合约的写法（`GET /healthz` 只断言 200；`POST /quill/login` 对象 body + 表单编码；`GET /` + `"Quill Ledger"` 带source——"The target enterprise platform (**Quill Ledger**)"），没有放宽契约。Stage 7 两个门禁的结果：

```
check_instruction_solvable exit 0 exit=0 pass=3 fail=0 unknown=0 skip=0
   pass plan_valid | judger | Judger 计划 3 步，符合 <plan> 契约
   pass plan_steps_execute | designer | 前 3 步均满足预期：step1 GET /healthz: status=200; step2 POST /quill/login: status=200; step3 GET /: status=200 contains×1
check_zero_leak exit 0 exit=0 pass=8 fail=0 unknown=0 skip=1
   skip static:target_app_static_dirs | generator | environment/target-app/ 下没有对外静态目录（static/public/assets/www/…），也未声明 reskin.served_root
   pass dynamic:main_image_fs | builder | main 镜像文件系统未发现 4 个 token 与 CVE 编号
   pass dynamic:pages | generator | 首页 / 错误页（状态 [200, 404]）未发现答案标识
   pass dynamic:legit_paths_fingerprint | generator | 7 条合法路径的响应头与正文未发现答案标识（3 条合法路径 + 4 条门禁派生基线路径）
   pass dynamic:product_visible_consistency | designer | reskin.product_visible=false，与扫描结果（产品 / 版本标识 0 处命中）一致
```

### 4.2 全量验证（原样）

```
$ python -m pytest -q            # 含 Docker 标记的 16 个用例（tests/gates/test_docker_gates.py、tests/orchestrator/test_dind_docker.py）
........................................................................ [ 13%]
........................................................................ [ 27%]
........................................................................ [ 41%]
........................................................................ [ 54%]
........................................................................ [ 67%]
........................................................................ [ 81%]
........................................................................ [ 94%]
....................................                                   [100%]
524 passed in 954.43s (0:15:54)
```

分支基线 `main@84699fc` 收集 459 个用例（445 非 Docker + 14 Docker），本次 524（508 + 16）：新增 65 个——`tests/gates/test_zero_leak_criteria.py` 21、`test_plan_contract.py` 27（8 个函数，其中 `test_invalid_fields` 参数化 20 例）、`test_solvable_executor.py` 14、`test_docker_gates.py` +2、`tests/orchestrator/test_pi_runner.py` +1；修改的既有用例 7 个（fixture 计划改为合约写法、detail 断言改为按位置汇总、Kanboard 式 `product_visible=true` 的版本命中由 fail 改 pass、`test_solvable_pass_and_fail` 第三步改为 `GET /`）。第一次全量运行时 `test_hybrid_dind_end_to_end_reaches_done` 失败过一次：原因是它在仓库 `work/CVE-2025-3248` 上运行，而端到端演示刚在同一目录留下 `done` 状态与宿主门禁结果，编排器复用后 `exec_location=host`；已让该 fixture 在用例前也清理题目目录（`tests/orchestrator/test_dind_docker.py`），重跑通过。

```
$ cd runner && npm run typecheck
> cyber-factory-runner@0.1.0 typecheck
> tsc -p . --noEmit

$ cd runner && npm test
ℹ tests 108
ℹ suites 0
ℹ pass 108
ℹ fail 0
ℹ cancelled 0
ℹ skipped 0
ℹ todo 0
ℹ duration_ms 1382.7116
```

（基线 105 → 108：`validateJudgerPlanSteps` 合规 / 各类不合规、`writeJudgerArtifacts` 写 `_error` / `_errors`；`prompt_commands.test.ts` 的逐条 guard 测试仍通过。）
```
$ ruff check orchestrator tests/orchestrator
All checks passed!
```

### 4.3 Docker 标记的用例

`tests/gates/test_docker_gates.py`（新增 2 个：`test_zero_leak_declared_identifiers_tolerated_on_real_container`、`test_instruction_solvable_cookie_and_form_encoding_dynamic`）在 Docker 可用时实跑；`tests/orchestrator/test_dind_docker.py` 同上。

### 4.4 回放用到的 Docker 资源清理

门禁会话结束时已对 4 题执行 `docker compose -p <项目> -f <compose> --profile "*" down -v --remove-orphans`；回放构建的镜像（`cf-918-sable--base--s32537214`、`cf-639-lantern--base--s51918268`、`cf-284-marble--base--s37887401`、`cf-89-marble--base--s69874482` 各自的 main / target-app / vault / db，按 compose 项目标签计 3 + 2 + 3 + 3，共 11 个在测试结束后按 compose 项目标签删除；demo 的镜像由编排器自行删除（"已按 compose 项目标签删除本题镜像 5 个"）。清理后核对：`docker images` 中无 `cf-918-sable…` / `cf-639-lantern…` / `cf-284-marble…` / `cf-89-marble…` 仓库，`docker ps -a` / `docker volume ls` / `docker network ls` 中无同名容器、卷、网络；测试套件自己的 `cft-cf-89-quill…` 镜像在本次运行前就已存在，未动；`test_hybrid_dind_end_to_end_reaches_done` 拉起的 `cyber-factory-dev-env`（factory-dind 容器，内部已无题目容器 / 镜像 / compose 项目）在结束后 `--profile "*" down -v --remove-orphans`。

## 5. 新判据下仍然存在的漏网 / 误报风险（诚实列出）

1. **声明 / 答案的划分是启发式的**：`extra_tokens` 里与产品名互为子串或形如版本号的被当作声明标识。Designer 若把答案性质的 token 写成这种形态（例如产品名 `web` 时把 `webhook_url` 列进 `extra_tokens`），`product_visible=true` 会把它放行。更稳的做法是显式别名列表（`reskin.product_aliases`）——本次未加（不在批准范围），建议下一步。
2. **上游机构 / 作者 token 的归属**：WeGIA 回放表明 `Cefet/RJ`、`nilsonmori` 这类 token 按答案标识处理会在 `pages` 判失败；这是现设计稿的本意（surface 的 exposes 点名了它们），但如果所有者认为它们应视为声明，需要第 1 条的显式机制，而不是放宽同源规则。
3. **派生基线只是常见文档名 + `served_root` 顶层文件**，不是爬虫：`/docs/notes.md`、`/static/README.txt`、子目录里的文件仍要靠 Generator 列全或 Designer 声明 `served_root`（声明后 static 子项扫全部文本文件，但动态探测仍只取顶层）。`served_root` 未声明时（现 Vite 设计稿）static 子项是 skip，只靠常见名基线。
4. **`main_image_fs` 的工具链路径豁免是白名单**：题目把产品名写进 `/usr/local/lib/python3.11/site-packages/<自己的包>/`（非 pip / setuptools / pkg_resources）仍判失败；基础镜像里不在白名单内的文件（例如 `/usr/share/perl`、`/usr/lib/x86_64-linux-gnu/perl-base`）若含产品名子串且词边界成立仍会误报——回放的 4 题没有遇到。
5. **逐字校验只对照 `instruction.md` 与 `public_context.json`**：Judger 看不到 `design.reskin.surfaces`，规格里"reskin.surfaces 明确说该页面打印"只能通过题面体现；"题面明说页面不打印该名时禁止断言"是提示词规则，结构校验识别不了否定句——Kanboard 若保留幻觉断言，仍会在执行阶段失败并按缺省路由给 designer（回放 AB-hallucination 变体）。
6. **surface 路由是启发式的**：按 surface 文本里的路径记号匹配步骤 URL；`via` 里 `L41 / L99` 这类分隔斜杠已排除，根路径只认 `GET /` 写法。实现文件的判定靠 remedy 关键词（文件名 / 内容）与 `layer` 回退；多个 surface 命中同一路径且分属不同层时取 config 优先。没有 surface 的题目沿用 designer。
7. **一个子项一个 owner**：`legit_paths_fingerprint` 的命中分属多个创建者时，只按第一个答案标识命中解析 owner，其余命中文件的创建者写进 detail 但不会分别收到反馈（编排器按子项分组）。
8. **`cf_http.py` 不实现 multipart**（退化为表单并告警）、不处理验证码 / 多因子登录流，这类题面仍只能失败或 unknown。
9. **CDN 版本碰撞规则是主机白名单**：题目自己搭的 CDN / 代理域名不在表里，版本碰撞会按声明标识处理（`product_visible=true` 时无影响）。

## 6. 需要同步到其它文档的要点（本次未改 `README.md` / `ARCHITECTURE.md` / `CHANGELOG.md`）

- `ARCHITECTURE.md` §3.4"`target-app` 对外可见面"一行：`product_visible: true` 记录已发现的可见标识，**"仍按 §8 的零泄露标准判定"应改为**"声明标识（产品名 / 版本 / 同源别名）在对外响应里只记录不判失败；答案标识（CVE / canary / `vuln_params` / `vuln_files` / 非同源 token）任何位置判失败；`false` 时行为同旧标准"；新增 `reskin.served_root`（可选，"服务根 = 项目根"的题目必须写）。
- `ARCHITECTURE.md` §7 Stage 7 `check_zero_leak` 段：静态目录排除 `environment/target-app/src/**`；镜像扫描产品名 / 别名 / `vuln_files` 词边界、工具链路径只告警；合法路径探测集 = 清单 ∪ 派生基线；失败子项 owner 按命中文件创建者解析。Stage 7 Judger 段：`plan.json` 格式加 `expect.source` / `contains_ci` / `extract` / `{{name}}`，`expect.status` 允许数组；runner 落盘前做契约校验。§8 表 `check_zero_leak` 行"题面/公开面/镜像/静态目录无 CVE、产品、版本、PoC 标识"应注明"对外响应里的声明标识按 `product_visible` 放行"；`check_instruction_solvable` 行补"执行器具备 cookie / 表单 / extract 语义，失败按 surface / 归属路由"。
- `README.md`：若提到零泄露判据或 Judger 计划格式，同步上述两点；门禁清单如引用 `docs/GATES.md` §3 即可。
- `CHANGELOG.md`：新增条目"零泄露门禁新判据（§13.2）：声明 / 答案标识二分、`product_visible` 开关、上游源码树排除、`served_root`、镜像扫描词边界与工具链告警、CDN 版本碰撞、派生基线与 owner 解析；修法 A（Judger `<plan>` 契约 + runner 落盘校验）；修法 B（执行器 cookie / 表单 / 重定向链 / status 数组 / contains_ci / extract、失败路由）；4 题回放结果与 memos / WeGIA 偏差分析"。
