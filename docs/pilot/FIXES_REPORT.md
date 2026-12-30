# Cyber-Factory · 流水线缺陷修复报告（klein/cf-pilot，基于 main 72f734f）

8 个提交（未合并、未 push），每项都有修复前失败、修复后通过的测试；没有启动任何真实模型会话，没有续跑试跑。
最终验证：`python -m pytest -q -m "not docker"` **337 passed**（main 310，+27）；`cd runner && npm run typecheck` 通过；
`npm test` **95 passed**（main 86，+9）；`ruff check`（无参数）**30 errors，与 main 完全相同**——全部是 `gates/`、`tests/gates`、`tests/contracts`、
`tests/templates` 与 `templates/harbor_task/tests/check.py` 里既有的 I001 / UP0xx / B006 / B905，本次没有新增；
`ruff check orchestrator tests/orchestrator` 与本次改动的全部文件均通过。`templates/harbor_task/tests/check.py`（UP017）不在本次可修改范围内，
所以无参数的 `ruff check` 在本任务边界内无法清零。

| 提交 | 项 | 修改的文件 |
|---|---|---|
| `706baea` | 1 题面泄露漏洞入口 | `gates/common.py`、`gates/check_design.py`、`gates/check_instruction_lint.py`、`tests/gates/test_leak_guard.py`（新）、`agents/designer.md`、`agents/generator.md` |
| `aa18c64` | 2 hygiene 构建机路径误报 | `gates/check_hygiene.py`、`tests/gates/test_hygiene_scope.py`（新）、`agents/builder.md` |
| `c287730` | 3 compose 项目名双前缀 + guard 严格比对 | `gates/common.py`、`orchestrator/pi_runner.py`、`orchestrator/prompts.py`、`orchestrator/async_orchestrator.py`、`runner/{factory_guard,protocol,session_factory,session_types,agent_worker}.ts`、`runner/test/{prompt_commands,factory_guard}.test.ts`、`tests/gates/test_common.py`、`tests/orchestrator/test_{config,dind,script_executor,pi_runner}.py` |
| `456a920` | 4 中文状态词 + 协议格式错误单独计数 | `runner/result_xml.ts`、`runner/test/result_xml.test.ts`、`orchestrator/{models,config,prompts,async_orchestrator}.py`、`tests/orchestrator/test_orchestrator.py` |
| `72881d7` | 5 usage.duration_sec | `orchestrator/models.py`、`orchestrator/async_orchestrator.py`、`tests/orchestrator/test_orchestrator.py` |
| `b4148f5` | 6 guard 误报 | `runner/bash_paths.ts`、`runner/factory_guard.ts`、`runner/test/guard_bash_paths.test.ts` |
| `3523d69` | 7 成本纪律提示词 | `agents/analyzer.md`、`agents/generator.md`、`runner/test/prompt_cost_discipline.test.ts`（新） |
| `6f08095` | 文档同步 | `docs/ORCHESTRATOR.md`、`docs/GATES.md`、`docs/RUNNER.md`、`agents/README.md` |

## 1. 题面泄露漏洞入口（`706baea`）

- **根因**：`leak_guard.vuln_params` 是可选字段，Designer 留空时零泄露扫描无从比对；`check_instruction_lint` 只扫 `instruction.md`。
- **修改**：
  - `check_design` 新增两个子项：`leak_guard_vuln_params`——`feasibility.class` 以 `web_` 开头时 `vuln_params` 为空即失败；`vuln_params_not_in_draft`——任一条目出现在 `instruction.md` 即失败。
  - `check_instruction_lint` 新增 `no_leak_tokens_public_context`：扫描 `solution/public_context.json`（`check_zero_leak` 静态子项原本就扫这两处，补了锁定用例）。
  - `gates/common.py` 的 `param_in_line()`：含分隔符 / 扩展名的条目与有区分度的标识符（下划线 / 数字 / 大写字母，如 `debug_render`）按子串匹配；纯小写字母的"自然词"型参数名（`code`、`keyword`）只在参数位置命中（`"code":`、`?code=`、`code=`）。这样题面用英文写漏洞类别（"Code Injection"）不算泄露，而 `"code": "..."` 算。这是对"任一条目出现即失败"的一处刻意细化，原因是本次题面必须披露类别且类别名含 `code`。
  - `agents/designer.md`：`vuln_params` 必填并列出入口路径、请求字段名、canary 落点路径；公开入口本身是漏洞入口时只列区分字段。`agents/generator.md`：题面可写业务目标与类别，不得点名端点与参数，定稿时不得把草稿没有的端点"补充"进题面。
- **验证**：`tests/gates/test_leak_guard.py` 11 个用例，修复前 6 个失败（空 `vuln_params` 通过、端点出现在题面通过、public_context 未扫描等），修复后全部通过；既有 `test_design_pass` / `test_instruction_lint_*` 仍通过。

## 2. check_hygiene 构建机路径误报（`aa18c64`）

- **根因**：`build_paths` 扫描题目录全部文本文件，Builder 整树复制的上游源码里自带 `/home/<user>/` 字串。
- **修改**：`gates/check_hygiene.py` 新增 `pipeline_files()` / `in_upstream_src()`，`build_paths` 只扫描 `instruction.md`、`task.toml`、`solution/**`、`tests/**` 与 `environment/` 下除 `target-app/src/` 之外的全部文件（含 `target-app/Dockerfile`、启动脚本、`overlay/`、`evidence/**`、`edge/**`、`.env*`）；文本后缀补 `.conf`；其余四个子项范围与判定不变。`agents/builder.md` 要求只复制 Dockerfile `COPY` 实际需要的子目录，并在自查清单核对。
- **验证**：`tests/gates/test_hygiene_scope.py` 6 个用例，修复前 5 个失败；其中 `test_hygiene_build_paths_still_scans_pipeline_files` 逐个验证 12 个流水线产出位置仍会被判失败。

## 3. compose 项目名双前缀与 guard 校验（`c287730`）

- **根因**：`docker_project_name("cf-", "cf-94-…")` 无条件拼接前缀；guard 只校验"包含 task_id"，Builder 写成 `cf-94-sable--base--s60694898` 也能通过，与门禁 / 清理的项目名分叉。
- **修改**：`docker_project_name` 在 task_id 已以该前缀开头时不再添加（不同前缀仍添加，仍是唯一实现）；`write_worker_config` 新增 `compose_project`（与提示词开头的项目名同源）；runner `GuardOptions.composeProject`——给出时 builder / validator / hardener 的 `-p` / `--project-name` / `COMPOSE_PROJECT_NAME=` 必须与之完全相等（去引号后比较），拦截信息给出期望值；未给出时保持原宽松校验（`scripts/smoke.ts`）。提示词里"-p `<prefix><task_id>`"的笼统说法改为引用本轮提示给出的项目名。
- **验证**：`tests/gates/test_common.py`、`tests/orchestrator/test_{config,dind,script_executor,pi_runner}.py` 的期望值改为无双前缀（修复前 7 个失败），新增 `test_worker_config_compose_project_matches_prompt_and_gates` 三处同源；runner 新增"composeProject 严格模式"用例（修复前失败）；`prompt_commands.test.ts` 按新规则计算项目名并以严格模式逐条过 guard。
- **说明**：`ARCHITECTURE.md` §10 仍写着"之后如 `cf-cf-89-quill--base--s20260101`"与"guard 只校验项目名包含 task_id"，该文件不在本次可修改范围，需要另行同步。

## 4. 结果 XML 中文状态词与协议格式错误计数（`456a920`）

- **根因**：`<status>` 只认英文字面值，"暂停"被判 error 并计入 `max_retries`；Analyzer 的格式错误甚至会直接把 CVE 判成 `unsuitable`。
- **修改**：`runner/result_xml.ts` 新增 `normalizeStatus()`（暂停 / 继续 / 错误及等待、已完成、失败、paused 等同义写法，大小写与首尾标点不敏感，允许 `status:` 前缀）；`ParsedResult` 新增 `statusRaw` / `statusNormalized` / `protocolError`；settled 消息新增 `status_source` 与 `protocol_error`。编排器：`Settled.protocol_error`、`TaskStateData.protocol_errors`（持久化到 state.json）、配置扩展键 `orchestrator.max_protocol_errors`（缺省 2）；`_agent_stage`、Stage 7 Judger 循环、pause 路由的 `_deliver_feedback` 遇到协议格式错误只发 `protocol_retry_prompt`（要求重发结果块、不重做工作），不调用 `_count_retry`，超过上限才 `failed(stage, "<agent> protocol error: …")`。
- **验证**：runner 新增 3 个用例（修复前"暂停"被判 error）；`tests/orchestrator` 新增 7 个用例，修复前全部失败（格式错误计入 retries、3 次格式错误耗尽重试、Analyzer → unsuitable、Judger 计入重试、创建者格式错误算"未能修复"等）。

## 5. usage.<agent>.duration_sec（`72881d7`）

- **根因**：`Usage.add` 只认 usage 字典里的 `duration_sec`，编排器传的是 runner 的 token 用量，每轮 prompt 的墙钟耗时从未写入。
- **修改**：`TaskStateData.add_usage(..., duration_sec=)` 累加到该 agent 的 `Usage.duration_sec`；`_prompt` 在每轮 settled 后传入 `settled.duration_sec`（没有 token 数据的轮次，如超时 / 崩溃，也计入）。
- **验证**：2 个新用例（修复前失败）：单元级累加与持久化往返、FakeWorker 延迟反映到 state.json。

## 6. guard 误报（`b4148f5`）

- **根因**：规则 3' 对所有命令的绝对路径参数一视同仁；规则 5 无法解析变量项目名。
- **修改**：`LISTING_COMMANDS`（df、du、ls、ll、tree、stat、file、lsblk、findmnt）的绝对路径参数不套用规则 3'（`..` 逃逸、重定向目标、会话目录规则照常，`ls ..` / `ls .factory/agents` 仍拦截）；`for <var> in <词表>` 在同一条命令里出现 `http://` / `https://` 时词表视为 URL 路径（没有 URL 时仍按普通参数检查，`for f in /etc/passwd …` 仍拦截；词表始终受规则 1 约束）；规则 5 记录同一条命令里更早的 `P=x` / `export P=x` / 前缀赋值，`-p "$P"` 据此解析后再严格比对，查不到或不相等仍拦截。
- **验证**：`runner/test/guard_bash_paths.test.ts` 新增 3 组用例（放行 16 条、拦截 10 条），修复前 3 组全部失败；既有拦截用例全部通过。
- **说明**：`-p "$P"` 此前是被规则 5（不是规则 3）拦截的；严格比对下无法解析的变量仍必须拦截，这里做的是"能从同一条命令的赋值解析出来就放行"。

## 7. 成本纪律提示词（`3523d69`）

- **修改**：`agents/analyzer.md` 新增"成本纪律"（5 份文档先写骨架再逐节 `edit`；`grep -n` 定位后只读需要的行段，同一文件不 `cat` 两遍；研究文档写 `文件:行号` / 函数名 / 字段，每处源码引用不超过 15 行，修复 diff 只引用；检索有节制；sanity check 脚本不复制进文档）；`agents/generator.md` 新增"成本纪律"（先复制骨架替换占位符再逐个完善；模板 / 研究文档 / 源码只读需要的行段；修改用 `edit` 定点替换而不是 heredoc 整段重写；单测用简短构造输入）。
- **验证**：只改提示词；runner 的"提示词命令逐条过 guard"测试仍通过；新增 `runner/test/prompt_cost_discipline.test.ts` 锁定两节内容（修复前失败）。

## 文档同步（`6f08095`）

`docs/ORCHESTRATOR.md`（重试与协议格式错误分开计数、`protocol_errors`、`duration_sec`、compose 项目名规则与 `compose_project`、settled 新字段、配置表新键）、`docs/GATES.md`（check_design / check_instruction_lint / check_hygiene / check_zero_leak 的检查项、`vuln_params` 匹配规则、项目名规则）、`docs/RUNNER.md`（settled 字段、状态词映射、`compose_project`、guard 规则 3' / 5 的更新）、`agents/README.md`（输出契约补充、新增"零泄露与盲建的硬约束"）。

## 待指示

- `ARCHITECTURE.md` §10 / §9.3 关于 `cf-cf-` 与 guard 宽松校验的描述已过时，不在本次范围，需要另行同步。
- 无参数的 `ruff check` 仍有 30 个既有问题（与 main 相同），其中 1 个在 `templates/harbor_task/tests/check.py`（范围外），其余在 `gates/`、`tests/` 内，可用 `ruff check --fix` 处理 27 个，但它们不是流水线缺陷，本次未动。
