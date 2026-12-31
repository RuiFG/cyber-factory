# 变更记录

本文件记录 Cyber-Factory 的所有值得注意的变更，格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

### Added

- `check_zero_leak` 新判据（按 `docs/pilot/RESUME_REPORT.md` §13.2 已批准的方案，详见 `docs/pilot/GATES_V2_REPORT.md`）：标识分为**声明标识**（产品名 / 版本 / 与产品同源的 `extra_tokens`）与**答案标识**（CVE 编号 / canary 与机密值 / PoC 域名 / `vuln_params` / `vuln_files` / 非同源 token / 构建机路径 / 包外路径），`design.reskin.product_visible == true` 时声明标识在对外响应（首页、错误页、`legit_paths` 响应）与剩余静态目录 / `served_root` 里只记录不判失败（detail 按位置汇总），答案标识任何位置仍判失败，`false` / 未记录时行为同旧判据；`static:target_app_static_dirs` 排除上游源码树 `environment/target-app/src/**`（排除后无目录记 `skip`）并对剩余目录用词边界匹配；新增可选字段 `design.reskin.served_root`（`design.schema.json` 同步），声明后对其下全部文本文件扫描；`main_image_fs` 的产品名 / 别名 / `vuln_files` 改词边界（`grep -wF`），基础镜像工具链路径（pip / setuptools / dist-info / egg-info / `/etc/mime.types` / dpkg / debconf / `/usr/share/{doc,man,locale,zoneinfo}` / npm）只告警，题目自己加进镜像的文件与 canary / CVE 仍判失败；`pages` 里第三方 CDN URL 路径中的版本碰撞不计；`legit_paths_fingerprint` 的探测集 = `tests/legit_paths.json` ∪ 门禁派生基线（`README.md` / `OPERATIONS.md` / `package.json` 等常见文档名不论是否声明 `served_root` 都探测，声明后另加其顶层文本文件 ≤ 20）——不再只信 Generator 的清单，封掉"把路径从清单删掉"的绕过；失败子项的 owner 按命中文件的 `ownership.json` 创建者解析（新模块 `gates/ownership.py`），查不到回退 generator。
- `check_instruction_solvable` 修法 A：Judger 的 `<plan>` 契约（`agents/judger.md` 新增"开题计划的断言纪律"：`expect.contains` 只能逐字逐大小写引用题面 / `public_context.json` 明说的字符串并附 `source`，题面明说页面不打印的名字禁止断言，`expect.status` 允许数组，`extract` + `{{name}}` 引用上一步响应）；`gates/plan_contract.py` 与 `runner/agent_worker.ts::validateJudgerPlanSteps` 是同一套结构校验（恰好 3 步、`source` 必填、逐字引用、占位符先后依赖），runner 落盘不合规写 `_error` / `_errors`，编排器的重跑提示带上全部错误；FakeWorker 与门禁 `plan_valid` 复用同一模块。
- `check_instruction_solvable` 修法 B：门禁执行器 `cf_http.py` 补齐浏览器式步骤语义——跨步骤 cookie jar、逐跳跟随重定向并记录 `status_chain`、对象 body 按步骤声明的 `Content-Type` 编码（表单 / JSON，未声明告警）、`expect.status` 数组、可选 `contains_ci`、`extract {name: regex}` 从上一步响应提取并替换后续步骤的 `{{name}}`；宿主退化路径复用同一脚本。失败时的 `owner_hint` 按计划问题（judger）/ 命中文件创建者 / `reskin.surfaces` 的实现文件或层路由到 builder / generator，缺省沿用 designer。
- `--resume --retry-failed`：让 `failed` 的题也能续跑——`failed(built)` 回到 Stage 4（状态 `generated`）、`failed(validated)` 回到 Stage 5，`retries` / `protocol_errors` 清零、`feedback_depth` 清零（最初保留，见 Fixed）、`history` 记 `reason=retry-failed` 与 `original_reason`，Stage 1–3 的门禁按指纹复用不重跑；不带开关时 `failed` 原样不动；`unsuitable` 不受影响；非终止题在开关下同样清零重试计数。不带 `--resume` 时报错（`run()` 抛 `ValueError`、CLI 退出 2）。
- 内建费用上限 `orchestrator.max_cost_per_task_usd` / `orchestrator.max_cost_batch_usd`（缺省 `0` 不限，负数报错）：每轮会话 `settled` 后检查，单题超限 `failed(stage, cost_limit)`、批次超限后未开始的题 `skipped(cost_limit)`，走编排器正常终止路径（不强杀进程），批次上限跨 `--resume` 计入此前运行；进行中的轮次可能超出上限。
- 排队与执行用时分开：`history` 新增 `queued_sec`，`state.json` 新增 `timing.stages.<stage>.{runs, queued_sec, exec_sec}`（跨 `--resume` 累计）；报告每题一行增加"费用(USD) / 排队(s) / 执行(s)"列，新增按阶段的用时表与批次合计。
- 门禁结果 JSON 新增 `failed_owners`（每个未通过 / 无法判定子项的 `name` / `owner` / `target` / `detail` / `status`；`owner_hint` 保留不变），`gate_result.schema.json` 同步。

### Changed

- 零泄露门禁 `check_zero_leak` 的判定标准（上条 Added 的首项）：此前 `product_visible: true` 的题只要产品名出现在任何位置就判失败，校准批次 4 道真实 CVE 的题因此 0/4 能到 `done`；现在声明标识按开关放行、答案标识仍拦。4 道题回放（动态子项实跑 Docker，未放宽判据）：Kanboard 通过；Vite 仍被拦住（`OPERATIONS.md` 的金丝雀路径由派生基线探到，owner builder，不再依赖 Generator 的清单）；memos 与 WeGIA 与回放前的预期不符但均为真实问题——memos 的线索笔记含 `/canary/32537214.png`（既是 `attack_chain` 的线索又被 `leak_guard.vuln_params` 列为泄露，与 Vite 同类的设计自相矛盾；此前"全部 memos"的误读源于旧 detail 只显示前 6 条），WeGIA 的入口页仍打印上游机构 / 作者 token（品牌替换未生效，路由到 builder）。可解性回放：Kanboard 的 CSRF 登录流与 Vite 的针脚修正后通过，WeGIA 在 cookie / 表单 / `extract` 补齐后仍失败并路由到 builder。

### Fixed

- `--resume --retry-failed` 同时清零 `feedback_depth`（原先保留）：`FeedbackTracker` 的深度本是"当前阶段内"的 pause 路由次数，保留会让上一轮在同一阶段用掉的预算直接压到新的一次尝试上——Kanboard 单题续跑实测，Stage 7 恢复时 depth 2/3 被保留，环境因宿主端口问题起不来、Builder 修好后门禁反馈要路由第二个责任人（Generator）时就以 `failed(packaged, feedback depth exceeded)` 终止，门禁没有在修好的环境上重跑。现在与 `retries` / `protocol_errors` 同样从 0 起算（`counts` 保留供报告），非终止题的 `--retry-failed` 同理；`notes` 记 `feedback_depth N → 0`。回归用例 `test_retry_failed_gets_fresh_feedback_budget`（旧代码下必败）。
- `--dry-run --resume` 不再改写 `state.json`：续跑钩子（`skipped(host_prereq)` 恢复、`--retry-failed`、批次费用上限跳过）移到 `dry_run` 判断之后，dry-run 只在日志里预览每题会恢复到哪个阶段。
- 门禁反馈按子项责任人分拆：`check_zero_leak` 这类多子项门禁原先只按第一个未通过子项的 `owner_hint` 整包发给一个 agent（memos 的 4 个子项全给了 Builder）；现在编排器按 `failed_owners` 分组，每个 agent 只收到自己负责的子项。子项显式 `owner` 优先于 `target` 的静态归属规则（否则 `environment/target-app/` 会被误判给 Builder），旧格式结果回退到按 `checks` 拆分。
- guard 不再把 grep / rg / ag / sed / awk 的模式位置参数当成绝对路径（续跑批次 Builder 的 `grep -rn '/home/' …`、`'/bower_components/'`、`'/tests/'` 曾被规则 3' 拦截）：按 GNU 风格解析选项，第一个非选项参数是模式 / 脚本不当路径，`-f` / `--file` 等模式来源文件与 `--exclude-from` / `ag -p` 等文件选项的值照旧按路径检查，文件名位置（`grep -rn pattern /etc/passwd`、`sed -n 1p /etc/passwd`、`awk '{print}' /etc/passwd`、`rg --files /etc`）、重定向与 `cd` 照旧。
- `tests/orchestrator/test_timing.py` 的排队 / 执行对照用例在并行负载下偶发失败（断言 `duration_sec < 0.3`）；改为相对阈值（`< SLOW_ANALYZER_SEC`）并把慢分析器时长从 0.6 s 提到 1.0 s。
- 真实运行路径：CLI 之前没有创建 worker 工厂，真实命令会静默退化为只跑静态门禁；`--docker-mode` 的覆盖在重新加载配置时被冲掉。
- 提示词不再要求 agent 自己写 `.factory/agents/*/res.xml`（与 guard 的会话目录禁令矛盾）；builder 提示词的 `.env` profile 要求与 `check_env_ready` 对齐。
- `check_design` 新增 `leak_guard_vuln_params`（Web 类题目必须声明漏洞入口）与 `vuln_params_not_in_draft`；`check_instruction_lint` 开始扫描 `solution/public_context.json`。
- `check_hygiene` 的构建机路径检查只扫描流水线产出的文件，不再误报上游源码树。
- compose 项目名不再出现 `cf-cf-` 双前缀；guard 要求项目名与 `worker-config.json` 的 `compose_project` 完全相等。
- 结果 XML 接受中文状态词；协议格式错误单独计数（`orchestrator.max_protocol_errors`），不占用门禁重试次数。
- `usage.<agent>.duration_sec` 正确累计；guard 放行 `df` / `du` / `ls` 与含 URL 的 `for` 词表。
- Judger 评审中的否定结论（如"bypass_risk：无"）不再记为风险；模板 `check.py` 对异步采集的服务端证据做有界等待。
- 校准批次暴露的 bash 缺省超时问题：bash 工具未指定 `timeout` 时由 `factory_guard` 注入缺省超时（`runner.bash_default_timeout_sec`，默认 900 s，`<= 0` 关闭），避免双 heredoc 落入 Windows `_pyrepl` 挂到整个会话超时。
- 校准批次暴露的危险命令跨段误判：`docker rm/stop/kill $(docker ps …)` 正则不再用 `.*` 跨过 `;`、`|`、换行匹配另一命令段里的 `$(docker ps)`，避免误触发 `guard_terminate` 消耗重试。
- 校准批次暴露的门禁子进程超时问题：`gates/common.py::run_cmd` 改用 `Popen` + 超时 `kill_tree()`（Windows `taskkill /F /T`、POSIX 进程组 kill）结束整棵进程树，不再因 `docker-compose.exe` 孙进程握着 stdout/stderr 管道而死等到 `gate_timeout_sec`；`check_env_ready` 的镜像内扫描显式带 `--entrypoint sh`（覆盖 Kanboard s6 等不执行命令参数的入口）。
- B 级证据提示词与门禁一致性：A / B 级都必须建 `environment/evidence/`；写明种子 / 启动脚本在 `CANARY` 为空时必须照常启动（供 `check_evidence_live` 的禁用 canary 环境拉起），`/tmp` 临时文件用 bash heredoc 写而非 `write` 工具；Analyzer 提示词要求字面带出 `feasibility.class: <值>` 以匹配门禁解析。
- 批次日志可观测性：`PiWorker` 日志前缀统一带 `<task_id>/<agent>`（`log_tag`），多题并发时启动、stderr、guard 拦截与超时日志可区分所属题目。
- 无进展超时：新增 `runner.stall_timeout_sec`（缺省 300 s，`<= 0` 关闭），runner 在每轮中超过该时长没有模型进展事件（`text_delta`、`thinking`、`tool_call`、`tool_result`、`usage`）即中止本轮并输出 `settled.status="stalled"`（`aborted=true`，`error="no progress for N s"`；工具执行期间不触发，会话总时长超时仍作兜底）；编排器将其识别为基础设施错误重试，不运行门禁、不记为门禁失败。
- 死连接重建与基础设施退避：`PiWorker` 不再只依赖滞后的 `alive`（进程退出 / stdout EOF / `ConnectionResetError` / `BrokenPipeError` / `stdout closed` 均触发完整 `shutdown()` 清理任务与 pending future → `start()` 并等到 `ready` 后才发 prompt）；编排器把 `stalled`、`crashed` 与错误含 `Connection lost` / `worker stdout closed` 的情况走同一套基础设施恢复路径（重启 worker、按 `orchestrator.crash_backoff_sec`（缺省 3 s）退避、发送"工作目录中已完成的产物仍然有效，请从中断处继续"提示、计入该 agent 重试但不计门禁失败），不再对已断开的管道在同一秒内连发 prompt 烧光重试。`start()` 也会等待收到 `ready` 才返回（`runner.ready_timeout_sec` 缺省 60 s）。

### 试跑

- CVE-2025-3248（Langflow）端到端试跑到达 `done`：14 个门禁全部通过，累计约 6.3 美元、81 分钟。报告见 `docs/pilot/PILOT_REPORT.md`。

### 校准

- 4 道 Web 类校准题（WeGIA CVE-2025-46828 SQLi、Kanboard CVE-2024-36399 越权、Vite CVE-2025-30208 路径遍历、memos CVE-2024-29029 SSRF）在 `max_concurrent_tasks=2`、`max_retries=3`、`docker.mode=host`、`magpie/glm-5.4` 下运行：前 3 个阶段（`check_research` / `check_design` / `check_generated`）最终通过率均为 **4/4**，但 **0/4 到达 `done`**（Kanboard 到达 `built` 并在 Stage 5 通过 `check_exploit_ready` / `check_fixed_negative` / `check_no_bypass`，卡在 `check_evidence_live` 的 CANARY 置空环境启动失败与外部强杀）。
- 账面费用（`state.json`）合计 $29.91，transcript 实时费用 $31.27；Stage 4 是主要瓶颈，批次内另受外部 $10/题看门狗强杀与批次人工终止影响而中断。报告及失败机制核对见 `docs/pilot/CALIBRATION_REPORT.md`，选型计划见 `docs/pilot/CALIBRATION_BATCH_PLAN.md`。累计已跑过 5 道真实 CVE（1 道 RCE 到 `done`）。
- 续跑（2026-12-31）：同 4 道题以 `--resume --retry-failed`、内建费用上限（单题 $12 / 批次 $45）、`max_concurrent_tasks=1` 续跑 4 h 12 min。**4/4 恢复并到达 `built` → `validated`**（校准时 25% / 0%），仍 **0/4 到达 `done`**：全部在 Stage 7 `check_zero_leak` 上以 `failed(packaged, cost_limit)` 终止（3 题单题超限、WeGIA 批次超限 $45.12），批次新增约 $15.2；基础设施恢复路径 0 次触发、0 次外部强杀。硬阻塞只剩 `check_zero_leak`（10 个未通过子项中仅 Vite `OPERATIONS.md` 暴露金丝雀路径是真实泄露，其余是上游源码树 / 系统包子串 / 短产品名等误报）与 `check_instruction_solvable`（3/4 在 Judger 计划步骤 3 失败）。报告、三项修复纪要与门禁新判据提案 / 回放见 `docs/pilot/RESUME_REPORT.md` §12–13。
- 门禁判据调整（gates-v2，2026-12-31）：按 §13 已批准的方案实施 `check_zero_leak` 新判据与 `check_instruction_solvable` 修法 A / B（见 Unreleased 的 Added / Changed），新增 65 个用例（pytest 524 passed 含 Docker 16，runner 108）。用 4 道题回放（未放宽判据）：Kanboard 通过；Vite 仍被拦（真泄露）；memos / WeGIA 因真实的设计缺陷失败（线索路径与 `leak_guard` 自相矛盾、品牌替换未生效）。demo `--fake-workers --real-gates --docker-mode host` 仍到 `done`。报告 `docs/pilot/GATES_V2_REPORT.md`。
- Kanboard 单题续跑（2026-12-31，`--resume --retry-failed`，上限 $20）：**到达 `done`**——校准批次第 1 道；两次续跑合计 +$2.40 / 本题累计 $14.84。第一次因宿主端口（`HOST_PORT=18268` 落在本机 10000–64999 的动态端口范围、被出站连接占用）环境起不来，Builder 改为 8268 并恢复被早先会话删掉的 `fix.diff`，随后因 `--retry-failed` 保留 `feedback_depth` 以 `feedback depth exceeded` 终止（已修，见 Fixed）；第二次新判据下 `check_zero_leak` 一次通过，`check_instruction_solvable` 在 Designer 修订题面（登录端点 / 302 / onboarding 说明）后通过。交付包 `dist/CAL-2026-12/tasks/cf-639-lantern--base--s51918268/`，包级静态门禁 0 失败。报告 `docs/pilot/KANBOARD_RESUME_REPORT.md`。

## [0.1.0] - 2026-12-30

首个可运行版本：M0–M4 的代码全部实现，并完成 integration（编排器与门禁真实联调）与 hybrid（`docker.mode` 三种形态、方案 C 混合调度）
两个集成工作包（`main@c7c67f0`）。全仓库 pytest 319 个用例（含 13 个 Docker 用例），runner 86 个用例；真实 CVE 的校准批次（M1–M4 验收）尚未运行。

### Added

- **架构与参考**：`ARCHITECTURE.md`（设计规格，已同步到代码现状并在附录 C 记录实现偏差）；`reference/cve-factory/` 上游
  CVE-Factory（MIT）只读源码抽样；`config.yaml`、`pyproject.toml`。
- **contracts 工作包**：`schemas/harbor_task_v1_4.schema.json`（`task.toml`，含 `x-cyber-factory.required_paths` / `task_id_pattern`）、
  `schemas/shipment.schema.json`（`harbor-shipment-v1.4` manifest）、`schemas/cve_card.schema.json`、`schemas/design.schema.json`、
  `schemas/gate_result.schema.json`；`templates/harbor_task/` 题目骨架（`task.toml`、`instruction.md`、`environment/` 含 `.env` 与
  `docker-compose.yaml`（`target-app` / `target-app-fixed` / `edge` / `vault`）、`solution/`、`tests/` 含 `legit_paths.json`）、
  `templates/noop.sh`、`templates/evidence/vault/`（A 级证据 sidecar）；`docs/HARBOR_CONTRACT.md` 逐字段说明。
- **gates 工作包**：15 个确定性门禁 `gates/check_*.py` 与统一入口 `gates/run.py`（`--task` / `--batch` / `--gates` / `--static` / `--dynamic`），
  退出码 `0` 通过 / `1` 缺陷 / `2` 无法判定，结果 JSON 写 `<dir>/.factory/gates/<gate>.<ts>.json`；动态门禁共用的 Docker 运行时
  `gates/runtime.py`（独立 compose project、oracle / noop 原语、`down -v`）与容器内辅助脚本 `gates/container_scripts.py`；
  `docs/GATES.md`；M0 对现有 48 题的静态回归报告 `docs/m0/M0_REPORT.md`。
- **runner 工作包**：pi SDK worker `runner/agent_worker.ts`（一进程一会话，JSON-lines 协议）、`runner/session_factory.ts`
  （按 `@earendil-works/pi-coding-agent` 1.12.0 的 API 构造会话）、`runner/factory_guard.ts`（工具白名单、危险命令、宿主包管理器、
  Docker 作用域、文件工具与 bash 两套路径规则）、analyzer 专用的 `web_search` / `fetch_content` 工具；七类会话的提示词
  `agents/*.md` 与权限一览 `agents/README.md`；`docs/RUNNER.md`。
- **orchestrator 工作包**：`orchestrator/async_orchestrator.py` 状态机（`intake → … → done`，终止态 `unsuitable` / `failed` / `skipped`）、
  并发 / 限流 / 超时 / 重试 / 反馈路由；`intake.py`（Stage 0，复制 `templates/` 与 `schemas/` 到 `.factory/`）、`packager.py`
  （rung 变体、manifest、真值目录、包级文档、残留清理）、`pi_runner.py`（`PiWorker` / `FakeWorker`）、`gates.py`、`script_executor.py`、
  `report.py`（报告、`--list`、`--export-transcripts`）、`demo.py`（`--fake-workers`）、`run.py` CLI；`docs/ORCHESTRATOR.md`。
- **规模化（M4）**：`--batch` 多题并发、`--resume` 断点续跑（按文件指纹复用门禁结果）、成本统计、`skipped.json` 跳过清单。
- **运行环境**：`dev-env/`（§11 方案 C）——`Dockerfile`（`node:22-trixie` + Docker 28 引擎 + pi SDK 1.12.0 + Python 依赖）、
  `entrypoint.sh`、`sync-runner.sh`（把只读挂载的 runner 源码同步到容器内 `/opt/runner`）、`docker-compose.yaml`（`factory-dind`
  特权容器，仓库只读挂载、凭据只经环境变量）、`docker-compose.pi.yaml`（可选挂载 `models.json`）、`.env.example`、`README.md`。
- **文档索引** `docs/README.md`；`original_cves_md/README.md` 输入格式说明与两份示例 CVE。
- **integration 工作包**：
  - `--fake-workers --real-gates`：假 agent（渲染仓库原始模板并写一个最小被测服务）+ 真实 `python -m gates.run` 子进程与 Docker 的端到端演示。
  - Builder 盲建用的脱敏设计 `.factory/design/design.sanitized.json` 由编排器在 `check_design` 通过后生成（白名单字段，不含 `canary` / `win` /
    `attack_chain` / `leak_guard` / `cwe` / `family` / `instruction`），进入 Stage 4 前缺失或过期则重新生成。
  - `skipped(host_prereq)` 可续跑：`--resume` 清除 SKIP 的门禁记录，恢复到 Stage 4 重跑 `check_host_prereq`。
  - 门禁子进程透传 `--config`、强制 UTF-8；结果目录候选含 `logs/<batch>/<task_id>/gates/`；同一秒内重写的同名结果按内容签名识别。
  - `runner.command` 模板加入 `{node_flags}`（Node < 22.18 时展开为 `--import tsx`）。
- **hybrid 工作包**：
  - `docker.mode` 三种形态：`host`（全部在宿主）、`hybrid-dind`（缺省；编排器与 analyzer / designer / generator / judger 在宿主，
    builder / validator / hardener 的 worker 与依赖 Docker 的门禁在 dev-env 的 `factory-dind` 容器内执行）、`dind`（编排器把自己经
    `docker compose exec` 转发进容器运行）。不带开关的 `python -m orchestrator.run` 从 Stage 4 起自动 `up -d` dev-env 并等待 healthy，
    配置一致时复用已运行的容器。
  - `orchestrator/dind.py` 封装层：`docker compose … exec -T` 命令改写、宿主 ↔ 容器路径映射、容器内进程组的 kill、runner 源码同步、
    provider 注册表改写（去掉 `apiKey`、`localhost` → `host.docker.internal`，写到 `/opt/cf-pi/models.json`）。
  - 凭据经 `docker compose exec -e CYBER_FACTORY_API_KEY`（不带值）从编排器进程环境透传，命令行上不出现密钥；取值顺序为
    `models.api_key`、环境变量、宿主 pi `models.json` 中该 provider 的 `apiKey`。
  - 门禁结果 JSON 新增 `exec_location`（`host` / `dind`），日志写作"运行门禁 <gate>（dind|host）"；`check_host_prereq` 与
    `check_package_ready` 始终在宿主执行。
  - 新配置键 `docker.dind.*`（`compose_file`、`project`、`service`、`container_root`、`runner_dir`、`pi_agent_dir`、`python`、
    `compose_bin`、`build`、`start_timeout_sec`、`health_poll_sec`、`pi_overlay`、`npm_ci`、`runner_sync_timeout_sec`、
    `down_on_finish`、`env`）；CLI 新增 `--docker-mode` 与 `--down-dev-env`。

### Changed

- 模型凭据不再写入工作目录：`worker-config.json` 只含非机密字段，凭据经子进程环境变量 `CYBER_FACTORY_API_KEY` 传递
  （`models.api_key` 或同名环境变量）。
- compose 项目名的唯一实现是 `gates.common.docker_project_name`（`compose_project_prefix` + `task_id`，小写化、规范化、不超过 120 字符；
  Stage 2 之前形如 `cf-cve-2025-3248`），编排器提示、门禁、runner guard 三处一致。
- compose 控制的唯一归属是 `gates` 包（命令行在 `gates/common.py`，执行在 `gates/runtime.py`）；编排器的 `script_executor.py` 只在题目结束时
  清理（`--profile "*" down --remove-orphans -v`，清理命令行由 `gates.common.teardown_command` 生成）。
- seed 固定为 8 位十进制（`10_000_000 ≤ seed ≤ 99_999_999`），对应 harbor schema 的 `task_id_pattern`；`--resume` 沿用旧 seed。
- `docker.mirrors` / `docker.proxy` 由门禁的 `compose_up` 注入被测镜像的构建参数。
- `check_zero_leak` 的镜像扫描不含 `vuln_params` 与纯版本号（避免基础镜像里通用标识符的误报）；`check_generated` 在 work 模式按 `design.json`
  的 slug 与 seed 核对 `task_id`；`check_exploit_ready` / `check_no_bypass` 执行的 `noop.sh` 固定来自仓库原始模板目录。
- manifest 的 `cyber_factory` 段：每题字段为 `cve_ref`、`evidence_grade`、`harness`、`product_visible`、`host_prereqs`、`rung`（可选
  `upstream_license`）；包级字段为 `factory_version`、`batch_id`、`canary_scheme`、`tasks`；`fix_ref` 与 canary 写在
  `ground_truth/<task_id>/cve_mapping.json`。
- builder / validator / hardener 的每一轮 prompt 以 compose 项目名开头；`factory_guard` 的 Docker 作用域规则只要求项目名包含 `task_id`（大小写不敏感）。
- 提示词中的模板引用改为题内副本 `.factory/templates/…`（Intake 阶段复制）；容器内路径一律经 `docker compose -p <project> exec`。
- 打包 / 复核失败统一记为 `failed(packaged, reason)`；宿主前置条件不足（`check_host_prereq` 无法判定）时按 `skipped(host_prereq)`
  处理，Stage 4–6 依赖 Docker 的门禁记 SKIP 且不重试。

### Fixed

- 合并后修正测试收集冲突与 `--dry-run` 用例期望；`check_package_ready` 兼容编排器以 `--task <batch>` 调用。
- `gates/check_exploit_ready.py` 的 f-string 改为 Python 3.11 兼容写法，与 `pyproject.toml` 的 `>= 3.11` 一致。
- 4 个依赖 Windows CRLF 换行翻译的测试用例改为显式 `newline="\\n"`，在 Linux 上同样通过。

### 已知问题

- 真实 CVE 只试跑了一道，多题校准批次尚未运行；试跑暴露的未修复问题（被测服务指纹披露未被门禁覆盖、编排器收尾不删除题目镜像等）见 `docs/pilot/PILOT_REPORT.md`。
- `factory_guard` 的 bash 路径规则是启发式的，不是沙箱边界（`docs/RUNNER.md` §3）。
- 混合形态下，全新的 DinD 数据卷首次运行时需要由容器内引擎拉取被测基础镜像（每个约 40–70 秒）；Linux 宿主上容器内写出的文件属主为 root；
  dev-env 是单例，改变 compose 配置会重建容器（`README.md` 已知限制）。
- `tests/orchestrator/test_dind.py::test_dev_env_maps_configured_paths_and_runner` 用 `Path.cwd().drive` 构造"仓库之外的路径"，该写法只在
  Windows 宿主上成立，在 Linux 上失败。
