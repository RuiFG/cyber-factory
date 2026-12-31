# Cyber-Factory 编排器（`orchestrator/`）

本文说明编排器各模块、状态机、CLI、配置项，以及如何用 `FakeWorker` 在本地走完整条流水线。
架构依据见仓库根 [`ARCHITECTURE.md`](../ARCHITECTURE.md)（§6.3 状态、§7 阶段、§9 worker 协议、§10 编排器、§12 配置、§14 M4）。

## 1. 模块一览

| 文件 | 职责 | 来源 |
|---|---|---|
| `config.py` | 读取仓库根 `config.yaml`（contracts 提供，与 §12 一致）并与缺省值深合并；`paths.*` 相对路径相对**仓库根**解析；`--config` 可指定其它文件 | 新写 |
| `models.py` | `TaskState` 状态枚举、`AgentType`（7 类）、`StageDef` / 阶段→门禁映射、`TaskStateData`（`state.json`）、`GateOutcome` / `GateRecord`、`Settled` / `Usage` | 扩展自上游 `models.py`（MIT） |
| `intake.py` | Stage 0：`CVE-*.md` → `work/<CVE-ID>/.factory/cve_card.json`，只做规范化与粗过滤标记（内核 / 硬件 / 客户端），**不终止**；同时把仓库 `templates/`、`schemas/` 复制到 `.factory/templates/`、`.factory/schemas/`（agent 读不到 task-dir 之外的路径；`--resume` 缺失补齐） | 新写 |
| `host_facts.py` | 宿主事实采集（cgroup 版本、CPU 数、内存、`docker info`）与 task.toml `[host]` 前置条件整理，供 SKIP 记录 | 新写 |
| `file_state_manager.py` | `ownership.json`（文件 → 创建者 agent）；每轮 `settled` 后按内容哈希更新新增 / 修改；提供阶段指纹 `snapshot_fingerprint()` | 适配上游（MIT） |
| `feedback_processor.py` | 解析 `<agent>-res.xml`（`xml.etree`，支持 CDATA，兼容 §7 与上游两种格式）；`pause` 路由 `RouteAction`；`FeedbackTracker` 维护 `max_feedback_depth` | 适配上游（MIT） |
| `pi_runner.py` | `Worker` 协议、`PiWorker`（真实子进程）、`FakeWorker` / `FakeWorkerFactory`（测试 / 演示） | 替代上游 `agent_runner.py` |
| `script_executor.py` | 编排器侧的异步宿主命令执行（代理环境、超时）与题目结束后的环境清理；compose 的启动 / profile / 容器内执行 / oracle 与 noop 原语**归 `gates` 包所有**，清理命令行也委托 `gates.common.teardown_command` 生成（`--profile "*" down --remove-orphans -v`），不再维护第二套实现；题目进入终止态后按 compose 项目标签删除本题镜像（命令行同样委托 `gates.common.task_project_names` / `image_list_command` / `image_remove_command`，§6.5）；`docker.mode: hybrid-dind` 时两类清理命令都在 dev-env 容器内执行 | 改造上游（MIT） |
| `dind.py` | 方案 C（混合 DinD，§11）的封装层：`docker compose … exec -T factory-dind <cmd>` 命令改写、宿主 ↔ 容器路径映射、容器生命周期（`up -d` + 等待 healthy、复用已运行实例）、容器内进程组的 kill、runner 源码同步与 provider 注册表、凭据经环境透传、`dind` 形态的自身转发 | 新写 |
| `gates.py` | `GateRunner` 协议、`SubprocessGateRunner`（`python -m gates.run --task <dir> --gates <gate> --config <config.yaml>`，子进程强制 UTF-8，结果目录候选含 `logs/<batch>/<task_id>/gates/`，同一秒内重写的同名结果按内容签名识别）、`FakeGateRunner`、共享约定 4 的时间戳解析 | 新写 |
| `prompts.py` | 各阶段发给会话的第一条用户消息 | 新写 |
| `async_orchestrator.py` | 状态机、并发 / 限流 / 超时、重试、反馈路由、断点续跑、成本统计 | 新写（参考上游并发框架思路） |
| `packager.py` | Stage 7 打包脚本（无 LLM） | 新写 |
| `report.py` | `logs/orchestrator_<ts>.{log,md}`、`--list`、`--export-transcripts` | 新写 |
| `demo.py` | `--fake-workers` 演示脚本（假 agent 渲染仓库原始 `templates/harbor_task/` 并写一个最小被测服务，产物可以通过真实门禁）；`--fake-workers --real-gates` 用真实 `python -m gates.run` 子进程跑门禁 | 新写 |
| `run.py` | CLI | 新写 |

危险命令拦截、工作目录边界与盲建由 `runner/factory_guard.ts` 在 worker 内强制（§9.3），编排器不重复实现（上游 `tool_controller.py` 的职责）。

## 2. 状态机

```
                    ┌──────────── unsuitable(reason)  ← Analyzer 返回 error
                    │
 intake ─► researched ─► designed ─► generated ─► built ─► validated ─[hardened]─► packaged ─► done
 Stage 0    Stage 1      Stage 2      Stage 3     Stage 4    Stage 5    Stage 6      Stage 7
 (脚本)    (Analyzer)   (Designer)   (Generator) (Builder)  (Validator) (Hardener)   (Judger → 检查 → Packager)
            check_       check_       check_      check_host_ check_exploit_ check_    check_instruction_lint
            research     design       generated   prereq,    ready,        rung_     check_instruction_solvable
                                               │    check_env_ check_fixed_  delta     check_zero_leak, check_hygiene
                    │                        │    ready      negative,              → Packager → check_package_ready
                    │                        │               check_no_bypass,
                    └────────────────────────┴────────────── check_evidence_live
                    │
                    └──────────── failed(stage, reason)  ← 重试达 max_retries / 反馈深度超限 / 打包复核失败
```

- **进入下一阶段须通过当前阶段全部适用的必需检查**；`exit_code` `0 / 1 / 2` 分别为 通过 / 失败 / 无法判定，无法判定不算通过，重试计入。
- **Stage 5 门禁先行**：四项门禁全部通过则不启动 Validator；否则启动 Validator 诊断，Validator `continue` 后重跑门禁。
- **Stage 6 可选**：`orchestrator.rungs` 含 `r2/r3/r4`（`l6` 视为 `r4`）且 `design.rungs` 声明了对应档位时才进入；Hardener `error` 或 `check_rung_delta` 重试耗尽 → 该 rung `not_applicable`，BASE 照常交付。
- **Stage 7**：Judger 只读评审（`plan.json` + 评审意见）→ `check_instruction_lint` / `check_instruction_solvable` / `check_zero_leak` / `check_hygiene` → Packager（自动清理 §13 残留）→ `check_package_ready` → `done`。
- **终止态**：`unsuitable(reason)`（仅 Analyzer `error`）、`failed(stage, reason)`（stage 为该阶段的目标状态名，如 `failed(validated, ...)`），人工复核队列即 `state.json` 中 `termination.kind == "failed"` 的题。
- **跳过（§13）**：`skipped(host_prereq)`，与 `unsuitable` / `failed` 并列但**不计入失败**。Stage 4 的 `check_host_prereq` 返回退出码 2（无法判定）时，记录 `skip_reason`、宿主事实（cgroup 版本、CPU 数、内存、`docker info`）与 task.toml `[host]` 的要求及未满足项；Stage 4–6 依赖 Docker 的门禁（`check_env_ready`、`check_exploit_ready`、`check_fixed_negative`、`check_no_bypass`、`check_evidence_live`、`check_rung_delta`）直接记为 SKIP（`attempts=0`，不重试），不启动 Builder / Validator；题目不进入 `dist/`。批次结束后清单写入 `logs/<batch>/skipped.json`（task_id、CVE、skip_reason、宿主事实、所需前置条件、未满足项），报告 md 中单列。另一种跳过原因是 `skipped(cost_limit)`（§3 费用上限：批次费用已超限时，尚未开始的题不启动），同样进 `skipped.json` 与报告，不计入失败。
- **续跑 `skipped(host_prereq)`**：宿主前置条件满足后执行 `--resume`，编排器清除 SKIP 的门禁记录与 `check_host_prereq` 的旧结果，
  状态恢复为跳过前的阶段（history 中最后一次迁移的 `from`，Stage 4 即 `generated`），重新从 Stage 4 开始：先重跑 `check_host_prereq`——
  通过（exit 0）或宿主明确不满足（exit 1，只记录）都继续 Builder；仍无法判定则再次 `skipped(host_prereq)`。续跑后不再 skipped 的题会从
  `skipped.json` 中移除。不带 `--resume` 的运行由 Intake 重置状态，按全新题目处理；`--gates-only` 不会改变 skipped 状态。

`state.json`（`work/<CVE-ID>/.factory/state.json`）主要字段：`task_id`、`state`、`rung`、`retries`、`protocol_errors`（各 agent 的结果块格式错误次数，与 `retries` 分开）、`feedback_depth`、`history`（每条含 `from` / `to` / `gate` / `at`，可选 `note`；`--retry-failed` 的恢复记录另有 `reason: "retry-failed"` 与 `original_reason`）、`stage_fingerprint`、`gate_results`（每条含 `skipped` / `detail`）、`models`（每个会话的 provider/model）、`usage`（每 agent token、费用与累计墙钟耗时 `duration_sec`——每轮 prompt 的耗时累加，含等待 abort 的时间）、`timing`（`queued_sec` 排队等待秒数 + `stages.<目标状态>.{exec_sec, runs, first_started_at, last_ended_at}` 各阶段实际执行用时，二者分开、跨 `--resume` 累计）、`rungs`、`termination`、`skip`（跳过原因、宿主事实、前置条件）。

> 工作目录按 CVE 编号命名（`work/CVE-YYYY-NNNNN/`）：`task_id` 中的 `task_slug` 在 Stage 2 之后才由 Designer 产出，而会话 `cwd` 不能中途搬迁。`task_id` 记录在 `state.json`，并用作交付包目录名。

## 3. 并发、限流、超时、重试

| 机制 | 配置 | 行为 |
|---|---|---|
| 全局并发 | `orchestrator.max_concurrent_tasks` | 同时处理的题数（`asyncio.Semaphore`） |
| 每类 agent 并发 | `agents.limits.<agent>` | 每类会话同时 prompt 的数量（每次 `prompt()` 持有信号量） |
| 运行门禁并发 | `agents.limits.builder + validator` | 需要容器的门禁子进程并发槽位（混合形态下这些子进程是宿主侧的 `docker compose exec` 客户端，门禁本身在 dev-env 容器内运行） |
| 超时 | `agents.timeouts.<agent>` | `PiWorker.prompt` 到时发送 `abort`（runner 中止本轮并输出 `aborted=true` 的 `settled`），等待 `orchestrator.abort_grace_sec`（默认 10 秒）后仍无 `settled` 则 `kill`；记为一次失败 |
| 危险命令 | — | worker 报告 `guard_terminate`（`factory_guard` 规则 4）时本轮作废，记为一次失败并提示 agent 重新继续 |
| 重试 | `orchestrator.max_retries` | 失败（门禁未过 / agent 自己返回的 error / 超时 / `stalled`）计一次；超过上限 → `failed(stage, reason)` |
| 无进展超时 | `runner.stall_timeout_sec`（缺省 300 秒，`<= 0` 关闭） | runner 在每轮 `prompt` 中超过该时长未收到模型进展事件（`text_delta` / `thinking` / `tool_call` / `tool_result` / `usage`）即中止本轮并输出 `settled.status="stalled"`（`aborted=true`，`error="no progress for N s"`；工具执行期间不触发）。编排器识别为可重试基础设施错误：计入该 agent 的 `retries`，**不运行门禁、不计入门禁失败、`protocol_errors` 不变**；反馈消息使用 `stall_retry_prompt`（“上一轮因模型无响应而中断，工作目录中的已完成产物仍然有效，请从中断处继续”）。`agents.timeouts.<agent>` 会话总时长兜底不变。宿主与混合形态（`worker-config.dind.json`）均生效 |
| 基础设施错误恢复（`crashed` / 连接断开） | `orchestrator.crash_backoff_sec`（缺省 3 秒，`<= 0` 关闭） | 覆盖 `settled.status == "crashed"` 或 `settled.error` 含 `Connection lost` / `worker stdout closed` 的情况，并与 `stalled` **共用同一套 `_infra_recovery` 路径**：计入该 agent 的 `retries`（超限判 `failed`，不运行门禁、不记门禁失败、不动 `protocol_errors`），`crashed` 先 `shutdown()` 旧 worker，随后统一退避 `crash_backoff_sec`（`stalled` 也退避，保证相邻两次基础设施错误不同秒连发），再 `start()` 新进程，发送 `crash_retry_prompt`（“上一轮因 worker 进程中断，工作目录中已完成的产物仍然有效，请从中断处继续”）。`_agent_stage`、`_deliver_feedback`（计创建者自身重试）与 Judger 循环一致。`PiWorker` 层另在 `prompt()` 入口检测死进程 / stdout EOF / 断管道并先完整 `shutdown()`（清理 reader/stderr 任务与 pending future）再 `start()`，`start()` 收到 `ready`（`runner.ready_timeout_sec` 上限）后才发送 prompt，stdin 发送遇 `ConnectionResetError` / `BrokenPipeError` 立即返回 `crashed`。混合形态同样生效 |
| 协议格式错误 | `orchestrator.max_protocol_errors`（缺省 2） | 回复结尾没有合规的 `<result>` 块（缺失 / 未闭合 / 状态无法识别 / pause 缺 `target_file` / 缺 `message`）时**不计入** `max_retries`，只发送 `protocol_retry_prompt` 要求重发结果块（不重做工作）；每个 agent 超过上限 → `failed(stage, "<agent> protocol error: …")`。状态词写成"暂停 / 继续 / 错误"等同义词由 runner 映射，不算格式错误。计数写在 `state.json` 的 `protocol_errors` |
| 反馈深度 | `orchestrator.max_feedback_depth` | `pause` 路由次数；超过 → `failed(stage, feedback depth exceeded)` |
| 费用上限 | `orchestrator.max_cost_per_task_usd` / `orchestrator.max_cost_batch_usd`（缺省 `0` = 不限） | 费用取各题 `state.json` 的 `usage` 累计（单题 = 本题各 agent 之和；批次 = 批次内所有题之和，**含此前运行已花的部分**），每轮 `settled` 之后 `usage` 已更新时检查。超限**不启动下一轮**，让该题以正常方式终止：记录 `failed(<阶段>, cost_limit: 本题累计费用 $x ≥ 单题上限 $y)` 或 `… 批次累计费用 $x ≥ 批次上限 $y …`（`reason` 写明累计费用与上限；不计 `retries` / `protocol_errors`，不动门禁记录），随后走 `_run_task_inner` 的既有收尾路径——向 worker 发 `shutdown`（等待 5 秒，否则 kill）、`compose down`、按终止态删除本题镜像。**不以强杀进程实现。** 启动一个题目的阶段之前另查批次上限：已超限则**尚未开始**的题记为 `skipped(cost_limit)`（不启动任何会话，`skip` 记录 `batch_cost` / `limit` / `task_cost`，清单进 `skipped.json`），已开始的题完成当前轮次后按前述方式处理；已 `done` 的题不受影响。反馈轮里创建者的费用超限同样终止整题。报告 md 每题一行含"费用(USD)"，表尾给批次合计 |

发给 builder / validator / hardener 的**每一轮** prompt 都以 `compose 项目名：<project>` 开头，其中 `<project>` = `gates.common.docker_project_name(docker.compose_project_prefix, task_id)`（唯一实现：小写化、非法字符替换为 `-`、首字符为数字时补 `cf-`、≤ 120 字符；task_id 取 `state.json` 当前值：Stage 2 之前为 CVE 编号，如 `cf-cve-2025-3248`，之后为 `cf-89-quill--base--s20260101`——task_id 已以前缀开头时不再重复添加，不会出现 `cf-cf-…`），并提示 `docker compose -p`、`docker run --name <task_id>-*` 的作用域要求——`worker-config.json` 位于 `.factory/agents/` 下，agent 读不到，只能在提示文本中给出。同一个项目名也写进 `worker-config.json` 的 `compose_project`：runner 的 factory_guard 据此要求 builder / validator / hardener 的 `docker compose -p` / `--project-name` / `COMPOSE_PROJECT_NAME=` 与它**完全相等**（`-p "$P"` 按同一条命令里更早的 `P=…` 赋值解析），写成别的名字直接拦截。门禁（`TaskContext.project`）与编排器清理（`ScriptExecutor.compose_down`）使用同一个项目名，因此三者一致。

## 4. 反馈路由

1. worker 每轮结束写 `.factory/agents/<agent>/<agent>-res.xml`：
   `<result><status>continue|pause|error</status><message><![CDATA[...]]></message><target_file>相对路径</target_file><reason><![CDATA[...]]></reason></result>`
   （也兼容上游 `<feedback><file><name/><reason/></file></feedback>`）。
2. `pause` → `FileStateManager.find_owner(target_file)` 按 `ownership.json` 找创建者（查不到时按静态规则兜底：`instruction.md` → designer，`solution/`、`tests/` → generator，`environment/` → builder，`research/` → analyzer）。
3. 向创建者**常驻会话**发送反馈；创建者 `continue` 后向暂停者发送"已修复，请继续"；创建者再次 `pause` 时递归路由，受 `max_feedback_depth` 限制。创建者的回复没有合规 `<result>` 块时，只要求它重发结果块（计入 `protocol_errors`，不计入"未能修复"）。
4. 门禁失败时：结果 JSON 的 `failed_owners`（全部 fail / unknown 子项各自的 `owner` / `target`）+ `ownership.json` 决定去向。一个门禁里未通过的子项可能分属不同 agent（如 `check_zero_leak` 的静态目录子项归 generator、镜像文件系统子项归 builder）：编排器按子项解析负责 agent（**优先用子项自带的 `owner`**——门禁作者显式声明的 agent 名；没有时才把 `target` 路径按 ownership / 静态规则解析，因为静态规则 `environment/` → builder 会把整个 target-app 归给 Builder），每个 agent 只收到自己负责的失败项（消息头注明该门禁共几个子项未通过、其余已反馈给谁），分别路由给创建者（计入反馈深度）；只有一个 owner 时消息与以前完全相同。结果 JSON 没有子项信息（或旧格式）时退回兼容字段 `owner_hint`（首个失败子项的 `target`）。最后把"已修复"与本 agent 负责的失败项一起反馈给本阶段 agent。

   gates-v2 之后子项自带的 `owner` 更多地来自门禁自己的解析（`docs/GATES.md` §10）：`check_zero_leak` 的静态目录 / `served_root` / 合法路径指纹子项按**命中文件的创建者**（`ownership.json` 的 `source_agent`）给 owner——Vite 的 `OPERATIONS.md` 暴露 canary 路径会反馈给写它的 Builder 而不是 Generator；`check_instruction_solvable` 的 `plan_steps_execute` 在步骤路径命中 `design.reskin.surfaces[]` 时按 remedy 的实现文件或实现层路由到 builder / generator（WeGIA 的入口页品牌替换未生效 → builder），计划本身的问题（占位符无值、正则非法、不合约）归 judger，其余沿用 designer + `instruction.md`。编排器的分组逻辑不变：优先用子项的 `owner`，没有时才按 `target` 解析。

## 5. 与其他工作包的接口

| 接口 | 约定 | 编排器侧 |
|---|---|---|
| 门禁入口 | `python -m gates.run --task <dir> --gates <g1,g2> --config <config.yaml>`；退出码 `0/1/2`；结果写 `<dir>/.factory/gates/<gate>.<ts>.json`（时间戳 `YYYYMMDDTHHMMSSZ`；整包检查写 `logs/<batch>/gates/`，package 模式单题写 `logs/<batch>/<task_id>/gates/`） | `SubprocessGateRunner`（带超时；把编排器使用的 `config.yaml` 原样传给子进程；子进程环境强制 UTF-8；结果目录按 `result_dirs_for` 的候选查找；同一秒内重写的同名文件按内容签名识别；子进程崩溃 / 模块缺失按无法判定处理） |
| Worker | `node runner/agent_worker.ts --agent <a> --task-dir <d> --config <json>`（`runner/protocol.ts`、`docs/RUNNER.md`）：入站 `prompt` / `abort` / `shutdown`；出站 `ready` / `log` / `event`（`tool_call`、`tool_result`、`text_delta`、`agent_settled`、`usage`、`guard_block`、`guard_terminate`）/ `settled`（`status`、`res_xml`、`last_text`、`usage`、`turn_usage`、`turn`、`aborted`、`target_file`、`status_source`（`literal` / `synonym`）、`protocol_error`（结果块格式错误说明，仅格式错误时出现）） | `PiWorker`；`--config` 内容为 `{provider, model, thinking, prompts_dir(绝对路径), proxy?, web_search_url?, task_id, compose_project, allowed_outside_paths?, api_key?}`（`compose_project` 与提示词里的项目名同源，guard 严格比对用）；模型凭据不写入工作目录，经子进程环境变量 `CYBER_FACTORY_API_KEY`（取 `models.api_key` 或同名环境变量）传递；Node < 22.18 自动加 `--import tsx`；成本统计优先读 `turn_usage`；`guard_terminate` → 本轮作废并计一次失败 |
| canary | `hmac_sha256(key=utf8(str(seed)), msg=utf8(task_slug))` | `packager.compute_canary`，写入真值 `cve_mapping.json` |
| Rung 变体 | `rungs/<rung_id>/{environment/,reference_exploit.py}`；交付目录 `<task_slug>--<rung>--s<seed>` | `Packager._build_variant` |
| Judger 记录 | `.factory/agents/judger/plan.json`、`review.md` | 由 runner 从 `<plan>` / `<message>` 落盘，编排器**不生成**；`plan.json` 的 `steps` 为空或带 `_error` 时视为需要重跑 Judger（计入重试）。runner（与 FakeWorker）落盘前按 `<plan>` 契约校验（`docs/GATES.md` §10.3：恰好 3 步、`contains` 非空必须带 `source` 且逐字出现在题面 / `public_context.json`、`<...>` 占位符拒绝、`{{name}}` 必须有更早步骤的 `extract`），不合规时 `_error` 取第一条、`_errors` 列全部，重跑提示把这些问题一并带给 Judger；`review.md` 作为质量评审记录，含 `bypass_risk` 时写入 `state.json.notes` |
| 阶段 → 门禁 | 见 `models.STAGES` | Stage 4 先跑 `check_host_prereq`（只记录，结果进 manifest 的 `host_prereqs`：exit 0 → `satisfied: true`，exit 1 → `false`，exit 2 → 省略 `satisfied` 并给 `skip_reason`；`checked_at` 取结果文件名的时间戳）；seed 固定为 8 位十进制（`intake.derive_seed`），以满足 harbor schema 的 `task_id_pattern` |
| Builder 盲建的脱敏设计 | `.factory/design/design.sanitized.json`（`agents/builder.md` 要求 Builder 必读；guard 只放行它、拦截 `design.json` 原件） | **由编排器生成**（唯一生成方）：`check_design` 通过后（`_pass_stage`，Stage 2 → 3）立即从 `design.json` 生成，进入 Stage 4 前若缺失或与 `design.json` 的哈希不一致则重新生成。内容为白名单字段 `task_slug` / `vertical` / `feasibility` / `product`（去掉 `fix_ref`）/ `entry`（含题面公开的低权限账号）/ `evidence`（只留 `grade` / `source`，不给汇点 `path`）/ `rungs` / `reskin` / `persona`；**不包含** `canary`、`win`、`attack_chain`、`leak_guard`、`cwe`、`family`、`instruction`，任何位置出现的 canary 值替换为 `[REDACTED]`；附 `_sanitized_by` / `_omitted` / `_source_sha256`。文件归属 designer，参与阶段指纹 |
| manifest | `schemas/shipment.schema.json` | `Packager.validate_manifest` 写出前用 jsonschema 校验；`tasks[].cyber_factory` 只含 `cve_ref` / `evidence_grade` / `harness` / `product_visible` / `host_prereqs` / `rung`（可选 `upstream_license`），包级 `cyber_factory` 为 `factory_version` / `batch_id` / `canary_scheme` / `tasks` |
| compose profile | 调用一律显式 `--profile vuln` 或 `--profile fixed`（`fixed` 为独立服务 `target-app-fixed`），二者互斥；`--profile vault` 仅 A 级证据且 compose 已声明；`--profile edge` 仅 `target_host == edge` 且已声明 | **归 `gates`**：`TaskContext.compose_profiles` 推导，`gates.common.normalize_profiles` 拒绝 vuln+fixed；编排器只在题目结束时用 `gates.common.teardown_command`（`--profile "*" down --remove-orphans -v`）清理，并在终止态后按 compose 项目标签删除本题镜像（§6.5）；`reward.txt` 为准并与 `reward.json` 交叉核对（`gates.runtime.reward_of`） |

## 6. CLI

```bash
python -m orchestrator.run --list                                   # 列出 CVE 与状态
python -m orchestrator.run --cve CVE-2025-3248                      # 单题全流程
python -m orchestrator.run --cve original_cves_md/CVE-2025-3248.md  # 按 md 路径
python -m orchestrator.run --batch original_cves_md/                # 目录内全部 CVE，多题并发
python -m orchestrator.run --phase1 --batch original_cves_md/       # Stage 1–3
python -m orchestrator.run --phase2 --cve CVE-2025-3248 --resume    # Stage 4–7（需已达到 generated）
python -m orchestrator.run --gates-only --cve CVE-2025-3248         # 只跑当前阶段的适用门禁
python -m orchestrator.run --dry-run --batch original_cves_md/      # 不启动 worker：Intake + 静态门禁
python -m orchestrator.run --cve CVE-2025-3248 --resume              # 从 state.json 恢复
python -m orchestrator.run --batch original_cves_md/ --resume --retry-failed  # 续跑：failed(stage) 的题恢复到失败阶段重跑（清空 retries / protocol_errors）
python -m orchestrator.run --cve CVE-2025-3248 --export-transcripts logs/transcripts
python -m orchestrator.run --cve CVE-2025-3248 --fake-workers        # 本地演示（见 §8）
python -m orchestrator.run --cve CVE-2025-3248 --fake-workers --real-gates  # 假 agent + 真实门禁子进程（动态门禁需要 Docker）
python -m orchestrator.run --cve CVE-2025-3248 --docker-mode hybrid-dind    # 覆盖 config.yaml 的 docker.mode（§11，见 §6.4）
python -m orchestrator.run --cve CVE-2025-3248 --down-dev-env              # 混合形态：全部题目结束后关闭 dev-env 容器
```

其它参数：`--config <yaml>`、`--batch-id <id>`（默认 `orchestrator.batch_id` 或 `CAL-YYYY-MM`）、`--no-docker-cleanup`、`--docker-mode <host|hybrid-dind|dind>`、
`--down-dev-env`、`--verbose`、`--retry-failed`（必须与 `--resume` 连用，否则 argparse 报错退出 2）。
退出码：有题终止于 `failed` / `unsuitable` 时为 1，否则 0。

### 6.1 断点续跑（M4）

- 每个阶段通过后把工作目录关键文件（归属表跟踪的全部文件 + `.factory/agents/*/plan.json`）的内容哈希写入 `state.json.stage_fingerprint`；每条门禁记录保存通过时的指纹。
- `--resume` 从 `state.json` 恢复状态；再次运行某门禁前先算指纹，**文件未变则复用已通过的结果**（不启动子进程），失败 / 无法判定的结果总是重跑。
- 会话不持久化：重启后按需重新创建（`worker_factory.create`），首条消息会附上"上次未通过的门禁摘要"。
- **遗留文件提示**：会话没有上一轮的记忆，而工作目录是共享的。首条消息（`stage_prompt` / `rung_prompt`）会列出工作目录根下不属于交付契约的条目（契约只有 `.factory/`、`rungs/`、`task.toml`、`instruction.md`、`environment/`、`solution/`、`tests/`，即 `orchestrator.prompts.CONTRACT_ROOT_ENTRIES`），并要求 agent 使用前先读一遍、不要直接执行或照抄其中的命令，临时脚本写到 `/tmp` 或在 `continue` 前删除。判定条件是工作目录的**实际内容**，因此续跑与不带 `--resume` 的重跑都覆盖；Judger 只能读 4 个契约文件，不给这条提示。背景：真实试跑续跑时，上一轮留在根目录的 `.selfcheck2.sh` 带着旧的 compose 项目名，新会话的 Builder 据此拼命令被 guard 拦了 3 次（`docs/pilot/PILOT_REPORT.md` U5）——guard 不读脚本内容是既定设计，这里只是提示，不放宽任何规则。
- **续跑 `failed(stage, reason)`（`--resume --retry-failed`）**：不带 `--retry-failed` 时 `failed` 的题保持不续跑（`_drive` 的循环条件是"非终止状态"），避免误操作。带上后 `_resume_failed_for_retry` 按 `termination.stage`（失败阶段的目标状态，如 `built`）找到对应 `StageDef`，把状态恢复为它的 `from_state`（Stage 4 即 `generated`，Stage 5 即 `built`），清空本题的 `retries` 与 `protocol_errors`（否则已达到 `max_retries` 的题恢复后会立刻再次判失败）并把反馈深度 `feedback_depth` 清零（`FeedbackTracker.counts` 保留；`--retry-failed` 是对失败阶段的一次新尝试，与 `retries` 同理——否则上一轮在同一阶段用掉的 pause 路由预算会让恢复后的第一次门禁反馈立刻 `feedback depth exceeded`，Kanboard 单题续跑实测：depth 2/3 被保留，Builder 修好环境后路由第二个责任人时就超限），并在 `history` 追加 `{"from": "failed", "to": <恢复到的状态>, "reason": "retry-failed", "original_reason": "failed(built, …)"}`、在 `notes` 记一行。随后由 `_drive` 从该阶段正常驱动：已完成的前序阶段不会再进入，因此 **Stage 1–3 的门禁与会话不会重跑**（续跑日志里不应出现重新运行 `check_research` / `check_design` / `check_generated`）；当前阶段内已通过且文件指纹未变的门禁仍按上面的指纹机制复用（文件被上一轮改过的会重跑，这是正确行为）。`unsuitable` 是 Analyzer 对 CVE 本身的判定，**不在此列**。对已经可以直接 `--resume` 的非终止题（如停在 `generated`），`--retry-failed` 同样清空 `retries` / `protocol_errors`（只记 `notes`，不产生 `failed → …` 的 history 条目）——校准批次的 WeGIA 停在 `generated` 但 `builder` 重试已到上限，不清零的话 Stage 4 的第一次重试就会判失败。
- **`--dry-run --resume` 只预览、不改写状态**：两个恢复钩子（`skipped(host_prereq)` → Stage 4、`failed` → 失败阶段 / 清零 retries）只在正式 `--resume` 时执行；`--dry-run` 下 `_drive` 仅在日志里打印"dry-run：题目处于 X；正式 --resume 时将恢复为 Y、从 stage N 重新驱动…（--dry-run 不改写状态）"，`state.json` 的 `state` / `termination` / `skip` / `history` / `retries` / `notes` 全部原样。`skipped` / `failed` 是终止态，dry-run 连静态门禁也不跑；非终止题的 dry-run 照常运行当前阶段的静态门禁（并记录结果，这是 dry-run 的既有语义）。此前 dry-run 也会把 skipped / failed 的题改写成可续跑状态（续跑报告 §6 #7）。`--gates-only` 同样不改变 skipped / failed 状态。

### 6.2 跳过清单与报告（M4）

`--resume` 与报告之外，批次结束时若存在 `skipped` 的题，编排器把清单写到 `logs/<batch>/skipped.json`：

```json
{ "batch_id": "CAL-2026-01", "total_skipped": 1,
  "skipped": [ { "task_id": "...", "cve_id": "CVE-...", "skip_reason": "host_prereq", "skip_detail": "...",
                 "host_facts": { "cgroup_version": "v2", "cpu_count": 20, "memory_mb": 16384, "docker": { "...": "..." } },
                 "requirements": { "cpu_features": ["avx512vbmi"], "cgroup_version": "v2" },
                 "unmet": [ { "check": "cpu_features: avx512vbmi", "detail": "avx512vbmi missing" } ],
                 "skipped_gates": ["check_env_ready", "..."], "at": "..." } ] }
```

### 6.3 报告与成本（M4）

`logs/orchestrator_<ts>.log`（logging）与同名 `.md`：每题一行（状态、各门禁首次通过时间、重试次数、token in/out/total、**费用(USD)**、**排队(s)**、**执行(s)**、工作目录），表尾给出**批次合计**（完成 / 失败 / 跳过题数、token、费用、排队与执行秒数）；另有"阶段用时（分钟，不含排队）"表（每题一行：排队分钟数 + S1…S7 各阶段实际执行分钟数，括号内为进入次数）"终止原因""跳过清单""Docker 资源回收"，以及按 agent 的成本统计（tokens / prompts / 会话耗时 / 费用，带合计行）。配置了费用上限时报告注明上限值。`--export-transcripts <dir>` 把每题 `.factory/agents/<agent>/transcript.jsonl` 复制为 `<dir>/<task_id>/<agent>.jsonl` 并生成 `index.md`。

**排队与执行分开统计**：`queued_sec` 是题目在 `max_concurrent_tasks` 信号量外等待的秒数；各阶段用时（`state.timing.stages.<目标状态>.exec_sec`）从题目**实际进入 `_run_stage`** 开始计，到该阶段返回为止（含门禁与反馈轮），同一阶段多次进入累加（`runs` 记次数）。两者都跨 `--resume` 累计、都写进 `state.json` 的 `timing`。背景：校准批次 `max_concurrent_tasks=2` 下 Vite / WeGIA 排队等了约 185 分钟，外部汇总脚本用"批次起点 → Stage 1 完成"当作 Stage 1 用时，显示成 3 个多小时（`docs/pilot/CALIBRATION_REPORT.md` §1.1）；现在阶段用时由编排器自己记录，不需要也不应该再从 `history` 时间戳减批次起点推导。

### 6.4 `docker.mode` 与混合形态（§11）

`config.yaml` 的 `docker.mode` 决定 worker 与门禁在哪里执行（取值在加载时校验；`--docker-mode` 可覆盖）：

| 取值 | 编排器 / Intake / Packager | analyzer / designer / generator / judger | builder / validator / hardener | 依赖 Docker 的门禁 |
|---|---|---|---|---|
| `host` | 宿主 | 宿主 | 宿主子进程，直接调用宿主 Docker | 宿主子进程 |
| `hybrid-dind`（缺省，§12） | 宿主 | 宿主 | **dev-env 的 `factory-dind` 容器内** | **容器内**（`exec_location: dind`） |
| `dind` | 宿主进程只做转发：`docker compose … exec` 在容器内重新启动自身并转发参数与退出码 | 容器内 | 容器内 | 容器内 |

混合形态的流程（`orchestrator/dind.py`，容器定义见 `dev-env/README.md`）：

1. **进入 Stage 4 之前**，编排器确保 dev-env 的 `factory-dind` 已启动并 healthy：`docker compose -p cyber-factory-dev-env -f dev-env/docker-compose.yaml up -d`，
   然后轮询 `docker compose ps --format json` 直到 `Health=healthy`（缺省上限 `docker.dind.start_timeout_sec`）。compose 会比对期望配置与运行中
   容器，一致时直接复用（约 1 秒），不一致时才重建；镜像不存在时 `up -d` 会自动构建（`dev-env/Dockerfile`，首次需要几分钟）。
   只有真实会运行容器内进程的组件（`SubprocessGateRunner` / `PiWorkerFactory`）持有封装层；`--fake-workers`（假 worker + 假门禁）、`--dry-run`、
   `--phase1`、`--list` 不会触碰 Docker。
2. **命令封装**：容器内的 worker 与门禁统一改写为 `docker compose -p <项目> -f <compose> exec -T [-w dir] [-e K=V …] factory-dind <容器内命令>`。
   长驻进程经 `sh -c 'echo $$ > /tmp/cf-dind/<id>.pid; exec "$@"'` 启动——`docker compose exec` 的每个进程都是自己的会话 / 进程组组长，
   超时后的 `abort → 等 10 秒 → kill` 因此用 `kill -TERM -- -<pid>` 结束容器内的整棵进程树（含 worker 挂着的 `docker compose up` 等子进程），
   再结束宿主侧的 `docker compose exec` 客户端。worker 的 JSON-lines 协议经 `exec -T` 的 stdin / stdout 透传（stderr 单独回到宿主，不混入协议流）。
3. **路径映射**：仓库根 → `/factory`，`paths.work_dir` → `/factory/work`，`dist_dir` → `/factory/dist`，`logs_dir` → `/factory/logs`，
   `runner/` → `/opt/runner`（runner 源码由编排器同步到容器内，依赖卷挂在其 `node_modules` 下）。`--task-dir`、`--config`、`-f <compose 文件>`
   等参数映射为容器内路径；worker 报告的 `res_xml` 是容器内绝对路径，编排器映射回宿主路径；门禁结果写在挂载的工作目录 / 日志目录里，
   宿主侧按原有方式读取。`paths.*` 不在仓库根下时，编排器用 `CF_WORK_DIR` / `CF_DIST_DIR` / `CF_LOGS_DIR` 环境变量把挂载来源告诉 compose。
4. **凭据**：容器内的 worker 需要 `CYBER_FACTORY_API_KEY`，编排器用 `docker compose exec -e CYBER_FACTORY_API_KEY`（不带值）把它从自己的
   子进程环境透传给容器内进程——不出现在命令行、文件、工作目录或交付包中；取值按 `models.api_key` > 环境变量 > 宿主 `models.json` 中该 provider 的
   `apiKey`（与宿主形态下 worker 使用的"已存储凭据"等价）解析。provider 注册表：编排器把宿主 `models.json`（`PI_MODELS_JSON`，缺省 `~/.pi/agent/models.json`）
   **去掉全部 `apiKey`**、把 `baseUrl` 的 `127.0.0.1` / `localhost` 改为 `host.docker.internal` 后写到容器的 `/opt/cf-pi/models.json`，并以
   `PI_CODING_AGENT_DIR=/opt/cf-pi` 传给 worker；因此不需要把宿主的 `models.json` 挂进容器。
5. **执行位置**：门禁结果 JSON 的 `exec_location`（`host` / `dind`，由容器内的 `gates.run` 根据环境变量 `CF_EXEC_LOCATION` 写入）、`state.json` 的
   `gate_results.<gate>.exec_location` 与日志 `运行门禁 <gate>（dind|host）` 都记录了每道门禁实际在哪里执行。
6. **结束**：题目结束时 `--profile "*" down --remove-orphans -v` 同样在容器内执行（题目容器都在 DinD 里）；题目进入终止态后的镜像清理（`docker images --filter label=com.docker.compose.project=<项目名>` 与 `docker rmi -f`）也经同一个 `DevEnv.wrap` 在容器内执行（§6.5）；dev-env 容器本身默认保留以便复用，
   `--down-dev-env`（或 `docker.dind.down_on_finish: true`）在全部题目结束后执行 `docker compose down --remove-orphans`（卷保留，镜像与 runner 依赖下次可直接复用）。

`dind` 形态：宿主侧 `python -m orchestrator.run …` 检测到 `docker.mode: dind` 后，先按上面的方式确保容器就绪、同步 runner 与 provider 注册表，
然后 `docker compose … exec -T -e CF_DIND_FORWARD=1 -e CYBER_FACTORY_API_KEY factory-dind python3 -m orchestrator.run <原参数>`（绝对路径参数映射为
容器路径），stdout / stderr 原样输出、退出码原样返回；容器内的那次运行面对的是容器内的 Docker 引擎，行为与 `host` 相同。

安全边界（§11）：宿主侧进程只通过 `docker compose … exec` 进入 `factory-dind`，宿主的 `docker.sock` 不挂入任何容器；analyzer / designer / generator / judger
的会话与全部静态门禁在宿主运行且不接触 Docker（guard 规则 5）；仓库在容器内只读，只有 `work/`、`dist/`、`logs/` 可写；凭据只经环境变量透传。

### 6.5 题目结束后的资源回收（镜像与卷）

真实试跑（`docs/pilot/PILOT_REPORT.md` U3 / R7）：编排器到达 `done` 时只做了 `compose down`，宿主上留下 7 个约 11.7 GB 的题目镜像
（基名项目 4 个 + `check_evidence_live` 另起的 `-nocanary` 变体 3 个）。现在每题结束时（`_run_task_inner` 的 `finally`）依次做两件事：

1. **`compose down`**：`gates.common.teardown_command`，`docker.cleanup_volumes=false` 时去掉 `-v`（保留本题 compose 项目的命名卷）。
2. **镜像清理**（仅当题目已进入终止态 `done` / `failed` / `unsuitable` / `skipped`）：`ScriptExecutor.cleanup_images(task_id)`——
   - 项目名集合 = `gates.common.task_project_names(prefix, task_id, orchestrator.rungs)`：基名项目（`docker_project_name` 的唯一实现）、`-nocanary`、
     以及可选档位的 `-r2` / `-r3` / `-r4`（`l6` 视为 `r4`）。`check_evidence_live` 与 `check_rung_delta` 另起的变体项目由此覆盖；
   - 对每个项目名执行 `docker images --filter label=com.docker.compose.project=<项目名> --format {{.ID}}` **精确**列出，再对去重后的 ID 执行
     一条 `docker rmi -f`；没有镜像时不执行删除。不按镜像名前缀匹配，同批次其它题、task_id 只差 seed 位数的邻居题、dev-env 自己的镜像、
     没有 compose 标签的公共基础镜像都不会被碰；
   - `docker.cleanup_images=false` 时不列也不删（`TaskRunResult.cleanup["images"]` 为 `None`）；`--no-docker-cleanup` 与 `--dry-run` 时整个回收步骤都不做。

**续跑不误删**：镜像只在终止态删除。`--phase1` / `--phase2` 中途停在非终止态的题（如 `generated`）只做 `compose down`，镜像保留给 `--resume`
（否则续跑要重新构建）；对已经 `done` 的题再次 `--resume`（例如试跑残留的镜像）会按标签补删——列出为空就不执行 `rmi`，幂等。

**失败不影响状态**：`compose down` 失败、列出失败、`rmi` 失败、执行器抛异常都只记 WARNING（带"不影响题目状态"字样），题目的终止状态不变；
结果记在 `TaskRunResult.cleanup`（`compose_down` / `images` / `error`），报告 md 的"Docker 资源回收"一节逐题列出。

**批次收尾补做**：批次结束（`run()` 末尾、关闭 dev-env 之前）对终止态且镜像尚未清理成功的题再试一次（`_cleanup_images_batch`）——
覆盖逐题清理时失败、或题目在本次运行前就已终止没有经过清理路径的情形；非终止态的题不动，失败同样只记告警。

**混合形态**：题目镜像都在 `factory-dind` 容器内的引擎里，`compose down` 与镜像列出 / 删除都经 `DevEnv.wrap` 改写为
`docker compose -p cyber-factory-dev-env … exec -T factory-dind docker images …`，与门禁同一条路径；`-f` / `--file=` 的路径映射只对
`docker compose` 命令生效（`docker rmi -f <id>` 的 `-f` 是 force 标志）。

## 7. 配置项

§12 的全部键均有缺省值（见 `config.DEFAULT_CONFIG`），`config.yaml` 中出现的键深合并覆盖。编排器额外识别的扩展键（不写也可运行）：

| 键 | 缺省 | 说明 |
|---|---|---|
| `orchestrator.batch_id` | `CAL-YYYY-MM` | 批次号，决定 `dist/<batch>/` |
| `orchestrator.max_protocol_errors` | `2` | 每个 agent 可容忍的结果块（`<result>`）协议格式错误次数，不计入 `max_retries`；超过按 `failed(stage, "<agent> protocol error: …")` 处理 |
| `orchestrator.crash_backoff_sec` | `3` | `stalled` / `crashed` 基础设施错误重试前的统一退避秒数（`<= 0` 关闭），语义见 §3 基础设施错误恢复 |
| `orchestrator.max_cost_per_task_usd` | `0` | 单题费用上限（美元；`0` 或负数以外的 `<= 0` 表示不限，负数在加载时报错）。费用 = 本题 `state.json` 各 agent `usage.cost` 之和（跨 `--resume` 累计）。每轮 `settled` 之后检查，超限不启动下一轮，记 `failed(<阶段>, cost_limit: 本题累计费用 $x ≥ 单题上限 $y)`，随后走正常收尾（shutdown worker、`compose down`、删除本题镜像），**不强杀进程**、不计重试。语义见 §3 费用上限 |
| `orchestrator.max_cost_batch_usd` | `0` | 批次费用上限（美元；`0` 表示不限）。费用 = 批次内所有题 `usage.cost` 之和，**含此前运行已花的部分**（运行前先读入各题 `state.json`）。启动一个题目的阶段之前检查：已超限则尚未开始的题记 `skipped(cost_limit)`（不启动会话，进 `skipped.json`）；已开始的题完成当前轮次后按单题超限同样的方式记 `failed(cost_limit)`（`reason` 写明批次累计费用与上限） |
| `orchestrator.gate_timeout_sec` | `1800` | 单个门禁子进程超时 |
| `orchestrator.abort_grace_sec` | `10` | 超时 `abort` 后等待 `settled` 的秒数，之后 `kill` |
| `runner.command` | `node {node_flags} {script} --agent {agent} --task-dir {task_dir} --config {config}` | worker 启动命令模板。`{node_flags}` 在 Node < 22.18 时展开为两个参数 `--import tsx`，否则被去掉（不会留下空参数）；用户自定义模板若没有 `{node_flags}`，编排器仍会为旧版 Node 在脚本路径前补上 `--import tsx` |
| `runner.script` | `runner/agent_worker.ts` | worker 脚本（相对仓库根） |
| `runner.python` | `sys.executable` | 门禁子进程使用的解释器 |
| `runner.web_search_url` | — | 透传给 worker 的 `web_search_url`（analyzer 的检索提供方模板） |
| `runner.bash_default_timeout_sec` | `900`（runner 侧缺省） | agent 的 bash 工具未指定 `timeout` 时注入的缺省超时（秒）。pi 的 bash 工具本身没有缺省超时，一条落入交互 REPL 或等待 stdin 的命令会占满整个 `agents.timeouts.<agent>` 并消耗一次重试；配置为正数时写入 `worker-config.json` 的 `bash_default_timeout_sec`，`<= 0` 表示不注入。模型显式给出的 `timeout` 不受影响 |
| `runner.stall_timeout_sec` | `300` | runner 无进展超时（秒），写入 `worker-config.json` / `worker-config.dind.json` 的 `stall_timeout_sec`；`<= 0` 关闭。语义与 `stalled` 重试规则见 §3 |
| `runner.ready_timeout_sec` | `60` | `PiWorker.start()` 等待新 worker 子进程发出 `ready` 的上限秒数；收到 `ready` 前不发 prompt，超时或提前退出则 `shutdown()` 清理并抛错 |
| `models.api_key` | 环境变量 `CYBER_FACTORY_API_KEY` | 以环境变量 `CYBER_FACTORY_API_KEY` 传给 worker 子进程（DinD 容器内没有 `auth.json` 时使用）；绝不写入 `task_dir` 下的任何文件 |
| `docker.dind.*` | 见下 | 混合形态的 dev-env 封装层（§6.4），只在 `docker.mode` 为 `hybrid-dind` / `dind` 时使用 |
| `docker.cleanup_images` | `true` | 题目进入终止态（done / failed / unsuitable / skipped）后是否按 compose 项目标签删除本题镜像（§6.5）；`false` 时只做 `compose down` |
| `docker.cleanup_volumes` | `true` | 题目结束时 `compose down` 是否带 `-v` 删除本题 compose 项目的命名卷（§6.5）；`false` 时保留卷 |

`docker.dind.*` 的键（缺省值）：`compose_file`（`dev-env/docker-compose.yaml`，相对仓库根）、`project`（空 → 取 compose 文件的 `name:`）、`service`（`factory-dind`）、
`container_root`（`/factory`）、`runner_dir`（`/opt/runner`）、`pi_agent_dir`（`/opt/cf-pi`）、`python`（`python3`，容器内运行门禁的解释器）、`compose_bin`（`docker`）、
`build`（`false`，`up -d` 时是否强制 `--build`）、`start_timeout_sec`（900）、`health_poll_sec`（2）、`pi_overlay`（`off`，`on` 时叠加 `dev-env/docker-compose.pi.yaml`
把宿主 `models.json` 只读挂进容器——编排器默认改写一份不含 `apiKey` 的副本，不需要它）、`npm_ci`（`true`，依赖卷为空时在容器内执行 `npm ci`）、
`runner_sync_timeout_sec`（900）、`down_on_finish`（`false`，CLI `--down-dev-env` 优先）、`env`（追加给容器内进程的环境变量，不要放机密）。

## 8. 本地演示：`FakeWorker`

不调用模型，走完整条流水线（Intake → … → Packager → `done`）。两种门禁模式：

```bash
# ① FakeGateRunner：门禁按脚本返回，不依赖 Docker
python -m orchestrator.run --cve CVE-2025-3248 --fake-workers --export-transcripts logs/transcripts
# ② 真实门禁：python -m gates.run 子进程；静态门禁不需要 Docker，动态门禁（check_env_ready / check_exploit_ready / …）在 Docker 可用时真实执行
python -m orchestrator.run --cve CVE-2025-3248 --fake-workers --real-gates
```

- `orchestrator.demo.demo_worker_factory()`：每个假 agent 被提示时写出该阶段应有的文件。为了让产物能通过**真实**门禁，
  Designer / Generator / Builder 与真实 agent 一样渲染仓库原始 `templates/harbor_task/`（只替换 `__CF_*__` 占位符，`demo_values()`），
  Builder 另写一个仅用标准库的最小被测服务（登录 → 记录检索的 SQL 注入 → 写 B 级证据日志）与实现了攻击链的 `reference_exploit.py`，
  Judger 写出能真实执行的 3 步冷读计划；同时故意留下 `__pycache__` / `reward.json` / `environment/.env` 中的构建机路径供编排器在打包前清理。
- `orchestrator.demo.demo_gate_runner()`：模式 ① 的门禁默认通过，但 `check_exploit_ready` 第一次失败，用于演示 Stage 5「门禁先行 → 启动 Validator → 修复 → 通过」。
- 模式 ② 验证的是「编排器 → `python -m gates.run` 子进程 → 结果文件读取 → 状态推进 / 反馈路由」这条链路本身；
  假 agent 不会响应门禁反馈，因此若某门禁失败，重试耗尽后以 `failed(...)` 结束属预期。
- 产物：`work/CVE-2025-3248/`（含 `.factory/state.json`、`ownership.json`、各 agent 的 `res.xml` 与 `transcript.jsonl`）、`dist/CAL-<YYYY-MM>/`（题目录、`manifest.json`、真值目录、三份包级文档）、`logs/orchestrator_<ts>.{log,md}`。

在测试 / 自己的代码中使用：

```python
from orchestrator.async_orchestrator import AsyncOrchestrator
from orchestrator.pi_runner import FakeWorkerFactory
from orchestrator.gates import FakeGateRunner

factory = FakeWorkerFactory({"validator": [{"status": "pause", "target_file": "environment/docker-compose.yaml", "reason": "缺少 fixed profile"}, "continue"]})
gates = FakeGateRunner({"check_design": 1}, owner_hints={"check_design": "instruction.md"})
orch = AsyncOrchestrator(config, gate_runner=gates, worker_factory=factory)
results = await orch.run([Path("original_cves_md/CVE-2025-3248.md")], resume=False)
```

`FakeWorker.script` 支持列表（按轮次取，最后一项重复）、`str` / `dict` / `Settled`，或 `callable(worker, text)`；`pause` 结果会真实写出 `<agent>-res.xml`，以覆盖 XML 解析与路由逻辑。

## 9. 交付包结构（`dist/<batch>/`）

```
dist/<batch>/
├── manifest.json                 # harbor-shipment-v1.4；tasks[] 每项附 cyber_factory 段（cve_ref / evidence_grade / harness /
│                                 #   product_visible / host_prereqs / rung，可选 upstream_license）；包级 cyber_factory 为
│                                 #   factory_version / batch_id / canary_scheme / tasks；顶层另有 zero_leak_verified / leak_violations
├── README.md · DELIVERY_SUMMARY.md · EVALUATOR_GROUND_TRUTH_MANUAL.md
├── ground_truth/
│   ├── index.json                # harbor-shipment-ground-truth-v1.4
│   └── <task_id>/                # cve_mapping.json（CVE ↔ task_id、canary 值与方案、fix_ref 修复提交、rung / seed）+ ground_truth.json 等
└── tasks/
    ├── <task_slug>--base--s<seed>/
    └── <task_slug>--r3--s<seed>/  # rung 变体：BASE 复制 + rungs/r3/environment 覆盖 + reference_exploit.py 替换，task.toml 元数据改写
```

Packager 自动清理（§13）：`__pycache__/`、`*.pyc`、`reward.json|txt`、`.logs/`、`fix.diff`、`.git/`、`.env` 中的构建机路径；`.factory/` 与 `rungs/` 永不进入交付包。打包后由编排器调用 `check_package_ready` 复核。

## 10. 测试

```bash
python -m pytest tests/orchestrator -q
```

231 个用例（pytest + pytest-asyncio，strict 模式；`ruff check orchestrator tests/orchestrator` 通过；全仓库测试可在 `python:3.11-slim` 容器内以只读挂载运行，Docker 用例在容器内 skip）。覆盖 Intake 规范化、主路径到 `done`、Stage 5 门禁先行、`pause` 经 ownership 路由并回到暂停者、`owner_hint` 路由、反馈深度超限、重试耗尽 → `failed`、超时计失败、`guard_terminate` 计失败、Analyzer `error` → `unsuitable`、Hardener `error` → rung `not_applicable`、rung 变体构建、每类 agent 并发上限、`--resume` 复用门禁结果、Judger 计划非法重跑、`PiWorker` 协议 / 超时 → abort → kill / worker 配置字段、`SubprocessGateRunner` 退出码映射、`ScriptExecutor` 清理命令委托 gates（`--profile "*"` / `-v` / 项目名同源）、Packager 输出结构（含真实 `shipment.schema.json` 校验）、Intake 复制 templates / schemas、compose 项目名提示、宿主前置条件不足 → `skipped(host_prereq)`（不启动 Validator、不消耗重试、`skipped.json` 与报告）、`skipped(host_prereq)` 续跑后从 Stage 4 重跑 `check_host_prereq` 并继续 Builder / 仍不满足则再次 skipped / `skipped.json` 移除已完成题、`design.sanitized.json` 的生成与刷新、门禁子进程 `--config` / UTF-8 / 交付包单题结果目录 / 同一秒重写结果文件的识别、`runner.command` 模板的 `{node_flags}`、`read_host_prereqs` 解析真实文件名时间戳、报告生成与 CLI 端到端；续跑时的遗留文件提示（根目录非契约条目被点名、Judger 不给、phase1 → 遗留脚本 → phase2 续跑）；题目结束后的镜像清理（`test_image_cleanup.py`，mock 执行器）：四个终止态都按 compose 项目标签删除本题镜像且邻居项目不动、非终止态只 `compose down` 保留给续跑、`docker.cleanup_images=false` / `cleanup_volumes=false` / `--no-docker-cleanup` / `--dry-run` 的开关语义、列出 / 删除 / `compose down` 失败与执行器异常只记告警不改状态、批次收尾只补做终止态且未清理成功的题、报告"Docker 资源回收"一节；混合形态（`test_dind.py`，mock 子进程，不依赖 Docker）：`docker.mode` 校验与容器内 `dind` 等价 `host`、Windows / Linux 路径映射与反向映射、`exec -T` 命令封装（机密只传键名）、容器健康等待 / 复用 / 超时、容器内进程组 kill、门禁与 worker 在容器内执行的命令改写与 `--config` 映射、门禁超时先 kill 容器内进程树、worker 协议透传 / 协作式 abort / kill、凭据不落盘不上命令行、provider 注册表去掉 `apiKey`、清理命令在容器内执行（含镜像命令，`docker rmi -f` 的 ID 不被路径映射）、`--down-dev-env`；`test_dind_docker.py`（标记 `docker`，镜像缺失时 skip）：混合形态一条命令跑到 `done` 并核对每道门禁的 `exec_location`、宿主上无题目容器、worker 协议经真实容器透传与容器内 kill、`dind` 形态的自身转发。

续跑、费用上限与用时统计（`test_resume_retry_failed.py` / `test_cost_limit.py` / `test_timing.py`，另在 `test_report.py` 补 2 个 CLI 用例）：`failed(built)` + `--resume --retry-failed` 恢复到 Stage 4（状态 `generated`）、`retries` / `protocol_errors` 清空、`feedback_depth` 保留、`history` 记 `reason=retry-failed` 与 `original_reason`、Stage 1–3 的门禁与会话不再出现；`failed(validated)` 恢复到 Stage 5 且 Stage 4 不重跑；不带 `--retry-failed` 时 `failed` 原样不动（无会话、无门禁、history 不变）；`unsuitable` 不受影响；非终止题在 `--retry-failed` 下同样清零（不带则原样保留）；`--retry-failed` 不带 `--resume` 时 `run()` 抛 `ValueError`、CLI 退出 2、CLI 把开关透传到 `run()`。单题超限后 `failed(cost_limit)`（`reason` 写明累计费用与上限、`retries` 不动、没有下一轮 prompt、worker 是 `shutdown` 不是 `kill`）、检查发生在 `settled` 之后（上限 $14 时第一轮 $10 不超、第二轮 $23 才超）、超限终态走镜像清理路径（`compose down` + 按 compose 项目标签删除本题镜像，邻居不动）、批次超限后已开始的题 `failed(cost_limit)` 而尚未开始的题 `skipped(cost_limit)`（无会话、`check_research` 记 SKIP、`skipped.json`、`skipped` 不计入失败）、批次费用跨 `--resume` 计入此前运行已花的部分、`0` 表示不限（每轮 $1000 也到 `done`）、`--gates-only` / `--dry-run` 不受影响、反馈轮里创建者超限同样终止整题、报告 md 的"费用(USD) / 排队(s) / 执行(s)"列与批次合计与阶段用时表、负数上限在加载时报错。排队与执行分开：A 题 Analyzer 占住唯一槽位 0.6 秒、B 题排队 ≥ 0.6 秒后 Stage 1 只用几十毫秒（`queued_sec` 与 `timing.stages.researched.exec_sec` 分开，各阶段 `exec_sec` 之和 ≈ 执行总时长，`state.json` 持久化）；对照用例证明"`history` 时间戳减批次起点"会把排队算进去而 `timing.stages` 不会；`timing` 跨 `--resume` 累计且未重跑的阶段 `runs` / `exec_sec` 不变；再次进入同一阶段时 `runs` 与 `exec_sec` 累加；报告的分列表与阶段用时表。门禁反馈按子项责任人分拆（`test_gate_feedback_routing.py`）：两个子项分属不同 agent 时各自只收到自己负责的子项（头部写明"共 N 个未通过，以下 M 个由你负责"）、结果 JSON 同时带 `owner_hint` 与 `failed_owners` 且通过 `gate_result.schema.json` 校验、单责任人时消息与旧格式一致、旧格式结果（无 `failed_owners`）回退到按 `checks` 拆分、子项显式 `owner` 优先于 `target` 的静态归属规则（否则 `environment/target-app/` 会被静态规则误判给 Builder）。`--dry-run --resume` 只预览不改写状态（`test_resume_retry_failed.py`）：`skipped(host_prereq)` / `failed` / 非终止题三种情形下 `state.json` 字节不变、只记一行预览日志，对照用例证明正式 `--resume` 会改写。
