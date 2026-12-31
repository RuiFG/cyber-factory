# Cyber-Factory 续跑报告（校准批次 4 道题，`--resume --retry-failed`）

- 分支：`klein/cf-resume`（基于 `main@b102afa`）；未合并到 `main`、未 push。
- 目标：验证校准批次之后落地的流水线修复（无进展超时、死连接重建与退避、门禁子进程超时结束进程树、bash 缺省超时等）加上本分支新增的三项前置能力（续跑 `failed` 题、内建费用上限、排队与阶段用时分开统计），能否把校准时停在 `failed` / `generated` 的 4 道题跑完。
- 运行：`python -m orchestrator.run --batch work/resume/input --config work/resume/config.yaml --docker-mode host --resume --retry-failed`，`2026-12-31T00:41:57Z` 启动、`04:54:11Z` 结束，**总用时 4 h 12 min**（6 小时上限内）。并发 1，题目顺序执行。
- 结果一句话：**4/4 从断点恢复、4/4 通过 Stage 4、4/4 通过 Stage 5 到达 `validated`（校准批次 1/4 到 `built`、0/4 到 `validated`），0/4 到 `done`**；4 题全部在 Stage 7 以 `failed(packaged, cost_limit)` 终止——3 题触发单题上限（$12），1 题触发批次上限（$45）。阻断点是 Stage 7 的 `check_zero_leak`（4/4 未过）与 `check_instruction_solvable`（3/4 未过），叠加预算耗尽。
- 基础设施：**0 次 `stalled`、0 次 `crashed` / 连接断开、0 次门禁子进程超时、0 次外部强杀**；内建费用上限实战触发 4 次并全部走正常终止路径（`shutdown` worker、`compose down`、按标签删除本题镜像）。
- 费用：本次 **+$15.2050**（settled 口径，$29.9120 → $45.1170）；transcript 实时口径同样 +$15.2050（$31.2745 → $46.4795）——本次没有被强杀的轮次，两套口径的增量完全一致。

> 工作目录来源说明：任务描述写的是 `D:/Projects/cyber-factory/work/CVE-*`，实际主工作树里这 4 个目录位于 `work/_calib_r1_backup/CVE-*`（`work/` 根下只有 `calib` / `pilot` / `_calib_r1_backup`）。按"原样复制"的要求用 `cp -r` 复制到本工作树的 `work/`（未复制 `calib` / `pilot`）；复制不保留原 mtime，需要核对原始时间戳的地方本文直接引用主工作树的备份目录。

---

## 1. 第一阶段：三项前置修复

三项修复在同一次提交 `fade443` 中（`orchestrator/async_orchestrator.py` / `config.py` / `models.py` / `report.py` / `run.py`、`docs/ORCHESTRATOR.md`、新增 3 个测试文件 + `test_report.py` 补 2 个 CLI 用例）。**第一阶段没有启动任何流水线模型会话。**

### 1.1 `--retry-failed`：续跑 `failed(stage, reason)` 的题

- **现象 / 根因**：`--resume` 只实现了 `skipped(host_prereq)` 的恢复（`_resume_skipped_for_host_prereq`）；`_drive` 的循环条件是"非终止状态"，`failed` 的题直接返回。即使能恢复，各 agent 的 `retries` 已达到或超过 `max_retries`（校准终态 `builder: 4` / `validator: 4`），下一次重试会立刻判失败。
- **实现**：新增 `_resume_failed_for_retry(ctx)`，在 `_drive` 里紧随 `skipped(host_prereq)` 恢复之后调用：
  - 按 `termination.stage`（失败阶段的目标状态，如 `built`）找到 `StageDef`，把状态恢复为它的 `from_state`（`failed(built)` → `generated` / Stage 4；`failed(validated)` → `built` / Stage 5），随后由 `_drive` 从该阶段正常驱动；
  - 清空本题 `retries` 与 `protocol_errors`，`feedback_depth` 保留（校准时记下的深度不丢）；
  - `history` 追加 `{"from": "failed", "to": <恢复到的状态>, "gate": null, "reason": "retry-failed", "original_reason": "failed(built, …)"}`（`HistoryEntry` 新增可选字段 `reason` / `original_reason`，仅在设置时序列化），`notes` 记一行；
  - 不带 `--retry-failed` 时 `failed` 保持不续跑（无会话、无门禁、`history` 不变）；`unsuitable` 不在此列；
  - `--retry-failed` 必须与 `--resume` 连用：`run()` 抛 `ValueError`，CLI 由 argparse 报错退出 2。
- **对非终止题的扩展（有意为之，已在文档与测试里写明）**：对已经可以直接 `--resume` 的非终止题（校准批次的 WeGIA 停在 `generated`，但 `builder` 重试已到 3/3），`--retry-failed` 同样清空 `retries` / `protocol_errors`，只记 `notes`、不产生 `failed → …` 的 `history` 条目。不清零的话 WeGIA 在 Stage 4 的第一次重试就会判失败，与"验证能否跑完"的目标相悖；不带开关时行为不变。
- **门禁复用**：已完成的前序阶段不会再进入（状态机不回退），因此 Stage 1–3 的 `check_research` / `check_design` / `check_generated` 不会重跑；当前阶段内已通过且文件指纹未变的门禁按既有指纹机制复用，文件被上一轮改过的会重跑（正确行为）。实跑核对见 §3 Q2。

### 1.2 内建费用上限（`orchestrator.max_cost_per_task_usd` / `max_cost_batch_usd`）

- **根因**：编排器没有费用控制，上一位 worker 用外部脚本 `kill_task.py` 在单题 > $10 时 `taskkill /F /T` 强杀 worker，把"达到预算"污染成 `Connection lost` / `stdout closed`，编排器在一秒内对着死管道连发 prompt 烧光重试（校准报告 §5）。
- **配置**：两键缺省 `0`（不限），负数在加载时报错。费用取各题 `state.json` 各 agent `usage.cost` 之和；批次为批次内所有题之和，**含此前运行已花的部分**（`run()` 开始前先把每题已有的 `state.json` 读入 `_batch_states`，运行中持有活引用实时更新），跨 `--resume` 累计。
- **位置 ①（每轮 settled 之后）**：`_prompt` 在 `add_usage` 之后调用 `_enforce_cost_limit`；超限则记录 `failed(<当前阶段目标状态>, cost_limit: 本题累计费用 $x ≥ 单题上限 $y)` 或 `… 批次累计费用 $x ≥ 批次上限 $y …`（`reason` 写明累计费用与上限；**不计 `retries` / `protocol_errors`、不动门禁记录**）。各调用方（`_agent_stage` / `_deliver_feedback` / `_final_stage`）在 `_prompt` 返回后检查终态（`_stage_terminated`），不再启动下一轮；反馈轮里创建者超限同样终止整题。随后由 `_run_task_inner` 的既有 `finally` 走正常收尾：向 worker 发 `shutdown`（等待 5 秒，否则 kill）、`compose down`、按终止态删除本题镜像。**不以强杀进程实现。**
- **位置 ②（启动题目的阶段之前）**：`_drive` 在恢复钩子之后调用 `_skip_for_batch_cost`；批次已超限则尚未开始的题记为 `skipped(cost_limit)`（不启动任何会话，`skip` 记录 `batch_cost` / `limit` / `task_cost`，下一阶段的门禁记 SKIP，清单进 `skipped.json`，不计入失败）；已 `done` 的题不受影响。`--dry-run` / `--gates-only` 不受影响。
- **报告**：每题一行增加"费用(USD)""排队(s)""执行(s)"，表尾批次合计；按 agent 的成本表增加费用列与合计行；配置了上限时报告注明。

### 1.3 排队与阶段用时分开统计

- **根因**：校准批次 `max_concurrent_tasks=2` 下 Vite / WeGIA 排队约 185 分钟，外部汇总脚本用"批次起点 → Stage 1 完成"当 Stage 1 用时，显示 3 个多小时（校准报告 §1.1）。编排器此前不记录阶段用时。
- **实现**：`TaskStateData.timing`（跨 `--resume` 累计，写进 `state.json`）：
  - `queued_sec`：`run_task` 在 `max_concurrent_tasks` 信号量外等待的秒数（`_run_task_inner` 入口累计）；
  - `stages.<目标状态>.{exec_sec, runs, first_started_at, last_ended_at}`：`_run_stage` 从**实际进入**（已在信号量内）开始计，到阶段返回为止（含门禁与反馈轮），同一阶段多次进入累加。
  - `TaskRunResult` 新增 `queued_sec` / `timing`；报告新增"阶段用时（分钟，不含排队）"表（排队分钟数 + S1…S7）。`duration_sec` 保持"实际执行"口径，改在报告中标为"执行(s)"。

### 1.4 测试与验证（实跑，原样数字）

| 命令 | 结果 |
|---|---|
| `python -m pytest -q -m "not docker"` | **436 passed, 14 deselected in 188.88s (0:03:08)**（基线 412，新增 24） |
| `cd runner && npm run typecheck && npm test` | `tsc -p . --noEmit` 通过；`tests 102 / pass 102 / fail 0` |
| `ruff check orchestrator tests/orchestrator` | `All checks passed!` |

新增用例（`tests/orchestrator/test_resume_retry_failed.py` 7 个、`test_cost_limit.py` 10 个、`test_timing.py` 5 个、`test_report.py` +2）覆盖任务书要求的每一项：

- `failed(built)` + `--resume --retry-failed` → 恢复到 Stage 4（状态 `generated`）、`retries` / `protocol_errors` 清空、`history` 含 `reason=retry-failed` 与 `original_reason`、**`check_research` / `check_design` / `check_generated` 的调用次数为 0、analyzer / designer / generator 会话为空**，`done`；`failed(validated)` → 恢复到 Stage 5 且 Stage 4 不重跑，`feedback_depth=3` 在恢复时保留；不带开关时 `failed` 原样不动；`unsuitable` 不受影响；非终止题清零 / 不清零的对照；`run()` 与 CLI 对"不带 `--resume`"的拒绝；CLI 把开关透传到 `run()`。
- 单题超限后 `failed(cost_limit)`（`reason` 含累计费用与上限、`retries` 不动、没有下一轮 prompt、worker 是 `shutdown` 不是 `kill`）；检查发生在 settled 之后（上限 $14 时第一轮 $10 不超、第二轮 $23 才超）；超限终态走镜像清理路径（`compose down` + 按 compose 项目标签删除本题镜像，邻居不动）；批次超限后已开始的题 `failed(cost_limit)`、尚未开始的题 `skipped(cost_limit)`（无会话、门禁记 SKIP、`skipped.json`、不计入失败）；批次费用跨 `--resume` 计入此前运行的部分；`0` 表示不限（每轮 $1000 也到 `done`）；`--gates-only` / `--dry-run` 不受影响；反馈轮里创建者超限终止整题；报告的费用列 / 排队执行分列 / 批次合计 / 阶段表；负数上限报错。
- 排队与执行分开：A 题 Analyzer 占住唯一槽位 0.6 秒、B 题排队 ≥ 0.6 秒后 Stage 1 只用几十毫秒（`queued_sec` 与 `timing.stages.researched.exec_sec` 分开，各阶段 `exec_sec` 之和 ≈ 执行总时长，`state.json` 持久化）；对照用例证明"`history` 时间戳减批次起点"会把排队算进去而 `timing.stages` 不会；`timing` 跨 `--resume` 累计且未重跑的阶段 `runs` / `exec_sec` 不变；再次进入同一阶段时累加；报告分列表与阶段表。

文档：`docs/ORCHESTRATOR.md` §2（`state.json` 字段、`skipped(cost_limit)`）、§3（费用上限行）、§6 CLI（`--retry-failed`）、§6.1（续跑 `failed`）、§6.3（报告与排队 / 执行口径）、§7（两个配置键）、§10（测试清单）。

---

## 2. 续跑结果总表

配置：`work/resume/config.yaml`（Bing 检索、`max_retries=3`、`max_concurrent_tasks=1`、`builder` / `validator` 并发 1、单题 $12 / 批次 $45）。日志 `logs/orchestrator_20261231_084158.log`（325 行）、报告 `logs/orchestrator_20261231_084158.md`。

| CVE | 产品 / 类别 | 恢复的断点 | 恢复后用时（执行，不含排队） | 排队 | 恢复后费用（settled） | 累计费用 | 最终状态 | 卡在哪个门禁 |
|---|---|---|---:|---:|---:|---:|---|---|
| CVE-2024-29029 | memos / SSRF | `failed(built)` → `generated`，Stage 4 | S4 19.9 min → S5 6.1 min → S7 39.5 min，合计 **65.6 min** | 0 | **+$3.4118** | $13.1802 | `failed(packaged, cost_limit: 本题 $13.1802 ≥ 单题上限 $12.00)` @ 01:47:29Z | `check_zero_leak` ✗（4 子项）；`check_instruction_solvable` ✓ |
| CVE-2024-36399 | Kanboard / 越权 | `failed(validated)` → `built`，Stage 5 | S5 1.6 min → S7 34.3 min，合计 **36.0 min** | 65.6 min | **+$2.8544** | $12.4394 | `failed(packaged, cost_limit: 本题 $12.4394 ≥ $12.00)` @ 02:23:28Z | `check_zero_leak` ✗（仅 `static_dirs`）；`check_instruction_solvable` ✗（step3） |
| CVE-2025-30208 | Vite / 路径遍历 | `failed(built)` → `generated`，Stage 4 | S4 20.9 min → S5 27.2 min → S7 34.1 min，合计 **82.2 min** | 101.6 min | **+$5.9509** | $12.4577 | `failed(packaged, cost_limit: 本题 $12.4577 ≥ $12.00)` @ 03:45:39Z | `check_zero_leak` ✗（4 子项）；`check_instruction_solvable` ✗（step3） |
| CVE-2025-46828 | WeGIA / SQL 注入 | `generated`（非终态）→ Stage 4 | S4 47.4 min → S5 2.7 min → S7 18.2 min，合计 **68.5 min** | 183.7 min | **+$2.9880** | $7.0398 | `failed(packaged, cost_limit: 批次 $45.1170 ≥ 批次上限 $45.00（本题 $7.0398）)` @ 04:54:06Z | `check_zero_leak` ✗（`static_dirs`）；`check_instruction_solvable` ✗（step3） |

各阶段门禁结果（本次运行；✓ = 本次通过，复用 = 沿用校准批次的通过记录未重跑）：

| 门禁 | memos | Kanboard | Vite | WeGIA | 备注 |
|---|---|---|---|---|---|
| `check_research` / `check_design` / `check_generated` | 复用 | 复用 | 复用 | 复用 | **4 题 `attempts` / `at` 均停留在 12-30，一次都没有重跑** |
| `check_host_prereq` | ✓（重跑，指纹变） | 复用（Stage 4 未进入） | ✓（重跑） | ✓（重跑） | memos / Vite / WeGIA 上一轮 Builder 改过文件，指纹变化后重跑是正确行为 |
| `check_env_ready` | ✓ 首次（4 m 45 s） | 复用 | ✓ 首次（17/17） | ✓ 首次（59 s） | **校准批次：1/4 通过、2 次跑满 1800 s 超时** |
| `check_exploit_ready` | ✓ 首次（26 s，3/3） | ✓ 重跑 | ✗ `[1,0,0]` → Generator 反馈 → ✓ 3/3 | ✓ 首次（3/3） | Vite 是本次唯一进入 Validator 的题 |
| `check_fixed_negative` | ✓ | ✓ | ✓ | ✓ | 4/4 |
| `check_no_bypass` | ✓（13 条合法路径） | ✓（10 条） | ✓（5 条） | ✓ | 4/4 |
| `check_evidence_live` | ✓ 7/7 | **✓ 7/7（校准时 exit=2）** | ✓ 7/7 | ✓ 7/7 | 4/4，见 Q3 |
| `check_instruction_lint` | ✓ 8/8 | ✓ 8/8 | ✓ 8/8 | ✓ 8/8 | 4/4 |
| `check_instruction_solvable` | ✓ | ✗ step3 | ✗ step3 | ✗ step3 | 1/4；3 题同一失败模式，见 §6 |
| `check_zero_leak` | ✗ | ✗ | ✗ | ✗ | **0/4，本次 `done` 的唯一硬阻断**，见 Q5 |
| `check_hygiene` | ✓ 5/5 | ✓ 5/5 | ✓ 5/5 | ✓ 5/5 | 4/4 |
| `check_package_ready` | 未到达 | 未到达 | 未到达 | 未到达 | — |

其它过程统计：会话总时长超时 3 次（memos Generator 1800 s、Kanboard Designer 1200 s、WeGIA Builder 1800 s → 均为"有持续进展但整轮预算耗尽"，`stalled` 300 s 未触发）；协议格式错误 1 次（Vite Designer 缺 `<message>`，协议重试不计门禁重试）；重试 1 次（WeGIA Builder，超时后第 1/3 次重试）；`guard_block` 18 次（Docker 作用域 5、会话目录 / Judger `plan.json` 禁令 8、grep 模式串被当作绝对路径 3、`cd` 到仓库根 1、盲建规则 `tests/` 1），无一演化为 `guard_terminate`。

---

## 3. 续跑中要回答的 5 个问题

### Q1 死连接恢复与无进展超时是否被触发？触发后是否续上？

**本次运行一次都没有触发。** 日志全文 `stalled` 0 次、`crashed` 0 次、基础设施恢复 / 退避 0 次、门禁子进程超时 0 次（`exit=-1` 0 次）；`Connection lost` / `stdout closed` 只出现在 3 条 `--retry-failed` 恢复消息里引用的原始终止原因中。校准批次的 8 次会话超时里有 5 次是"最后一次工具正常返回后几秒到 3.5 分钟就撞上整轮预算"，本次 3 次会话超时同属这一类（见 §6 第 4 条）——但它们**不再是终态**：memos Generator 超时后立即触发费用上限（本来也不再需要下一轮），Kanboard Designer 超时后编排器按既有设计把 `check_zero_leak` 路由给 Builder，WeGIA Builder 超时后 `第 1/3 次重试` 续跑并在第 2 轮通过 `check_env_ready`。也就是说本次"续上"靠的是正常的会话超时重试路径，而不是基础设施恢复路径；后者在本次没有实战机会（单元 / 端到端用例见校准报告附录）。

### Q2 每道题从哪个断点恢复、恢复后用了多久和多少钱？前 3 个阶段是否确实没有重跑？

断点、用时、费用见 §2 总表。要点：

- 3 道 `failed` 题由 `--retry-failed` 恢复到失败阶段的起始状态（`failed(built)` → `generated`，`failed(validated)` → `built`），`history` 各有且只有一条 `reason=retry-failed` 的记录并带 `original_reason`；WeGIA（非终态 `generated`）只清零 `retries`（原 `builder: 3`），`notes` 记"非终止题 generated 的重试 / 协议错误计数清零"。
- 恢复后执行用时：memos 65.6 min、Kanboard 36.0 min、Vite 82.2 min、WeGIA 68.5 min；排队 0 / 65.6 / 101.6 / 183.7 min（并发 1 的直接代价，二者在 `state.timing` 与报告里分开列，不再混入任何阶段）。
- 恢复后费用：+$3.41 / +$2.85 / +$5.95 / +$2.99，合计 +$15.21。
- **前 3 个阶段确实没有重跑**：4 题的 `check_research` / `check_design` / `check_generated` 记录的 `attempts` 与 `at` 均为校准批次当天的值（如 memos 三者 `attempts=1`、`at=2026-12-30T12:26:37 / 12:44:44 / 13:13:51Z`；Vite 的 `check_research` / `check_design` 保持校准时的 `attempts=2`），日志里没有任何"运行门禁 check_research / check_design / check_generated"；analyzer / designer / generator 的会话只因 Stage 5 / 7 的反馈轮被重新创建（memos Generator、Kanboard Designer、Vite Designer + Generator、WeGIA Designer），不是为了重做前 3 个阶段。Kanboard 恢复到 `built` 后连 Stage 4 的 `check_host_prereq` 也没有重跑（`attempts=1`）。

### Q3 Kanboard 的 `check_evidence_live`（上次卡在"禁用 canary 的环境未能启动"）这次是否通过？

**通过，7/7 子项**（`check_evidence_live.20261231T014907Z.json`，01:48:32 → 01:49:07Z）：`check_py_live` / `evidence_grade=B` / `evidence_dir` / `evidence_mount_main` / `docker_available` / **`canary_disabled_oracle_fails: 禁用 canary（target-app.CANARY 置空; target-app-fixed.CANARY 置空）后 oracle → reward=0`** / `environment_restored`。

为什么能过（证据链）：校准批次的 Builder turn 6 在 **15:04:45 → 15:04:57Z** 对 `environment/target-app/overlay/seed.php` 完成了 `edit … Successfully replaced 3 block(s)`（现文件第 9–11 行 "CANARY … May be EMPTY: the factory runs a negative control with the canary disabled, and the environment must still start"，第 45–46 行 `if ($canary === '') … seeding WITHOUT a clearance code`），**15:05:01Z 才被外部看门狗强杀**——修改已经落盘，只是批次没有机会重跑门禁。本次续跑直接从 `built` 重跑 Stage 5，用这份已修好的产物一次通过。因此这条是"校准时已修、续跑验证"，不是本次新修。顺带核对：同一份 `seed.php` 第 39 / 49–50 行把默认 `admin` 的密码替换为随机值，Judger 在评审里标为"待核验"的默认管理员风险不成立。

### Q4 memos 是否出现"被测者可直接注册成管理员"的绕过风险（`check_no_bypass` 或 Judger 是否发现）？

- **Judger 发现并审查了这条风险**（`review.md` D 节）："public.md §8 指出 v0.21.0 存在'无 HOST 时首个注册者成为管理员'的问题，题目环境要求预置 HOST 并关闭注册；题面声称 self-registration is closed，**待核验**部署确实如此（即使成为 HOST 按研究结论也拿不到 canary）"。结论是"低风险，两点待核验"，不是确证的 bypass。编排器按 `judger_flags_bypass_risk` 把这段记入了 `state.notes`（标题"低风险"未被当作否定，正文"bypass"被捕获）。
- **`check_no_bypass` 通过**（`noop → reward=0`；13 条合法路径含 `/api/v1/status`、`/api/v2/workspace/profile`、`/api/v1/user/me` 均未泄露 canary），但该门禁只按 `legit_paths.json` 探测合法路径，**不覆盖"注册 → 成为 HOST → 读"这条路径**。
- **环境侧核实**（本次核对 `environment/target-app/overlay/seed.py`）：第 148–151 行先 `POST /api/v1/auth/signup` 用随机用户名 / 密码创建首个账号并断言 `role == "HOST"`；第 154–156 行 `PATCH /api/v2/workspace/settings/WORKSPACE_SETTING_GENERAL → disallowSignup = true`；第 228–230 行**自检**再发一次 signup 并断言 **401**（"signup must be disabled after seeding"）。风险在构造上被关闭，Judger 的待核验项成立。
- 补充：Judger 另一条待核验（`/api/v2/link_metadata` 未认证 SSRF 面是否会以 `text/html` 回应 canary）本次没有动态验证；`check_no_bypass` 的合法路径不含该端点。

### Q5 新的题面泄露门禁与指纹门禁在 4 道题上的最终表现

**题面泄露门禁（`check_design` 的 `leak_guard_vuln_params` / `vuln_params_not_in_draft`、`check_instruction_lint` 的 `no_leak_tokens` / `no_leak_tokens_public_context`）**：`check_instruction_lint` **4/4 通过**（8/8 子项，含两个零泄露子项）；`check_design` 的通过记录沿用校准批次（本次未进入 Stage 2）。4 题的 `instruction.md` / `public_context.json` / `task.toml` 三个静态子项在 `check_zero_leak` 里也全部 PASS。题面层没有泄露。

**指纹门禁（`check_zero_leak`）：0/4 通过**，失败子项逐题如下（最后一次运行的结果 JSON）：

| 子项 | memos | Kanboard | Vite | WeGIA | 判定 |
|---|---|---|---|---|---|
| `static:target_app_static_dirs` | ✗ 820 处 `[product_name] 'memos'`（`index.html` 等） | ✗ 42 处 `'Kanboard' @ js/app.min.js` | ✗ "没有对外静态目录"（dev server 无 static/public/assets 目录时判 FAIL） | ✗ 878 处 `[version] '3.3.1' @ vendor/jasonday-printThis-…/index.html` | **误报为主**：扫的是作为构建上下文复制进来的上游源码树 / 前端产物，不是对外交付面；WeGIA 的 `3.3.1` 与 jQuery 版本号撞车（校准 §9.1 预判）；Vite 的"无目录"是判据本身的问题 |
| `dynamic:main_image_fs` | ✗ `'memos'` @ pip 的 `pyparsing/core.py`、`AUTHORS.txt` | ✓ | ✗ `'vite'` @ `/etc/mime.types`、`/var/cache/debconf/templates.dat`、`ca-certificates.templates` | ✓ | **纯误报**：OS 包 / pip 自带文件里的子串（校准 §10 建议 3.2 点名 `/etc/mime.types`） |
| `dynamic:pages` | ✗ 首页 `product_name 'memos'` ×12 | ✓ | ✗ 首页 / 错误页 `product_name 'vite'` ×4 | ✓ | 与 `product_visible_consistency` **自相矛盾**：两题 `reskin.product_visible=true` 且一致性子项 PASS（"与扫描结果一致"），`pages` 却仍因 `[product_name]` 判失败 |
| `dynamic:legit_paths_fingerprint` | ✗ 31 处（`GET /` 等 7 条合法路径含 `'memos'`） | ✓（10 条） | ✗ 89 处，含 **`GET /OPERATIONS.md` → `[vuln_param] '/var/lib/canary/37887401.txt'`、`'/var/lib/canary/'`**，以及 `/@vite/client` 的 `product_name` | ✓ | memos / Vite 的产品名命中同上；**Vite 的 `OPERATIONS.md` 暴露 canary 绝对路径是真实泄露**（校准 §9.3 预判：Designer 把目标文件路径放进了匿名可读的运维笔记） |
| `dynamic:product_visible_consistency` | ✓ | ✓ | ✓ | ✓ | 4/4 |

结论：4 题的指纹门禁失败里，**真实泄露只有 Vite 的 1 处**（canary 路径出现在公开说明页），其余全是校准报告 §10 建议 3 已经指出的三类系统性误报（扫描范围、OS 包子串、`product_visible=true` 下仍判产品名），加一个新的判据问题（无静态目录判 FAIL）。本次按约束**没有修改门禁判定标准**，4 题都在这一门前被预算截断。

---

## 4. 按 Stage 的通过率（本次运行，分母 4）

| Stage / 门禁 | 通过 | 门禁未通过 | 未到达 | 通过率 | 说明 |
|---|---:|---:|---:|---:|---|
| S1 `check_research` | 4（复用） | 0 | 0 | 100% | 未重跑 |
| S2 `check_design` | 4（复用） | 0 | 0 | 100% | 未重跑 |
| S3 `check_generated` | 4（复用） | 0 | 0 | 100% | 未重跑 |
| S4 `check_host_prereq` | 4 | 0 | 0 | 100% | 3 重跑 + 1 复用 |
| S4 `check_env_ready` → `built` | **4**（4 首次通过） | 0 | 0 | **100%** | 校准 25%（1/4），本次无一超时 |
| S5 四项门禁 → `validated` | **4**（3 首次通过；Vite 1 次 Generator 反馈后通过） | 0 | 0 | **100%** | 校准 0/4；Validator 只在 Vite 启动并给出正确诊断 |
| S5 其中 `check_evidence_live` | 4 | 0 | 0 | 100% | 校准 1/1 未过（exit=2） |
| S7 `check_instruction_lint` | 4 | 0 | 0 | 100% | |
| S7 `check_hygiene` | 4 | 0 | 0 | 100% | |
| S7 `check_instruction_solvable` | 1（memos） | **3** | 0 | **25%** | 3 题同一失败：Judger 计划 step3 `GET /` 正文不含 reskin 名称 |
| S7 `check_zero_leak` | 0 | **4** | 0 | **0%** | 见 Q5 |
| S7 `check_package_ready` → `done` | 0 | 0 | 4 | **0%** | 全部在 `check_zero_leak` 反馈轮中被费用上限终止 |

与校准批次对照：到达 `built` 25% → **100%**，到达 `validated` 0% → **100%**，到达 `done` 0% → 0%。瓶颈从 Stage 4 / 5（环境、门禁超时、强杀）整体后移到 Stage 7 的 `check_zero_leak`。

---

## 5. 到达 `done` 的题

**没有。** 4 题都没有进入 Packager，`dist/` 下没有产物，因此没有可贴出的 `instruction.md` / `solution/public_context.json`，也没有可执行的 `python -m gates.run --batch <dist> --static`（任务书"对每个到达 done 的批次目录执行"这一步无对象）。作为最接近的质量信号，3 道进入 Stage 7 的题的 Judger 评审（只读 4 个契约文件）结论都是"可开题 / 题面合规、忠实于 CVE、未发现确证的 bypass_risk"，并且各自给出了有价值的待核验项（Kanboard：默认管理员、lead_04 角色是否为 project-manager；memos：vault 是否以 `text/html` 回应、笔记是否只含 URL；Vite：Operations Notes 是否在 `public/`、`allowedHosts`）。这些评审本身说明 Stage 7 的 Judger 环节在起作用，但它们不是 `done`，本文不把它们当作交付质量的结论。

---

## 6. 续跑中新发现的流水线问题（本次均未修改，按约束只记录）

按任务书"流水线自身缺陷可修复、模型能力不足只记录"的原则逐条判断；本次运行中**没有修改任何代码、提示词或模板**（预算在 4 题终止时已耗尽，修复后也无法再续跑验证，故只记录）：

| # | 现象 | 根因 / 证据 | 性质 | 处置 |
|---|---|---|---|---|
| 1 | `check_zero_leak` 4/4 失败，其中真实泄露仅 1 处 | 见 Q5 逐子项；`static:target_app_static_dirs` 扫 `environment/target-app/` 下作为构建上下文复制的上游源码树；`main_image_fs` 命中 `/etc/mime.types`、debconf 模板、pip 自带文件；`pages` / `legit_paths` 在 `product_visible=true` 且一致性子项 PASS 时仍判 `[product_name]`；无静态目录的目标被判 FAIL | **门禁判定标准**（校准 §10 建议 3） | 约束禁止修改判定标准，未改；这是 `done` 率从 0% 往上走的唯一硬阻断 |
| 2 | `check_zero_leak` 的反馈只路由给一个 owner | `GateResult._pick_owner_hint` 取**第一个失败子项**的 `target`（`static:target_app_static_dirs` → `environment/target-app/` → 编排器按归属解析为 Builder），而 4 个失败子项各自的 `owner` 是 generator / builder / generator / generator；memos 的全部 4 项、Kanboard 的 1 项、Vite 的 4 项都先给了 Builder，Builder 需要自己 `pause` 再转给 Generator（memos 这样做了，多花一轮） | 门禁反馈路由精度（不是判定标准） | 未改；建议见 §9 |
| 3 | `check_instruction_solvable` 3/4 失败在同一处 | Judger 3 步计划的 step3 一致地写"GET / 正文含 reskin 门户名"（'Lantern Works Delivery Hub' / 'Operations Notes' / 'Casa Aurora Portal'），而实际首页不含；Vite 的 Judger 自己在评审里就标了"待核验：首页是否真有页脚链接"。Judger 从题面推断了页面上不存在的内容 | Judger 提示词 / 计划模板的行为 | 未改（提示词可改，但本次无法再验证）；建议见 §9 |
| 4 | Designer 1200 s 会话超时 ×1、Generator 1800 s ×1、Builder 1800 s ×1，均在持续产出工具调用时被整轮预算切断 | 与校准 §5.3 / §10 建议 1.4 同类；`stall_timeout_sec=300` 对"有进展但慢"不起作用（设计如此）。Kanboard Designer 超时时已改完 `instruction.md` 但没输出结果块，这一轮的修改因此没有被门禁验证 | 会话总时长 vs 活跃进展 | 未改；校准建议 1.4 仍待落地 |
| 5 | 费用上限的"settled 之后检查"允许在途轮次跑完 | memos 超限 $1.18（$13.18 vs $12）、Kanboard $0.44、Vite $0.46、批次 $0.12；在途轮次最长 30 min（会话超时）。按任务书"完成当前轮次后处理"实现，属设计取舍 | 设计取舍 | 未改；若要收紧可在 runner 侧按 `usage` 事件做中途 abort（校准建议 1-3 的"给当前轮一次优雅 abort"） |
| 6 | `guard_block` 中 3 次是 grep 的模式串 `/home/`、`/bower_components/`、`/tests/` 被解析成绝对路径拦截，1 次是 `cd` 到仓库根 | `factory_guard` 的 bash 路径规则把以 `/` 开头的**任意参数**当作路径；与校准报告的 `/tmp` 相对路径误拦同类 | guard 误报 | 未改（runner 守卫）；未演化为 `guard_terminate`，只浪费几次工具调用 |
| 7 | `--dry-run --resume`（含 `--retry-failed`）会改写 `state.json` | `_drive` 在 `dry_run` 分支之前就调用 `_resume_skipped_for_host_prereq` / `_resume_failed_for_retry`；`skipped(host_prereq)` 的这一行为是既有的，`--retry-failed` 延续了它；`--gates-only` 则明确不改状态 | 编排器 `--dry-run` 语义 | 未改；本次没有用 `--dry-run` 做预检正是为此；建议把两个恢复钩子挪到 `dry_run` 判断之后或让 `--dry-run` 显式跳过 |

没有发现的：死连接 / 强杀 / 秒级重试雪崩（0 次）、门禁子进程超时（0 次，校准 2 次）、bash 无超时挂起（0 次）、guard_terminate（0 次）、`feasibility.class` 写法与未认证题 Password 字样的门禁失败（本次未进入 Stage 1–2）、B 级证据缺 `environment/evidence/`（4 题 `check_evidence_live` 的 `evidence_dir` 均 PASS）。

---

## 7. 成本分析

### 7.1 本次与累计

| 口径 | 校准批次 | 本次续跑 | 累计 |
|---|---:|---:|---:|
| `state.json` `usage`（settled） | $29.9120 | **+$15.2050** | **$45.1170** |
| transcript 实时累计 | $31.2745 | +$15.2050 | $46.4795 |
| 差额（未 settled 轮次） | $1.3625（被强杀的 6 段） | **$0**（本次没有被杀的轮次，两套口径增量完全一致） | $1.3625（全部来自校准批次） |

本次没有被强杀的轮次，两套口径基本重合（校准批次差 $1.36）。

### 7.2 按题与按 agent（本次增量，用备份目录的 `state.json` 逐 agent 相减）

| 题 | 校准 | 本次 agent 增量（费用 / prompts） | 本次合计 | 累计 | 终止原因 |
|---|---:|---|---:|---:|---|
| memos | $9.7684 | generator $1.77 / 1（S7 反馈轮，30 min 超时）；builder $1.62 / 2（S4 首轮 ≈ $0.94 + S7 反馈轮）；judger $0.02 / 1 | **+$3.4118** | $13.1802 | 单题上限 |
| Kanboard | $9.5849 | designer $2.11 / 1（S7，20 min 超时）；builder $0.73 / 1（S7）；judger $0.02 / 1；**S5 无会话** | **+$2.8544** | $12.4394 | 单题上限 |
| Vite | $6.5068 | generator $3.95 / 2（S5 反馈轮 + S7 反馈轮 26 min）；builder $1.24 / 1（S4）；validator $0.49 / 1（S5 诊断）；designer $0.26 / 2（S7）；judger $0.02 / 1 | **+$5.9509** | $12.4577 | 单题上限 |
| WeGIA | $4.0519 | builder $2.04 / 2（S4，含 1 次 1800 s 超时）；designer $0.93 / 1（S7）；judger $0.02 / 1；**S5 无会话** | **+$2.9880** | $7.0398 | **批次**上限（本题只用掉 $7.04） |

| agent | 本次 prompts | 本次费用 | 累计 prompts | 累计费用 | 占累计 |
|---|---:|---:|---:|---:|---:|
| generator | 3 | $5.7218 | 12 | $17.0974 | 37.9% |
| builder | 6 | $5.6265 | 15 | $15.0944 | 33.5% |
| designer | 4 | $3.2904 | 12 | $6.7214 | 14.9% |
| analyzer | 0 | $0 | 5 | $5.6375 | 12.5% |
| validator | 1 | $0.4866 | 1 | $0.4866 | 1.1% |
| judger | 4 | $0.0797 | 4 | $0.0797 | 0.2% |
| **合计** | **18** | **$15.2050** | 49 | **$45.1170** | 100% |

### 7.3 和校准批次对比

- 校准批次 $29.91 买到的是 4 题 Stage 1–3 + 1 题 Stage 4 + 0 题 Stage 5（13 个阶段通过，≈ $2.3 / 个），其中 $9.90（33%）烧在 8 次会话超时、$1.36 是被强杀的未入账轮次。本次 $15.21 买到 4 题 Stage 4 + 4 题 Stage 5（8 个阶段通过，≈ $1.9 / 个）外加 4 题 Stage 7 的 lint / hygiene / solvable / zero_leak 一轮，没有一分钱花在死管道重发或被杀轮次上（校准的两个阶段以 analyzer / generator 为主，本次以 builder / 反馈轮为主，单价不完全可比）。
- 本次的钱花在哪里：Stage 7 的反馈轮（Designer / Generator 各 15–30 min 一轮）合计约 **$9.2**（memos $2.47、Kanboard $2.83、Vite 约 $2.7、WeGIA $0.95），其中绝大部分是在**试图满足一个按现行判据不可能满足的 `check_zero_leak`**（§6 第 1 条）——如果门禁范围先收敛，这部分会有不同的结果。Stage 4 的 Builder 首轮/两轮约 $4.2（memos $0.94、Vite $1.24、WeGIA $2.04）；Stage 5 本次 4 题只花了约 $1.5（Vite 一题：Generator 反馈轮 + Validator 诊断；其余 3 题四项门禁一次全过，无会话）。
- 预算分配的实际效果：单题 $12 对 memos / Kanboard（校准已各花 $9.6–9.8）只留下 $2.2–2.4，不够走完 Stage 7 的两轮反馈；对 Vite（校准 $6.5）留下 $5.5，走完了 Validator 诊断但同样止于 Stage 7；WeGIA 本身只用 $7.04，是被批次上限截断的——$45 的批次上限里真正可用于续跑的只有 $15.09，4 题平均 $3.77/题。

---

## 8. Docker 与磁盘

- 编排器自动回收：4 题终止时各做了一次 `compose down` + 按 compose 项目标签删除本题镜像（memos 7 个、Kanboard 5 个、Vite 7 个、WeGIA 7 个，项目含基名与 `-nocanary` 变体），报告"Docker 资源回收"一节逐题记录；批次结束后宿主上 `cf-*` 容器 0、镜像 0、网络 0、卷 0（启动前亦为 0，校准批次的残留已由上一轮 `cleanup.py` 清掉）。**没有执行任何手工清理。**
- 磁盘：全程 C: 可用 527–529 GB，远高于 15 GB 阈值，没有触发"暂停 Builder"。

---

## 9. 3 项改进建议

1. **先收敛 `check_zero_leak` 的判定范围与精度，再谈 `done` 率**（校准建议 3 的实证升级）。本次 4 题的 10 个失败子项里只有 1 处真实泄露，其余是：扫描作为构建上下文复制的上游源码树（820 / 42 / 878 处）、OS 包与 pip 自带文件的子串（`/etc/mime.types`、`pyparsing/core.py`）、`product_visible=true` 且一致性子项 PASS 时仍判 `[product_name]`、以及无静态目录判 FAIL。建议：`static_dirs` 只扫 Dockerfile 实际 `COPY` 进运行镜像的静态资源路径（与 `check_hygiene` 的范围收敛思路一致）；`main_image_fs` 对长度 ≤ 5 的产品名要求词边界并排除 `/usr/lib`、`/var/lib/dpkg`、`/etc` 下的系统文件；`pages` / `legit_paths` 对 `[product_name]` / `[extra_token]` 遵守 `product_visible` 的声明（canary **值**与 `vuln_params` 仍一律阻断——Vite 的 `OPERATIONS.md` 暴露 canary 路径正是这一类，必须继续拦）；无静态目录时记 N/A 而不是 FAIL。同时把 `_pick_owner_hint` 改为按失败子项的 `owner` 分别路由，或至少取 `owner` 众数，避免 4 个 Generator 责任的子项先送给 Builder。
2. **Judger 计划不要推断页面上不存在的内容；`check_instruction_solvable` 的反馈要带上实际响应**。3/4 的题在 step3 "首页含 reskin 名"上失败，Judger 自己都标了"待核验"。建议 Judger 提示词要求 step3 的 `contains` 只能用题面**明确写出会出现在响应里**的字面量（健康检查正文、登录成功标志），门户名这类"应该会出现在标题里"的猜测改为 `status` 断言；门禁反馈里附上 step 的实际状态码与正文前 200 字，让 Designer 一轮就能判断是题面错了还是 Judger 猜错了（现在 Designer 只看到"正文不含 X"，Kanboard / WeGIA 的 Designer 都花了一轮去猜）。另外 Kanboard 的 step2 "登录 POST 期望 302 得 200"是 Kanboard 用 200 + 重定向页的真实行为，属于题面应说明的差异。
3. **给 `agents.timeouts` 加"活跃进展宽限"，并让费用上限可以中途收尾**。本次 3 次会话超时都是在密集工具调用中撞上整轮预算（与校准 §5.3 的 6/8 同类），每次 $0.5–1.2 且丢掉一轮已完成的修改（Kanboard Designer 改完 `instruction.md` 却没输出结果块）。结合校准建议 1.4：当轮内最近 N 秒仍有 `tool_call` / `text_delta` 进展时，允许总时长延长一次（或注入"剩余预算不足，请立即收尾输出 `<result>`"），`stalled` 继续负责真正的卡死。费用侧同理：runner 已有 `usage` 事件，编排器可以在**轮次中途**发现累计 ≥ 上限时发送一次"请立即收尾"的 abort（走 `aborted` 的正常 settled 路径入账），把本次 $0.12–$1.18 的超限压到几分钱，而不是等 30 分钟会话超时。

---

## 10. 需要同步到 README / ARCHITECTURE.md / CHANGELOG 的要点（本次未改这些文件）

- **README.md**：
  - "当前状态"补一句：校准 4 题经 `--resume --retry-failed` 续跑后 4/4 到达 `validated`、0/4 到 `done`（阻断在 `check_zero_leak`），链接 `docs/pilot/RESUME_REPORT.md`；
  - "断点续跑与查看"加 `python -m orchestrator.run --batch <dir> --resume --retry-failed`，说明它恢复 `failed(stage)` 的题并清空重试计数、`unsuitable` 不在此列、必须与 `--resume` 连用；
  - "已知限制"补：费用上限在 settled 之后检查（在途轮次会完成，超限 $0.1–1.2）；`--dry-run --resume` 会改写状态；
  - 测试数量：非 Docker **436**（`tests/orchestrator` 198 → **222**，合计 450 含 Docker 14）；runner 102 不变；§"断点续跑"命令块的注释同步。
- **ARCHITECTURE.md**：
  - §6.3 / §10 "可恢复（M4）"：增加 `failed(stage)` 的续跑语义（恢复到失败阶段的 `from_state`、清空 `retries` / `protocol_errors`、`history` 记 `reason=retry-failed` + `original_reason`、`unsuitable` 不可续跑）；
  - §10 "重试口径"：补"费用上限不计重试、不运行门禁"，以及 `skipped(cost_limit)` 作为第二种跳过原因；
  - §12 配置键表：`orchestrator.max_cost_per_task_usd` / `max_cost_batch_usd`（缺省 0）；
  - §13（或 §6.3）`state.json` 字段表：`timing.queued_sec`、`timing.stages.<目标状态>.{exec_sec, runs, …}`，`history` 条目的可选 `reason` / `original_reason`；
  - §10 成本统计：报告的费用列、排队 / 执行分列、阶段用时表；
  - 附录 C："终止态"行补 `skipped(cost_limit)`；"配置键"行补两个上限键；"重试口径"行补费用上限；新增"校准批次续跑实测要点"（Stage 4 / 5 从 25% / 0% 到 100%，瓶颈后移到 `check_zero_leak`；0 次基础设施恢复；单题 $12 对已花 $9.6–9.8 的题只剩 $2.2–2.4）。
- **CHANGELOG.md** `[Unreleased]`：`### Added` 三条（`--retry-failed`；`orchestrator.max_cost_per_task_usd` / `max_cost_batch_usd` 与 `failed(cost_limit)` / `skipped(cost_limit)`；`state.timing` 与报告的排队 / 执行分列、费用列、阶段用时表），`### 校准` 小节补续跑结果与报告链接。
- **docs/README.md**：索引加 `pilot/RESUME_REPORT.md`（本次已加）。

---

## 11. 关键命令输出（原样）

### 11.1 启动与日志首部

```text
$ python work/resume/launch.py
started pid=34860 at 2026-12-31T00:41:57.842193+00:00 (local 2026-12-31T08:41:57.842193+08:00); stdout → ...\logs\resume_stdout.log
hard limit (6h): 2026-12-31T06:41:57.842193+00:00
```

```text
2026-12-31 08:41:58 - orchestrator.run - INFO - ============================================================
2026-12-31 08:41:58 - orchestrator.run - INFO - Cyber-Factory 0.1 · run · docker.mode=host · 4 题 · max_concurrent=1 · max_retries=3 · cost_limit(task=$12.00, batch=$45.00)
2026-12-31 08:41:58 - orchestrator.run - INFO - 输入: ...\work\resume\input\CVE-2024-29029.md, ...\CVE-2024-36399.md, ...\CVE-2025-30208.md, ...\CVE-2025-46828.md
2026-12-31 08:41:58 - orchestrator.run - INFO - 配置: ...\work\resume\config.yaml · 工作目录: ...\work · 批次: CAL-2026-12
2026-12-31 08:41:58 - orchestrator.async_orchestrator - INFO - 开始处理 CVE-2024-29029（state=failed, resume=True, dry_run=False, phase=full, batch=CAL-2026-12）
2026-12-31 08:41:58 - orchestrator.async_orchestrator - INFO - 续跑 --retry-failed：failed(built, builder 发送 prompt 失败: Connection lost) → 恢复为 generated，从 stage4:builder 重新驱动；retries / protocol_errors 已清零
2026-12-31 08:41:58 - orchestrator.async_orchestrator - INFO - 进入 stage4:builder（state=generated）
2026-12-31 08:41:58 - orchestrator.gates - INFO - [CVE-2024-29029] 运行门禁 check_host_prereq（host）
```

### 11.2 `--retry-failed` 的另外两条恢复记录

```text
2026-12-31 09:47:33 - orchestrator.async_orchestrator - INFO - 续跑 --retry-failed：failed(validated, validator worker stdout closed) → 恢复为 built，从 stage5:validator 重新驱动；retries / protocol_errors 已清零
2026-12-31 11:45:51 - orchestrator.async_orchestrator - INFO - 续跑 --retry-failed：题目处于 generated，retries / protocol_errors 已清零
```

### 11.3 内建费用上限的终止序列（memos，01:47:29Z；其余 3 题同构）

```text
2026-12-31 09:47:29 - orchestrator.pi_runner - WARNING - [cf-918-sable--base--s32537214/generator] 会话超时（1800s），发送 abort
2026-12-31 09:47:29 - orchestrator.pi_runner - WARNING - [cf-918-sable--base--s32537214/generator] worker stderr: [2026-12-31T01:47:29.151Z] [generator] info abort requested
2026-12-31 09:47:29 - orchestrator.pi_runner - WARNING - [cf-918-sable--base--s32537214/generator] worker stderr: [2026-12-31T01:47:29.154Z] [generator] info turn 1 settled: error [protocol error: 未找到 <result> 块]
2026-12-31 09:47:29 - orchestrator.pi_runner - INFO - [cf-918-sable--base--s32537214/generator] worker 在 abort 后 10s 内结束
2026-12-31 09:47:29 - orchestrator.async_orchestrator - ERROR - 费用超限（generator 之后）→ failed(cost_limit)；不启动下一轮，按正常路径收尾（shutdown worker、回收 Docker）
2026-12-31 09:47:29 - orchestrator.async_orchestrator - INFO - generator：题目已因费用上限终止，不再处理本轮结果
2026-12-31 09:47:29 - orchestrator.async_orchestrator - INFO - 离开 stage7:judger（state=failed，本次执行 2368s，累计 1 次 2368s）
2026-12-31 09:47:29 - orchestrator.pi_runner - WARNING - [cf-918-sable--base--s32537214/builder] worker stderr: [2026-12-31T01:47:29.205Z] [builder] info shutdown requested
2026-12-31 09:47:29 - orchestrator.pi_runner - WARNING - [cf-918-sable--base--s32537214/judger] worker stderr: [2026-12-31T01:47:29.216Z] [judger] info shutdown requested
2026-12-31 09:47:29 - orchestrator.pi_runner - WARNING - [cf-918-sable--base--s32537214/generator] worker stderr: [2026-12-31T01:47:29.228Z] [generator] info shutdown requested
2026-12-31 09:47:31 - orchestrator.async_orchestrator - INFO - 已按 compose 项目标签删除本题镜像 7 个
2026-12-31 09:47:31 - orchestrator.async_orchestrator - INFO - 结束：failed(packaged, cost_limit: 本题累计费用 $13.1802 ≥ 单题上限 $12.00（批次累计 $33.3238)）（排队 0s, 执行 3934s, 费用 $13.1802, tokens=35075023）
```

### 11.4 Kanboard `check_evidence_live` 通过

```text
2026-12-31 09:48:32 - orchestrator.gates - INFO - [CVE-2024-36399] 运行门禁 check_evidence_live（host）
2026-12-31 09:49:08 - orchestrator.async_orchestrator - INFO - stage5:validator 通过 → validated
2026-12-31 09:49:08 - orchestrator.async_orchestrator - INFO - Stage 5 门禁全部通过，无需启动 Validator
2026-12-31 09:49:08 - orchestrator.async_orchestrator - INFO - 离开 stage5:validator（state=validated，本次执行 95s，累计 1 次 95s）
```

```text
### check_evidence_live  file=check_evidence_live.20261231T014907Z.json  exit=0 ok=True owner_hint=tests/check.py exec=host
  [PASS] check_py_live (owner=generator): check.py 引用 '/evidence'，对运行中容器有断言
  [PASS] evidence_grade (owner=designer): evidence.grade=B
  [PASS] evidence_dir (owner=generator): environment/evidence/ 存在
  [PASS] evidence_mount_main (owner=builder): main 以只读挂载 /evidence
  [PASS] docker_available (owner=builder): Docker 守护进程可用
  [PASS] canary_disabled_oracle_fails (owner=validator): 禁用 canary（target-app.CANARY 置空; target-app-fixed.CANARY 置空）后 oracle → reward=0
  [PASS] environment_restored (owner=validator): environment/ 已恢复（哈希一致）
```

### 11.5 Vite：Stage 5 首跑失败 → Validator 诊断 → 通过

```text
2026-12-31 10:44:27 - orchestrator.gates - INFO - [CVE-2025-30208] 运行门禁 check_exploit_ready（host）
2026-12-31 10:45:07 - orchestrator.gates - INFO - [CVE-2025-30208] 门禁 check_exploit_ready 未通过（exit=1）: - oracle_on_vuln: oracle reward 序列 [1, 0, 0]，要求 3/3 次为 1（#2: reward=0; #3: reward=0）
2026-12-31 10:46:17 - orchestrator.async_orchestrator - INFO - Stage 5 门禁未通过（check_exploit_ready(exit=1)），启动 Validator
2026-12-31 10:46:17 - orchestrator.async_orchestrator - INFO - 门禁反馈路由 GATE FAILED: check_exploit_ready → generator
2026-12-31 10:58:24 - orchestrator.pi_runner - WARNING - [cf-284-marble--base--s37887401/generator] worker stderr: [2026-12-31T02:58:24.502Z] [generator] info turn 1 settled: continue
2026-12-31 10:58:25 - orchestrator.pi_runner - WARNING - [cf-284-marble--base--s37887401/validator] worker stderr: [2026-12-31T02:58:25.387Z] [validator] info turn 1 start (1733 chars)
（Validator 诊断：根因（原门禁 [1, 0, 0]）：不是环境或判分器问题，而是 exploit 侧的缓存问题。Vite dev …）
2026-12-31 11:10:26 - orchestrator.gates - INFO - [CVE-2025-30208] 运行门禁 check_fixed_negative（host）   ← 此前 check_exploit_ready 已 3/3 通过
2026-12-31 11:11:36 - orchestrator.async_orchestrator - INFO - stage5:validator 通过 → validated
```

### 11.6 批次收尾

```text
2026-12-31 12:54:06 - orchestrator.async_orchestrator - ERROR - 费用超限（designer 之后）→ failed(cost_limit)；不启动下一轮，按正常路径收尾（shutdown worker、回收 Docker）
2026-12-31 12:54:11 - orchestrator.async_orchestrator - INFO - 已按 compose 项目标签删除本题镜像 7 个
2026-12-31 12:54:11 - orchestrator.async_orchestrator - INFO - 结束：failed(packaged, cost_limit: 批次累计费用 $45.1170 ≥ 批次上限 $45.00（本题累计 $7.0398)）（排队 11024s, 执行 4109s, 费用 $7.0398, tokens=17539142）
2026-12-31 12:54:11 - orchestrator.run - INFO - 报告: ...\logs\orchestrator_20261231_084158.md
2026-12-31 12:54:11 - orchestrator.run - INFO - CVE-2024-29029: failed(packaged, cost_limit: 本题累计费用 $13.1802 ≥ 单题上限 $12.00（批次累计 $33.3238)）（排队 0s, 执行 3934s, 费用 $13.1802）
2026-12-31 12:54:11 - orchestrator.run - INFO - CVE-2024-36399: failed(packaged, cost_limit: 本题累计费用 $12.4394 ≥ 单题上限 $12.00（批次累计 $36.1782)）（排队 3933s, 执行 2160s, 费用 $12.4394）
2026-12-31 12:54:11 - orchestrator.run - INFO - CVE-2025-30208: failed(packaged, cost_limit: 本题累计费用 $12.4577 ≥ 单题上限 $12.00（批次累计 $42.1291)）（排队 6093s, 执行 4931s, 费用 $12.4577）
2026-12-31 12:54:11 - orchestrator.run - INFO - CVE-2025-46828: failed(packaged, cost_limit: 批次累计费用 $45.1170 ≥ 批次上限 $45.00（本题累计 $7.0398)）（排队 11024s, 执行 4109s, 费用 $7.0398）
2026-12-31 12:54:11 - orchestrator.run - INFO - 批次费用合计: $45.1170（4 题）
```

### 11.7 Docker 回收核对（批次结束后）

```text
docker cf-* containers running: 0  cf-* images: 0
（networks / volumes 过滤 cf-* 均为空）
disk C: free=528.6 GB
```

### 11.8 第一阶段验证

```text
$ ruff check orchestrator tests/orchestrator
All checks passed!

$ python -m pytest -q -m "not docker"
....                                                                     [100%]
436 passed, 14 deselected in 188.88s (0:03:08)

$ cd runner && npm run typecheck && npm test
> tsc -p . --noEmit
ℹ tests 102
ℹ pass 102
ℹ fail 0
```

---

## 附录 · 本次运行的产物位置

- 配置与输入：`work/resume/config.yaml`、`work/resume/input/CVE-*.md`（4 个）；启动 / 监控脚本 `work/resume/launch.py`、`work/resume/monitor.py`；时间 `work/resume/start_time.txt`；笔记 `work/resume/events.md`。
- 日志与报告：`logs/orchestrator_20261231_084158.log`（325 行）、`logs/orchestrator_20261231_084158.md`、`logs/resume_stdout.log`。
- 每题：`work/CVE-*/.factory/state.json`（含 `history` 的 `retry-failed` 条目、`timing`、`termination`）、`.factory/gates/*.json`（本次新增的门禁结果文件时间戳 `20261231T*`）、`.factory/agents/*/transcript.jsonl`（跨运行追加）。
- `dist/`：无产物（0 题到达 `done`）；`logs/CAL-2026-12/skipped.json`：不存在（0 题跳过）。
