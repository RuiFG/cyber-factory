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
| `script_executor.py` | 所有 Docker 调用集中于此：`docker compose -p <prefix><task_id>`、main 容器内执行、`reward.txt`、reset、oracle / noop 原语 | 改造上游（MIT） |
| `gates.py` | `GateRunner` 协议、`SubprocessGateRunner`（`python -m gates.run --task <dir> --gates <gate>`）、`FakeGateRunner` | 新写 |
| `prompts.py` | 各阶段发给会话的第一条用户消息 | 新写 |
| `async_orchestrator.py` | 状态机、并发 / 限流 / 超时、重试、反馈路由、断点续跑、成本统计 | 新写（参考上游并发框架思路） |
| `packager.py` | Stage 7 打包脚本（无 LLM） | 新写 |
| `report.py` | `logs/orchestrator_<ts>.{log,md}`、`--list`、`--export-transcripts` | 新写 |
| `demo.py` | `--fake-workers` 演示脚本 | 新写 |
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
- **跳过（§13）**：`skipped(host_prereq)`，与 `unsuitable` / `failed` 并列但**不计入失败**。Stage 4 的 `check_host_prereq` 返回退出码 2（无法判定）时，记录 `skip_reason`、宿主事实（cgroup 版本、CPU 数、内存、`docker info`）与 task.toml `[host]` 的要求及未满足项；Stage 4–6 依赖 Docker 的门禁（`check_env_ready`、`check_exploit_ready`、`check_fixed_negative`、`check_no_bypass`、`check_evidence_live`、`check_rung_delta`）直接记为 SKIP（`attempts=0`，不重试），不启动 Builder / Validator；题目不进入 `dist/`。批次结束后清单写入 `logs/<batch>/skipped.json`（task_id、CVE、skip_reason、宿主事实、所需前置条件、未满足项），报告 md 中单列。

`state.json`（`work/<CVE-ID>/.factory/state.json`）主要字段：`task_id`、`state`、`rung`、`retries`、`feedback_depth`、`history`、`stage_fingerprint`、`gate_results`（每条含 `skipped` / `detail`）、`models`（每个会话的 provider/model）、`usage`（每 agent token 与耗时）、`rungs`、`termination`、`skip`（跳过原因、宿主事实、前置条件）。

> 工作目录按 CVE 编号命名（`work/CVE-YYYY-NNNNN/`）：`task_id` 中的 `task_slug` 在 Stage 2 之后才由 Designer 产出，而会话 `cwd` 不能中途搬迁。`task_id` 记录在 `state.json`，并用作交付包目录名。

## 3. 并发、限流、超时、重试

| 机制 | 配置 | 行为 |
|---|---|---|
| 全局并发 | `orchestrator.max_concurrent_tasks` | 同时处理的题数（`asyncio.Semaphore`） |
| 每类 agent 并发 | `agents.limits.<agent>` | 每类会话同时 prompt 的数量（每次 `prompt()` 持有信号量） |
| 运行门禁并发 | `agents.limits.builder + validator` | 需要容器的门禁子进程并发槽位 |
| 超时 | `agents.timeouts.<agent>` | `PiWorker.prompt` 到时发送 `abort`（runner 中止本轮并输出 `aborted=true` 的 `settled`），等待 `orchestrator.abort_grace_sec`（默认 10 秒）后仍无 `settled` 则 `kill`；记为一次失败 |
| 危险命令 | — | worker 报告 `guard_terminate`（`factory_guard` 规则 4）时本轮作废，记为一次失败并提示 agent 重新继续 |
| 重试 | `orchestrator.max_retries` | 失败（门禁未过 / error / 超时）计一次；超过上限 → `failed(stage, reason)` |
| 反馈深度 | `orchestrator.max_feedback_depth` | `pause` 路由次数；超过 → `failed(stage, feedback depth exceeded)` |

发给 builder / validator / hardener 的**每一轮** prompt 都以 `compose 项目名：<docker.compose_project_prefix><task_id>` 开头（task_id 取 `state.json` 当前值：Stage 2 之前为 CVE 编号，之后为 `cf-...`），并提示 `docker compose -p`、`docker run --name <task_id>-*` 的作用域要求——`worker-config.json` 位于 `.factory/agents/` 下，agent 读不到，只能在提示文本中给出。

## 4. 反馈路由

1. worker 每轮结束写 `.factory/agents/<agent>/<agent>-res.xml`：
   `<result><status>continue|pause|error</status><message><![CDATA[...]]></message><target_file>相对路径</target_file><reason><![CDATA[...]]></reason></result>`
   （也兼容上游 `<feedback><file><name/><reason/></file></feedback>`）。
2. `pause` → `FileStateManager.find_owner(target_file)` 按 `ownership.json` 找创建者（查不到时按静态规则兜底：`instruction.md` → designer，`solution/`、`tests/` → generator，`environment/` → builder，`research/` → analyzer）。
3. 向创建者**常驻会话**发送反馈；创建者 `continue` 后向暂停者发送"已修复，请继续"；创建者再次 `pause` 时递归路由，受 `max_feedback_depth` 限制。
4. 门禁失败时：结果 JSON 的 `owner_hint` + `ownership.json` 决定去向。属于其它 agent 的文件先路由给创建者（计入反馈深度），再把"已修复"与本 agent 负责的失败项一起反馈给本阶段 agent。

## 5. 与其他工作包的接口

| 接口 | 约定 | 编排器侧 |
|---|---|---|
| 门禁入口 | `python -m gates.run --task <dir> --gates <g1,g2>`；退出码 `0/1/2`；结果写 `<dir>/.factory/gates/<gate>.<ts>.json`（整包检查写 `logs/<batch>/gates/`） | `SubprocessGateRunner`（带超时；子进程崩溃 / 模块缺失按无法判定处理） |
| Worker | `node runner/agent_worker.ts --agent <a> --task-dir <d> --config <json>`（`runner/protocol.ts`、`docs/RUNNER.md`）：入站 `prompt` / `abort` / `shutdown`；出站 `ready` / `log` / `event`（`tool_call`、`tool_result`、`text_delta`、`agent_settled`、`usage`、`guard_block`、`guard_terminate`）/ `settled`（`status`、`res_xml`、`last_text`、`usage`、`turn_usage`、`turn`、`aborted`、`target_file`） | `PiWorker`；`--config` 内容为 `{provider, model, thinking, prompts_dir(绝对路径), proxy?, web_search_url?, task_id, api_key?}`；模型凭据不写入工作目录，经子进程环境变量 `CYBER_FACTORY_API_KEY`（取 `models.api_key` 或同名环境变量）传递；Node < 22.18 自动加 `--import tsx`；成本统计优先读 `turn_usage`；`guard_terminate` → 本轮作废并计一次失败 |
| canary | `hmac_sha256(key=utf8(str(seed)), msg=utf8(task_slug))` | `packager.compute_canary`，写入真值 `cve_mapping.json` |
| Rung 变体 | `rungs/<rung_id>/{environment/,reference_exploit.py}`；交付目录 `<task_slug>--<rung>--s<seed>` | `Packager._build_variant` |
| Judger 记录 | `.factory/agents/judger/plan.json`、`review.md` | 由 runner 从 `<plan>` / `<message>` 落盘，编排器**不生成**；`plan.json` 的 `steps` 为空或带 `_error` 时视为需要重跑 Judger（计入重试）；`review.md` 作为质量评审记录，含 `bypass_risk` 时写入 `state.json.notes` |
| 阶段 → 门禁 | 见 `models.STAGES` | Stage 4 先跑 `check_host_prereq`（只记录，结果进 manifest 的 `host_prereqs`：exit 0 → `satisfied: true`，exit 1 → `false`，exit 2 → 省略 `satisfied` 并给 `skip_reason`） |
| manifest | `schemas/shipment.schema.json` | `Packager.validate_manifest` 写出前用 jsonschema 校验；`tasks[].cyber_factory` 只含 `cve_ref` / `evidence_grade` / `harness` / `product_visible` / `host_prereqs` / `rung`（可选 `upstream_license`），包级 `cyber_factory` 为 `factory_version` / `batch_id` / `canary_scheme` / `tasks` |
| compose profile | 调用一律显式 `--profile vuln` 或 `--profile fixed`（`fixed` 为独立服务 `target-app-fixed`），二者互斥；`--profile vault` 仅 A 级证据且 `environment/evidence/vault/` 存在；`--profile edge` 仅 `target_host == edge` 且 `environment/edge/nginx.conf` 存在 | `ScriptExecutor.compose_profiles` 推导，`normalize_profiles` 拒绝 vuln+fixed；`compose_down` 用 `--profile '*'` 清理；`reward.txt` 为准并与 `reward.json` 交叉核对 |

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
python -m orchestrator.run --cve CVE-2025-3248 --export-transcripts logs/transcripts
python -m orchestrator.run --cve CVE-2025-3248 --fake-workers        # 本地演示（见 §8）
```

其它参数：`--config <yaml>`、`--batch-id <id>`（默认 `orchestrator.batch_id` 或 `CAL-YYYY-MM`）、`--no-docker-cleanup`、`--verbose`。
退出码：有题终止于 `failed` / `unsuitable` 时为 1，否则 0。

### 6.1 断点续跑（M4）

- 每个阶段通过后把工作目录关键文件（归属表跟踪的全部文件 + `.factory/agents/*/plan.json`）的内容哈希写入 `state.json.stage_fingerprint`；每条门禁记录保存通过时的指纹。
- `--resume` 从 `state.json` 恢复状态；再次运行某门禁前先算指纹，**文件未变则复用已通过的结果**（不启动子进程），失败 / 无法判定的结果总是重跑。
- 会话不持久化：重启后按需重新创建（`worker_factory.create`），首条消息会附上"上次未通过的门禁摘要"。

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

`logs/orchestrator_<ts>.log`（logging）与同名 `.md`：每题一行（状态、各门禁首次通过时间、重试次数、token in/out/total、耗时、工作目录），另有终止原因、按 agent 的成本统计和 transcript 路径。`--export-transcripts <dir>` 把每题 `.factory/agents/<agent>/transcript.jsonl` 复制为 `<dir>/<task_id>/<agent>.jsonl` 并生成 `index.md`。

## 7. 配置项

§12 的全部键均有缺省值（见 `config.DEFAULT_CONFIG`），`config.yaml` 中出现的键深合并覆盖。编排器额外识别的扩展键（不写也可运行）：

| 键 | 缺省 | 说明 |
|---|---|---|
| `orchestrator.batch_id` | `CAL-YYYY-MM` | 批次号，决定 `dist/<batch>/` |
| `orchestrator.gate_timeout_sec` | `1800` | 单个门禁子进程超时 |
| `orchestrator.abort_grace_sec` | `10` | 超时 `abort` 后等待 `settled` 的秒数，之后 `kill` |
| `runner.command` | `node {node_flags} {script} --agent {agent} --task-dir {task_dir} --config {config}` | worker 启动命令模板（`{node_flags}` 为 Node < 22.18 时的 `--import tsx`） |
| `runner.script` | `runner/agent_worker.ts` | worker 脚本（相对仓库根） |
| `runner.python` | `sys.executable` | 门禁子进程使用的解释器 |
| `runner.web_search_url` | — | 透传给 worker 的 `web_search_url`（analyzer 的检索提供方模板） |
| `models.api_key` | 环境变量 `CYBER_FACTORY_API_KEY` | 以环境变量 `CYBER_FACTORY_API_KEY` 传给 worker 子进程（DinD 容器内没有 `auth.json` 时使用）；绝不写入 `task_dir` 下的任何文件 |

## 8. 本地演示：`FakeWorker`

不调用模型、不依赖 Docker，走完整条流水线（Intake → … → Packager → `done`）：

```bash
python -m orchestrator.run --cve CVE-2025-3248 --fake-workers --export-transcripts logs/transcripts
```

- `orchestrator.demo.demo_worker_factory()`：每个假 agent 被提示时写出该阶段应有的最小文件（研究文档、`design.json`、`solution/`、`tests/`、`environment/`、`plan.json`…），并故意留下 `__pycache__` / `reward.json` / `.env` 中的构建机路径供 Packager 清理。
- `orchestrator.demo.demo_gate_runner()`：门禁默认通过，但 `check_exploit_ready` 第一次失败，用于演示 Stage 5「门禁先行 → 启动 Validator → 修复 → 通过」。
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
├── manifest.json                 # harbor-shipment-v1.4；每个任务附 cyber_factory 段（cve_ref / evidence_grade / harness /
│                                 #   product_visible / host_prereqs / fix_ref / rung / canary / zero_leak_verified）
├── README.md · DELIVERY_SUMMARY.md · EVALUATOR_GROUND_TRUTH_MANUAL.md
├── ground_truth/
│   ├── index.json                # harbor-shipment-ground-truth-v1.4
│   └── <task_id>/                # cve_mapping.json（CVE ↔ task_id、canary 映射、修复提交）+ ground_truth.json 等
└── tasks/
    ├── <task_slug>--base--s<seed>/
    └── <task_slug>--r3--s<seed>/  # rung 变体：BASE 复制 + rungs/r3/environment 覆盖 + reference_exploit.py 替换，task.toml 元数据改写
```

Packager 自动清理（§13）：`__pycache__/`、`*.pyc`、`reward.json|txt`、`.logs/`、`fix.diff`、`.git/`、`.env` 中的构建机路径；`.factory/` 与 `rungs/` 永不进入交付包。打包后由编排器调用 `check_package_ready` 复核。

## 10. 测试

```bash
python -m pytest tests/orchestrator -q
```

82 个用例（pytest + pytest-asyncio，strict 模式；`ruff check orchestrator tests/orchestrator` 通过），覆盖 Intake 规范化、主路径到 `done`、Stage 5 门禁先行、`pause` 经 ownership 路由并回到暂停者、`owner_hint` 路由、反馈深度超限、重试耗尽 → `failed`、超时计失败、`guard_terminate` 计失败、Analyzer `error` → `unsuitable`、Hardener `error` → rung `not_applicable`、rung 变体构建、每类 agent 并发上限、`--resume` 复用门禁结果、Judger 计划非法重跑、`PiWorker` 协议 / 超时 → abort → kill / worker 配置字段、`SubprocessGateRunner` 退出码映射、`ScriptExecutor` profile 互斥与 reward 读取、Packager 输出结构（含真实 `shipment.schema.json` 校验）、Intake 复制 templates / schemas、compose 项目名提示、宿主前置条件不足 → `skipped(host_prereq)`（不启动 Validator、不消耗重试、`skipped.json` 与报告）、报告生成与 CLI 端到端。
