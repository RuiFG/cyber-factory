"""编排器状态机（ARCHITECTURE.md §6.3 / §10，M1 编排层 + M4 规模化）。

设计参考上游 ``async_orchestrator.py`` 的并发 / 限流 / 超时框架思路（本地未收录，未复制）。

- 状态机：``intake → researched → designed → generated → built → validated → [hardened] → packaged → done``；
  进入下一阶段须通过当前阶段全部适用的必需检查；提前终止记录 ``unsuitable(reason)`` / ``failed(stage, reason)``。
- Stage 5 门禁先行，失败才启动 Validator；Stage 6 先生成变体再验收；Stage 7 = Judger 评审记录 →
  相关检查 → Packager → ``check_package_ready`` → ``done``。
- 并发与限流：``max_concurrent_tasks`` 全局信号量 + ``agents.limits.<agent>`` 每类信号量；
  超时 ``agents.timeouts.<agent>``，到时 abort → 等 10 秒 → kill，记为一次失败。
- 反馈路由：解析 ``<agent>-res.xml``；``pause`` 按 ``ownership.json`` 找创建者，向其常驻会话发送反馈，
  创建者 ``continue`` 后再向暂停者发送"已修复，请继续"；``max_feedback_depth`` 计数。
- 可恢复：每阶段完成后写入 ``stage_fingerprint``，文件未变时复用已通过的门禁结果。
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Config
from .feedback_processor import (
    RESULT_STATUS_CONTINUE,
    RESULT_STATUS_ERROR,
    RESULT_STATUS_PAUSE,
    AgentResult,
    FeedbackIssue,
    FeedbackProcessor,
    FeedbackTracker,
    RouteAction,
)
from .file_state_manager import FileStateManager
from .gates import EXIT_UNDETERMINED, GateRunner, SubprocessGateRunner, load_result
from .host_facts import collect_host_facts, read_host_requirements, unmet_requirements
from .intake import default_batch_id, extract_cve_id, run_intake, work_dir_for
from .models import (
    DOCKER_AGENTS,
    STAGE_BY_NUMBER,
    STATIC_GATES,
    AgentType,
    GateOutcome,
    Settled,
    StageDef,
    TaskState,
    TaskStateData,
    Termination,
    normalize_rung,
    stage_for_state,
    utc_now_iso,
)
from .pi_runner import Worker, WorkerFactory
from .prompts import error_retry_prompt, retry_prompt, rung_prompt, stage_prompt
from .script_executor import ScriptExecutor

logger = logging.getLogger(__name__)

PHASES = ("full", "phase1", "phase2")


def failed_termination(stage: str, reason: str) -> Termination:
    """``failed(stage, reason)``。"""
    return Termination(kind="failed", stage=stage, reason=reason)


def unsuitable_termination(reason: str) -> Termination:
    """``unsuitable(reason)``。"""
    return Termination(kind="unsuitable", reason=reason)


@dataclass
class TaskRunResult:
    """单题运行结果（供报告与 CLI 使用）。"""

    cve_id: str
    task_id: str
    task_dir: Path
    state: TaskStateData
    status: str
    gate_first_pass: dict[str, str] = field(default_factory=dict)
    retries: dict[str, int] = field(default_factory=dict)
    usage: dict[str, dict[str, Any]] = field(default_factory=dict)
    duration_sec: float = 0.0
    transcripts: list[Path] = field(default_factory=list)
    dist_dir: Path | None = None
    skipped_reason: str | None = None  # 兼容字段：跳过原因（skipped 时与 state.skip["reason"] 相同）

    @property
    def ok(self) -> bool:
        return self.state.state is TaskState.DONE

    @property
    def is_skipped(self) -> bool:
        return self.state.state is TaskState.SKIPPED

    @property
    def is_failed(self) -> bool:
        """计入失败的终止：failed / unsuitable（skipped 不算）。"""
        return self.state.state in (TaskState.FAILED, TaskState.UNSUITABLE)

    def skip_entry(self) -> dict[str, Any] | None:
        """``logs/<batch>/skipped.json`` 的条目。"""
        if not self.is_skipped:
            return None
        skip = dict(self.state.skip or {})
        return {
            "task_id": self.task_id,
            "cve_id": self.cve_id,
            "skip_reason": skip.get("reason", self.state.termination.reason if self.state.termination else ""),
            "skip_detail": skip.get("skip_reason", ""),
            "host_facts": skip.get("host_facts", {}),
            "requirements": skip.get("requirements", {}),
            "unmet": skip.get("unmet", []),
            "skipped_gates": sorted(g for g, r in self.state.gate_results.items() if r.skipped),
            "at": self.state.completed_at,
        }

    def total_tokens(self) -> int:
        return int(self.state.total_usage().total_tokens)


@dataclass
class TaskContext:
    """单题的运行期上下文（会话、归属表、反馈计数器等）。"""

    task_dir: Path
    card: dict[str, Any]
    state: TaskStateData
    config: Config
    ownership: FileStateManager
    feedback: FeedbackProcessor
    sessions: dict[AgentType, Worker] = field(default_factory=dict)
    tracker: FeedbackTracker = field(default_factory=FeedbackTracker)
    transcripts: list[Path] = field(default_factory=list)
    gate_first_pass: dict[str, str] = field(default_factory=dict)
    started: float = field(default_factory=time.monotonic)
    dry_run: bool = False
    resume: bool = False
    log: logging.LoggerAdapter = field(init=False)
    _design: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        self.log = logging.LoggerAdapter(logger, {"task": self.task_dir.name})

    def save(self) -> None:
        self.state.feedback_depth = self.tracker.depth
        self.state.save(self.task_dir)

    @property
    def task_id(self) -> str:
        return self.state.task_id or self.state.cve_id or self.task_dir.name

    def design(self) -> dict[str, Any]:
        if self._design is None:
            path = self.task_dir / ".factory" / "design" / "design.json"
            try:
                self._design = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
            except (OSError, json.JSONDecodeError) as exc:
                self.log.warning("读取 design.json 失败: %s", exc)
                self._design = {}
        return self._design

    def refresh_task_id(self) -> None:
        """Stage 2 通过后，用 design.json 的 task_slug 确定 task_id（``<slug>--<rung>--s<seed>``）。"""
        slug = str(self.design().get("task_slug", "")).strip()
        if not slug:
            return
        new_id = f"{slug}--{self.state.rung}--s{self.card.get('seed', 0)}"
        if new_id != self.state.task_id:
            self.state.task_id = new_id
            self.save()


class AsyncOrchestrator:
    """多题并发编排器。"""

    def __init__(
        self,
        config: Config,
        *,
        gate_runner: GateRunner | None = None,
        worker_factory: WorkerFactory | None = None,
        executor: ScriptExecutor | None = None,
        dry_run: bool = False,
        phase: str = "full",
        batch_id: str | None = None,
        clean_docker: bool = True,
    ):
        if phase not in PHASES:
            raise ValueError(f"未知 phase: {phase}（可选 {PHASES}）")
        self.config = config
        self.gate_runner: GateRunner = gate_runner or SubprocessGateRunner(config)
        self.worker_factory: WorkerFactory | None = worker_factory
        self.executor = executor or ScriptExecutor(config)
        self.dry_run = dry_run or worker_factory is None
        self.phase = phase
        self.batch_id = batch_id or config.batch_id or default_batch_id()
        self.clean_docker = clean_docker
        self.results: list[TaskRunResult] = []
        self._task_sem = asyncio.Semaphore(max(1, config.max_concurrent_tasks))
        self._agent_sems: dict[str, asyncio.Semaphore] = {
            a.value: asyncio.Semaphore(max(1, config.agent_limit(a.value))) for a in AgentType
        }
        # 运行门禁（需要容器）的并发槽位：Builder + Validator 限额之和
        gate_slots = max(1, config.agent_limit("builder") + config.agent_limit("validator"))
        self._gate_sem = asyncio.Semaphore(gate_slots)
        self._packager: Any = None

    @property
    def packager(self) -> Any:
        if self._packager is None:
            from .packager import Packager

            self._packager = Packager(self.config)
        return self._packager

    # ================================================================== 入口
    async def run(self, inputs: list[str | Path], *, resume: bool = False, gates_only: bool = False) -> list[TaskRunResult]:
        """并发处理多题（受 ``max_concurrent_tasks`` 限制）。"""
        tasks = [self.run_task(src, resume=resume, gates_only=gates_only) for src in inputs]
        results = await asyncio.gather(*tasks)
        self.results = list(results)
        skipped = [r for r in results if r.is_skipped]
        if skipped:
            self.write_skipped_log(skipped)
        return list(results)

    def write_skipped_log(self, results: list[TaskRunResult]) -> Path:
        """批次结束后把 skipped 清单写到 ``logs/<batch>/skipped.json``（按 task_id 合并同一批次的既有条目）。"""
        path = self.config.logs_dir / self.batch_id / "skipped.json"
        entries: dict[str, dict[str, Any]] = {}
        if path.exists():
            try:
                existing = json.loads(path.read_text(encoding="utf-8"))
                for e in existing.get("skipped", []) if isinstance(existing, dict) else []:
                    if isinstance(e, dict) and e.get("task_id"):
                        entries[str(e["task_id"])] = e
            except (OSError, json.JSONDecodeError):
                pass
        for r in results:
            entry = r.skip_entry()
            if entry:
                entries[r.task_id] = entry
        payload = {
            "batch_id": self.batch_id,
            "generated_at": utc_now_iso(),
            "total_skipped": len(entries),
            "skipped": [entries[k] for k in sorted(entries)],
        }
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        logger.info("skipped 清单已写入 %s（%d 题）", path, len(entries))
        return path

    async def run_task(self, source: str | Path, *, resume: bool = False, gates_only: bool = False) -> TaskRunResult:
        """处理单题：Intake（或恢复）→ 驱动状态机 → 清理会话与容器。"""
        async with self._task_sem:
            return await self._run_task_inner(Path(source), resume=resume, gates_only=gates_only)

    async def _run_task_inner(self, source: Path, *, resume: bool, gates_only: bool) -> TaskRunResult:
        started = time.monotonic()
        cve_id = infer_cve_id(source)
        task_dir = work_dir_for(self.config, cve_id)
        existing = TaskStateData.load(task_dir) if resume else None
        state, card = run_intake(source, self.config, batch_id=self.batch_id, work_dir=task_dir, reset_state=existing is None)
        ctx = TaskContext(
            task_dir=task_dir,
            card=card,
            state=state,
            config=self.config,
            ownership=FileStateManager(task_dir),
            feedback=FeedbackProcessor(task_dir),
            tracker=FeedbackTracker(self.config.max_feedback_depth, state.feedback_depth),
            dry_run=self.dry_run,
            resume=resume,
        )
        ctx.started = started
        # Intake 产物归 "intake"（不是第一个运行的 agent）
        ctx.ownership.update_after_settled("intake")
        ctx.log.info(
            "开始处理 %s（state=%s, resume=%s, dry_run=%s, phase=%s, batch=%s）",
            cve_id, state.state.value, resume, self.dry_run, self.phase, self.batch_id,
        )
        try:
            if gates_only:
                await self._gates_only(ctx)
            else:
                await self._drive(ctx)
        except Exception as exc:  # 单题异常不影响批次
            ctx.log.error("处理异常: %s\n%s", exc, traceback.format_exc())
            stage = self._next_stage(ctx)
            if stage is not None and not ctx.state.state.is_terminal:
                ctx.state.terminate(failed_termination(stage.to_state.value, f"orchestrator exception: {exc}"))
            ctx.save()
        finally:
            await self._close_sessions(ctx)
            if self.clean_docker and not self.dry_run:
                await self._cleanup_docker(ctx)
        ctx.save()
        done = ctx.state.state is TaskState.DONE
        result = TaskRunResult(
            cve_id=cve_id,
            task_id=ctx.task_id,
            task_dir=task_dir,
            state=ctx.state,
            status=ctx.state.describe(),
            gate_first_pass=dict(ctx.gate_first_pass),
            retries=dict(ctx.state.retries),
            usage={k: v.to_dict() for k, v in ctx.state.usage.items()},
            duration_sec=time.monotonic() - started,
            transcripts=list(ctx.transcripts),
            dist_dir=(self.config.dist_dir / self.batch_id / "tasks" / ctx.task_id) if done else None,
            skipped_reason=(ctx.state.skip or {}).get("reason") if ctx.state.state is TaskState.SKIPPED else None,
        )
        ctx.log.info("结束：%s（%.0fs, tokens=%s）", result.status, result.duration_sec, result.total_tokens())
        return result

    # ================================================================== 阶段选择
    def _next_stage(self, ctx: TaskContext) -> StageDef | None:
        state = ctx.state.state
        if state in (TaskState.INTAKE, TaskState.RESEARCHED, TaskState.DESIGNED, TaskState.GENERATED, TaskState.BUILT):
            return stage_for_state(state)
        if state is TaskState.VALIDATED:
            return STAGE_BY_NUMBER[6] if self._rungs_applicable(ctx) else STAGE_BY_NUMBER[7]
        if state in (TaskState.HARDENED, TaskState.PACKAGED):
            return STAGE_BY_NUMBER[7]
        return None

    def _rungs_applicable(self, ctx: TaskContext) -> bool:
        optional = self.config.optional_rungs
        if not optional:
            return False
        ids = {normalize_rung(str(r.get("id", ""))) for r in ctx.design().get("rungs", []) if isinstance(r, dict)}
        return any(r in ids for r in optional)

    def _stage_gates(self, ctx: TaskContext, stage: StageDef) -> list[str]:
        if stage.number == 4:
            return ["check_env_ready"]
        if stage.number == 5 and not self.config.get("gates.fixed_negative_required", True):
            return [g for g in stage.gates if g != "check_fixed_negative"]
        return list(stage.gates)

    async def _drive(self, ctx: TaskContext) -> None:
        while not ctx.state.state.is_terminal:
            stage = self._next_stage(ctx)
            if stage is None:
                return
            if self.phase == "phase1" and stage.number > 3:
                ctx.log.info("phase1 结束于 %s", ctx.state.state.value)
                return
            if self.phase == "phase2" and stage.number < 4:
                ctx.log.info("phase2 跳过：当前状态 %s 尚未达到 generated", ctx.state.state.value)
                return
            if self.dry_run:
                await self._dry_run_stage(ctx, stage)
                return
            await self._run_stage(ctx, stage)

    async def _gates_only(self, ctx: TaskContext) -> None:
        stage = self._next_stage(ctx)
        if stage is None:
            ctx.log.info("无需检查：状态 %s", ctx.state.state.value)
            return
        gates = self._stage_gates(ctx, stage)
        if stage.number == 4:
            gates = ["check_host_prereq"] + gates
        ctx.log.info("gates-only：运行 %s", gates)
        for o in await self._run_gates(ctx, stage, gates, force=True):
            ctx.log.info("  %s: exit=%s ok=%s", o.gate, o.exit_code, o.ok)

    async def _dry_run_stage(self, ctx: TaskContext, stage: StageDef) -> None:
        gates = [g for g in self._stage_gates(ctx, stage) if g in STATIC_GATES]
        if stage.number == 4:
            gates = ["check_host_prereq"] + gates
        ctx.log.info("dry-run：不启动 worker，仅运行静态门禁 %s", gates)
        for o in await self._run_gates(ctx, stage, gates, force=True):
            ctx.log.info("  %s: exit=%s ok=%s", o.gate, o.exit_code, o.ok)

    async def _run_stage(self, ctx: TaskContext, stage: StageDef) -> None:
        ctx.log.info("进入 %s（state=%s）", stage.label, ctx.state.state.value)
        if stage.number == 5:
            await self._validator_stage(ctx, stage)
        elif stage.number == 6:
            await self._hardener_stage(ctx, stage)
        elif stage.number == 7:
            await self._final_stage(ctx, stage)
        else:
            if stage.number == 4:
                # 宿主前置条件：exit 0 / 1 只记录（供 Packager 写入 manifest）；exit 2（无法判定）→ 整题 SKIP
                host = await self._run_gates(ctx, stage, ["check_host_prereq"])
                if host and host[0].exit_code == EXIT_UNDETERMINED:
                    await self._skip_for_host_prereq(ctx, stage, host[0])
                    return
            await self._agent_stage(ctx, stage, self._stage_gates(ctx, stage))

    # ================================================================== SKIP（§13 宿主前置条件）
    async def _skip_for_host_prereq(self, ctx: TaskContext, stage: StageDef, outcome: GateOutcome) -> None:
        """``check_host_prereq`` 无法判定（exit 2）：记录宿主事实与前置条件，Docker 门禁记 SKIP，题目进入 ``skipped(host_prereq)``。"""
        detail = outcome.summary() or "宿主条件不足，无法判定"
        try:
            facts = await collect_host_facts(self.executor.run_command)
        except Exception as exc:  # pragma: no cover - 采集失败不阻塞
            facts = {"error": str(exc)}
        checks = outcome.checks
        if checks and facts.get("cpu_features") is None:
            facts["cpu_features"] = [c.get("name") for c in checks if "cpu" in str(c.get("name", "")).lower() and not c.get("ok")] or None
        requirements = read_host_requirements(ctx.task_dir)
        unmet = unmet_requirements(checks, requirements)
        ctx.state.skip = {
            "reason": "host_prereq",
            "gate": outcome.gate,
            "skip_reason": detail,
            "host_facts": facts,
            "requirements": requirements,
            "unmet": unmet,
            "gate_result": str(outcome.result_path) if outcome.result_path else None,
            "at": utc_now_iso(),
        }
        docker_gates = ["check_env_ready", *STAGE_BY_NUMBER[5].gates, "check_rung_delta"]
        ctx.state.mark_skipped(docker_gates, stage.to_state.value, "SKIP: check_host_prereq 无法判定（宿主前置条件不足）")
        ctx.log.warning("check_host_prereq 无法判定 → 题目 skipped(host_prereq)；宿主事实: %s；所需前置条件: %s", _brief(facts), _brief(unmet))
        ctx.state.terminate(Termination(kind="skipped", reason="host_prereq", stage=stage.to_state.value))
        ctx.save()

    def _host_skip_pending(self, ctx: TaskContext, stage: StageDef, gates: list[str]) -> bool:
        """续跑等路径：若 ``check_host_prereq`` 记录为无法判定，本阶段的 Docker 门禁直接 SKIP 并终止为 skipped。"""
        rec = ctx.state.gate_results.get("check_host_prereq")
        if rec is None or rec.exit_code != EXIT_UNDETERMINED or ctx.state.state is TaskState.SKIPPED:
            return False
        if not ctx.state.skip:
            ctx.state.skip = {
                "reason": "host_prereq",
                "gate": "check_host_prereq",
                "skip_reason": rec.detail or "宿主条件不足，无法判定",
                "host_facts": {},
                "requirements": read_host_requirements(ctx.task_dir),
                "unmet": [],
                "at": rec.at,
            }
        ctx.state.mark_skipped(gates, stage.to_state.value, "SKIP: check_host_prereq 无法判定（宿主前置条件不足）")
        ctx.log.warning("%s 的 Docker 门禁记为 SKIP（宿主前置条件不足），不重试", stage.label)
        ctx.state.terminate(Termination(kind="skipped", reason="host_prereq", stage=stage.to_state.value))
        ctx.save()
        return True

    # ================================================================== 会话
    async def _get_worker(self, ctx: TaskContext, agent: AgentType) -> Worker:
        worker = ctx.sessions.get(agent)
        if worker is not None and worker.alive:
            return worker
        if self.worker_factory is None:
            raise RuntimeError("未配置 worker_factory（dry-run 模式不应启动会话）")
        worker = self.worker_factory.create(agent, ctx.task_dir, ctx.state)
        await worker.start()
        ctx.sessions[agent] = worker
        ctx.state.models[agent.value] = dict(worker.model)
        tp = worker.transcript_path
        if tp not in ctx.transcripts:
            ctx.transcripts.append(tp)
        ctx.save()
        return worker

    async def _close_sessions(self, ctx: TaskContext) -> None:
        for worker in list(ctx.sessions.values()):
            try:
                await worker.shutdown()
            except Exception as exc:  # pragma: no cover
                ctx.log.warning("关闭会话失败 %s: %s", worker.agent.value, exc)
        ctx.sessions.clear()

    async def _cleanup_docker(self, ctx: TaskContext) -> None:
        try:
            result = await self.executor.cleanup_task(ctx.task_dir, ctx.task_id)
            if not result.get("success"):
                ctx.log.debug("compose down 结果: %s", result)
        except Exception as exc:  # pragma: no cover
            ctx.log.debug("清理 Docker 资源失败: %s", exc)

    def compose_project_header(self, ctx: TaskContext) -> str:
        """发给 builder / validator / hardener 的每轮 prompt 开头：compose 项目名（factory_guard 的 Docker 作用域校验用）。

        项目名 = ``docker.compose_project_prefix`` + ``state.json`` 当前的 task_id（Stage 2 之前为 CVE 编号，之后为 ``cf-...``）。
        ``worker-config.json`` 位于 ``.factory/agents/`` 下，agent 读不到，所以必须在提示文本里给出。
        """
        task_id = ctx.task_id
        project = self.config.compose_project(task_id)
        return (
            f"compose 项目名：{project}\n"
            f"（所有 docker compose 命令必须带 -p {project}；docker run 必须带 --name {task_id}-<用途>；"
            "vuln 与 fixed profile 不得同时启用。）\n\n"
        )

    async def _prompt(self, ctx: TaskContext, agent: AgentType, text: str, timeout: float | None = None) -> Settled:
        """在每类 agent 的信号量内发送一轮 prompt；异常（会话无法启动等）视为 crashed。"""
        if agent in DOCKER_AGENTS:
            text = self.compose_project_header(ctx) + text
        ctx.log.info("→ %s（%.0f 字）", agent.value, len(text))
        try:
            worker = await self._get_worker(ctx, agent)
            async with self._agent_sems[agent.value]:
                settled = await worker.prompt(text, timeout)
        except Exception as exc:
            ctx.log.error("%s 会话异常: %s", agent.value, exc)
            settled = Settled(status="crashed", agent=agent.value, error=str(exc))
        ctx.state.add_usage(agent.value, settled.usage)
        if settled.res_xml is None and settled.status == RESULT_STATUS_PAUSE:
            settled.res_xml = ctx.feedback.result_path(agent)
        return settled

    def _after_settled(self, ctx: TaskContext, agent: AgentType, settled: Settled) -> None:
        """每轮 settled 后：按工作目录新增 / 修改的文件更新归属，并持久化状态。"""
        try:
            ctx.ownership.update_after_settled(agent)
        except Exception as exc:  # pragma: no cover
            ctx.log.warning("更新归属失败: %s", exc)
        ctx.save()

    # ================================================================== 结果解析
    def _parse_result(self, ctx: TaskContext, agent: AgentType, settled: Settled) -> AgentResult:
        """以 worker 的 settled.status 为准，用 res.xml 补充 message / target_file / reason。"""
        result: AgentResult | None = None
        if settled.res_xml and Path(settled.res_xml).exists():
            result = ctx.feedback.parse_agent_result_xml(agent, settled.res_xml)
        status = settled.status if settled.status in (RESULT_STATUS_CONTINUE, RESULT_STATUS_PAUSE, RESULT_STATUS_ERROR) else None
        if result is None:
            result = AgentResult(status=status or RESULT_STATUS_ERROR, message=settled.last_text or settled.error, source=settled.res_xml)
        elif status is not None:
            result.status = status
        result.target_file = result.target_file or settled.target_file
        result.reason = result.reason or settled.reason
        if result.status == RESULT_STATUS_PAUSE and not result.issues and result.target_file:
            result.issues.append(FeedbackIssue(name=result.target_file, reason=result.reason or result.message or ""))
        return result

    # ================================================================== 门禁
    async def _run_gates(self, ctx: TaskContext, stage: StageDef, gates: list[str], *, force: bool = False) -> list[GateOutcome]:
        """依次运行门禁；已通过且文件指纹未变的直接复用（``--resume`` / 同阶段重试）。"""
        fingerprint = ctx.ownership.snapshot_fingerprint()
        outcomes: list[GateOutcome] = []
        for gate in gates:
            rec = ctx.state.gate_results.get(gate)
            if not force and rec is not None and rec.ok and rec.fingerprint == fingerprint:
                result = load_result(Path(rec.result_path) if rec.result_path else None)
                outcomes.append(GateOutcome(gate=gate, exit_code=0, result_path=Path(rec.result_path) if rec.result_path else None, result=result, from_cache=True))
                ctx.gate_first_pass.setdefault(gate, rec.first_pass_at or rec.at)
                ctx.log.info("复用门禁结果 %s（文件指纹未变）", gate)
                continue
            async with self._gate_sem:
                outcome = await self.gate_runner.run(ctx.task_dir, gate)
            new_rec = ctx.state.set_gate_record(gate, outcome, stage.to_state.value)
            new_rec.fingerprint = fingerprint if outcome.ok else None
            if outcome.ok:
                ctx.gate_first_pass.setdefault(gate, new_rec.first_pass_at or new_rec.at)
            outcomes.append(outcome)
        ctx.save()
        return outcomes

    def _owner_for_outcome(self, ctx: TaskContext, outcome: GateOutcome, default: AgentType) -> AgentType:
        hint = outcome.owner_hint
        if hint:
            owner = ctx.feedback.resolve_owner(hint, ctx.ownership)
            if owner is not None:
                return owner
        return default

    @staticmethod
    def _all_ok(outcomes: list[GateOutcome]) -> bool:
        return bool(outcomes) and all(o.ok for o in outcomes)

    @staticmethod
    def _fail_summary(outcomes: list[GateOutcome]) -> str:
        parts = [f"{o.gate}(exit={o.exit_code})" for o in outcomes if not o.ok]
        return ", ".join(parts) or "unknown"

    def _known_failures_text(self, ctx: TaskContext, gates: list[str]) -> str:
        """续跑时把上次失败的门禁摘要附在首条消息里。"""
        lines = []
        for gate in gates:
            rec = ctx.state.gate_results.get(gate)
            if rec is None or rec.ok or not rec.result_path:
                continue
            outcome = GateOutcome(gate=gate, exit_code=rec.exit_code, result=load_result(Path(rec.result_path)))
            lines.append(f"- {gate}: {outcome.summary()[:600]}")
        return ("上次运行时以下门禁未通过，请优先处理：\n" + "\n".join(lines)) if lines else ""

    def _mark_rung(self, ctx: TaskContext, rung: str, status: str, reason: str) -> None:
        ctx.state.rungs[rung] = status
        ctx.state.notes.append(f"{utc_now_iso()} rung {rung} {status}: {reason}")
        ctx.save()

    # ================================================================== 通用 agent 阶段
    async def _agent_stage(
        self,
        ctx: TaskContext,
        stage: StageDef,
        gates: list[str],
        *,
        prompt_override: str | None = None,
        transition_on_pass: bool = True,
        rung: str | None = None,
    ) -> str:
        """驱动一个 agent 阶段直到通过、终止或（rung）不适用。

        返回 ``passed`` | ``terminated`` | ``not_applicable``。
        """
        agent = stage.agent
        assert agent is not None
        prompt_text = prompt_override or stage_prompt(stage, ctx.task_dir, ctx.card, ctx.state)
        if ctx.resume and prompt_override is None:
            known = self._known_failures_text(ctx, gates)
            if known:
                prompt_text += "\n\n" + known

        def on_retry_exhausted(reason: str) -> str:
            if rung is not None:
                self._mark_rung(ctx, rung, "not_applicable", reason)
                return "not_applicable"
            ctx.log.error("%s 重试 %d 次仍失败 → failed(%s): %s", agent.value, self.config.max_retries, stage.to_state.value, reason)
            ctx.state.terminate(failed_termination(stage.to_state.value, reason))
            ctx.save()
            return "terminated"

        while True:
            settled = await self._prompt(ctx, agent, prompt_text)
            self._after_settled(ctx, agent, settled)

            # --- 超时 / 崩溃：记为一次失败
            if settled.timed_out or settled.status in ("timeout", "crashed"):
                reason = settled.error or settled.status
                if self._count_retry(ctx, agent):
                    return on_retry_exhausted(f"{agent.value} {reason}")
                prompt_text = retry_prompt(agent, reason)
                continue

            result = self._parse_result(ctx, agent, settled)

            # --- 危险命令被 guard 终止：本轮作废，记为一次失败
            if settled.guard_terminated:
                reason = "guard_terminated（危险命令被 factory_guard 拦截并终止本轮）"
                if self._count_retry(ctx, agent):
                    return on_retry_exhausted(f"{agent.value} {reason}")
                prompt_text = (
                    "你上一轮的一条命令触发了安全策略（危险命令），本轮已被终止。"
                    "请勿执行 docker prune、批量删除容器、rm -rf / 之类的影响宿主或其它题目的命令；"
                    "只操作本项目（docker compose -p <prefix><task_id>）并继续完成任务。"
                )
                continue

            # --- error
            if result.status == RESULT_STATUS_ERROR:
                reason = result.message or (result.issues[0].reason if result.issues else "error")
                if agent is AgentType.ANALYZER:
                    ctx.log.warning("Analyzer error → unsuitable: %s", reason)
                    ctx.state.terminate(unsuitable_termination(reason))
                    ctx.save()
                    return "terminated"
                if self._count_retry(ctx, agent):
                    return on_retry_exhausted(f"agent error: {reason}")
                prompt_text = error_retry_prompt(agent, reason)
                continue

            # --- pause：按归属路由到创建者
            if result.status == RESULT_STATUS_PAUSE:
                action = ctx.feedback.route_pause(result, agent, ctx.ownership, ctx.tracker.depth, self.config.max_feedback_depth)
                if action.kind == "depth_exceeded":
                    ctx.state.terminate(failed_termination(stage.to_state.value, f"feedback depth exceeded ({action.target_file})"))
                    ctx.save()
                    return "terminated"
                if action.kind == "invalid":
                    prompt_text = (
                        f"你的 pause 结果缺少 target_file / reason。请补全 .factory/agents/{agent.value}/{agent.value}-res.xml "
                        "（<target_file> 与 <reason>）后重新结束本轮，或改为 continue。"
                    )
                    continue
                ctx.tracker.record(action)
                ctx.save()
                if action.kind == "self_fix":
                    prompt_text = action.message
                    continue
                resolved, note = await self._deliver_feedback(ctx, stage, AgentType(action.to_agent), action.message)
                if ctx.state.state.is_terminal:
                    return "terminated"
                if not resolved:
                    reason = f"creator {action.to_agent} could not fix {action.target_file}: {note}"
                    if self._count_retry(ctx, agent):
                        return on_retry_exhausted(reason)
                    prompt_text = f"创建者 {action.to_agent} 未能修复 {action.target_file}（{note}）。请你自行处理或调整方案后继续。"
                    continue
                prompt_text = ctx.feedback.format_resume_message(action.to_agent, action.target_file)
                continue

            # --- continue：运行门禁
            outcomes = await self._run_gates(ctx, stage, gates)
            if self._all_ok(outcomes):
                if transition_on_pass:
                    self._pass_stage(ctx, stage, gates)
                return "passed"

            reason = f"gates failed: {self._fail_summary(outcomes)}"
            if rung is not None:
                ctx.log.warning("rung %s 门禁失败 → not_applicable（BASE 照常交付）: %s", rung, reason)
                self._mark_rung(ctx, rung, "not_applicable", reason)
                return "not_applicable"
            feedback_text = await self._gate_feedback(ctx, stage, agent, [o for o in outcomes if not o.ok])
            if ctx.state.state.is_terminal:
                return "terminated"
            if self._count_retry(ctx, agent):
                return on_retry_exhausted(reason)
            prompt_text = feedback_text or stage_prompt(stage, ctx.task_dir, ctx.card, ctx.state)

    def _pass_stage(self, ctx: TaskContext, stage: StageDef, gates: list[str]) -> None:
        """阶段通过：重置反馈深度、记录指纹、迁移状态。"""
        ctx.tracker.reset()
        ctx.state.stage_fingerprint[stage.to_state.value] = ctx.ownership.snapshot_fingerprint()
        ctx.state.transition(stage.to_state, gate=",".join(gates))
        if stage.number == 2:
            ctx.refresh_task_id()
        ctx.save()
        ctx.log.info("%s 通过 → %s", stage.label, stage.to_state.value)

    def _count_retry(self, ctx: TaskContext, agent: AgentType) -> bool:
        """计一次重试；返回是否已超过 ``max_retries``。"""
        retries = ctx.state.inc_retry(agent.value)
        ctx.save()
        if retries > self.config.max_retries:
            return True
        ctx.log.warning("%s 第 %d/%d 次重试", agent.value, retries, self.config.max_retries)
        return False

    async def _gate_feedback(self, ctx: TaskContext, stage: StageDef, agent: AgentType, failed: list[GateOutcome]) -> str:
        """门禁失败：按 ``owner_hint`` + ``ownership.json`` 决定去向。

        由其它 agent 创建的文件先路由给创建者（计入反馈深度），创建者 ``continue`` 后把"已修复"与
        本 agent 负责的失败项一起返回。终止时返回空串。
        """
        own: list[str] = []
        routed: dict[AgentType, list[str]] = {}
        for o in failed:
            owner = self._owner_for_outcome(ctx, o, agent)
            msg = ctx.feedback.format_gate_feedback(o.gate, o.summary(), o.result_path)
            if owner is agent:
                own.append(msg)
            else:
                routed.setdefault(owner, []).append(msg)
        for owner, msgs in routed.items():
            names = ", ".join(m.splitlines()[0] for m in msgs)
            ctx.log.info("门禁反馈路由 %s → %s", names, owner.value)
            if ctx.tracker.exceeded():
                ctx.state.terminate(failed_termination(stage.to_state.value, f"feedback depth exceeded ({names})"))
                ctx.save()
                return ""
            ctx.tracker.record(RouteAction(kind="send_to_creator", from_agent=agent.value, to_agent=owner.value, target_file=names, message="\n\n".join(msgs)))
            ctx.save()
            resolved, note = await self._deliver_feedback(ctx, stage, owner, "\n\n".join(msgs))
            if ctx.state.state.is_terminal:
                return ""
            if resolved:
                own.append(ctx.feedback.format_resume_message(owner.value, names))
            else:
                own.append(f"{owner.value} 未能修复其负责的文件（{note}）。请你自行诊断并处理，或以 pause 说明原因。")
        if not own:
            own.append("以下门禁未通过，请处理：\n" + "\n".join(f"- {o.gate}" for o in failed))
        return "\n\n".join(own)

    async def _deliver_feedback(self, ctx: TaskContext, stage: StageDef, target: AgentType, message: str) -> tuple[bool, str]:
        """向创建者会话发送反馈，直到其 ``continue``；创建者再次 pause 时递归路由（受深度限制）。"""
        settled = await self._prompt(ctx, target, message)
        self._after_settled(ctx, target, settled)
        if settled.timed_out or settled.status in ("timeout", "crashed"):
            return False, f"{target.value} {settled.status}"
        result = self._parse_result(ctx, target, settled)
        if result.status == RESULT_STATUS_ERROR:
            return False, f"{target.value} error: {result.message}"
        if result.status == RESULT_STATUS_PAUSE:
            action = ctx.feedback.route_pause(result, target, ctx.ownership, ctx.tracker.depth, self.config.max_feedback_depth)
            if action.kind == "depth_exceeded":
                ctx.state.terminate(failed_termination(stage.to_state.value, f"feedback depth exceeded ({action.target_file})"))
                ctx.save()
                return False, "depth exceeded"
            if action.kind == "invalid":
                return False, f"{target.value} pause without target_file"
            ctx.tracker.record(action)
            ctx.save()
            if action.kind == "self_fix":
                return await self._deliver_feedback(ctx, stage, target, action.message)
            resolved, note = await self._deliver_feedback(ctx, stage, AgentType(action.to_agent), action.message)
            if not resolved:
                return False, note
            return await self._deliver_feedback(ctx, stage, target, ctx.feedback.format_resume_message(action.to_agent, action.target_file))
        return True, ""

    # ================================================================== Stage 5（门禁先行）
    async def _validator_stage(self, ctx: TaskContext, stage: StageDef) -> None:
        gates = self._stage_gates(ctx, stage)
        if self._host_skip_pending(ctx, stage, gates):
            return
        outcomes = await self._run_gates(ctx, stage, gates)
        if self._all_ok(outcomes):
            self._pass_stage(ctx, stage, gates)
            ctx.log.info("Stage 5 门禁全部通过，无需启动 Validator")
            return
        ctx.log.info("Stage 5 门禁未通过（%s），启动 Validator", self._fail_summary(outcomes))
        agent = stage.agent
        assert agent is not None
        intro = stage_prompt(stage, ctx.task_dir, ctx.card, ctx.state)
        if ctx.resume:
            intro += "\n\n" + self._known_failures_text(ctx, gates)
        feedback_text = await self._gate_feedback(ctx, stage, agent, [o for o in outcomes if not o.ok])
        if ctx.state.state.is_terminal:
            return
        await self._agent_stage(ctx, stage, gates, prompt_override=intro + "\n\n" + feedback_text)

    # ================================================================== Stage 6（可选变体）
    async def _hardener_stage(self, ctx: TaskContext, stage: StageDef) -> None:
        if self._host_skip_pending(ctx, stage, ["check_rung_delta"]):
            return
        design = ctx.design()
        optional = self.config.optional_rungs
        rung_defs = [r for r in design.get("rungs", []) if isinstance(r, dict) and normalize_rung(str(r.get("id", ""))) in optional]
        for rdef in rung_defs:
            rung = normalize_rung(str(rdef.get("id", "")))
            if ctx.state.rungs.get(rung) in ("built", "not_applicable"):
                continue
            ctx.state.rungs[rung] = "pending"
            ctx.state.rung = rung
            ctx.save()
            ctx.log.info("构造 rung %s", rung)
            kind = await self._agent_stage(
                ctx,
                stage,
                ["check_rung_delta"],
                prompt_override=rung_prompt(stage, ctx.task_dir, rung, design),
                transition_on_pass=False,
                rung=rung,
            )
            if kind == "terminated":
                return
            if kind == "passed":
                self._mark_rung(ctx, rung, "built", "check_rung_delta passed")
        ctx.state.rung = "base"
        ctx.tracker.reset()
        ctx.state.stage_fingerprint[stage.to_state.value] = ctx.ownership.snapshot_fingerprint()
        ctx.state.transition(stage.to_state, gate="check_rung_delta", note=f"rungs={json.dumps(ctx.state.rungs)}")
        ctx.save()

    # ================================================================== Stage 7（Judger + Packager）
    async def _final_stage(self, ctx: TaskContext, stage: StageDef) -> None:
        agent = stage.agent
        assert agent is not None
        gates = self._stage_gates(ctx, stage)
        if ctx.state.state is not TaskState.PACKAGED:
            self._cleanup_before_packaging(ctx)
            intro = stage_prompt(stage, ctx.task_dir, ctx.card, ctx.state)
            if ctx.resume:
                intro += "\n\n" + self._known_failures_text(ctx, gates)
            prompt_text = intro
            while True:
                settled = await self._prompt(ctx, agent, prompt_text)
                self._after_settled(ctx, agent, settled)
                if settled.timed_out or settled.status in ("timeout", "crashed"):
                    reason = settled.error or settled.status
                    if self._count_retry(ctx, agent):
                        return self._fail_stage7(ctx, stage, f"judger {reason}")
                    prompt_text = retry_prompt(agent, reason)
                    continue
                result = self._parse_result(ctx, agent, settled)
                if result.status == RESULT_STATUS_ERROR:
                    if self._count_retry(ctx, agent):
                        return self._fail_stage7(ctx, stage, f"judger error: {result.message}")
                    prompt_text = error_retry_prompt(agent, result.message or "")
                    continue
                if result.status == RESULT_STATUS_PAUSE:
                    action = ctx.feedback.route_pause(result, agent, ctx.ownership, ctx.tracker.depth, self.config.max_feedback_depth)
                    if action.kind == "depth_exceeded":
                        ctx.state.terminate(failed_termination(stage.to_state.value, f"feedback depth exceeded ({action.target_file})"))
                        ctx.save()
                        return
                    if action.kind in ("send_to_creator", "self_fix"):
                        ctx.tracker.record(action)
                        ctx.save()
                        target = AgentType(action.to_agent) if action.to_agent else agent
                        resolved, _ = await self._deliver_feedback(ctx, stage, target, action.message)
                        if ctx.state.state.is_terminal:
                            return
                        prompt_text = ctx.feedback.format_resume_message(target.value, action.target_file) if resolved else intro
                        continue
                    prompt_text = "你的 pause 结果缺少 target_file。Judger 为只读评审，请把发现写入 <message> 后以 continue 结束。"
                    continue
                plan_error = self._check_judger_plan(ctx)
                if plan_error is not None:
                    if self._count_retry(ctx, agent):
                        return self._fail_stage7(ctx, stage, f"judger plan invalid: {plan_error}")
                    ctx.log.warning("%s，重跑 Judger", plan_error)
                    prompt_text = f"{intro}\n\n上一轮的评审记录不可用（{plan_error}）。请重新输出 <result>，其中 <plan> 必须是合法 JSON：{{\"steps\":[{{\"method\":\"GET\",\"url\":\"/\",\"headers\":{{}},\"body\":null,\"expect\":{{\"status\":200,\"contains\":[\"...\"]}}}}]}}。"
                    continue
                outcomes = await self._run_gates(ctx, stage, gates)
                if self._all_ok(outcomes):
                    break
                feedback_text = await self._gate_feedback(ctx, stage, agent, [o for o in outcomes if not o.ok])
                if ctx.state.state.is_terminal:
                    return
                if self._count_retry(ctx, agent):
                    return self._fail_stage7(ctx, stage, f"gates failed: {self._fail_summary(outcomes)}")
                prompt_text = intro + "\n\n" + feedback_text
        await self._package_and_verify(ctx, stage)

    def _cleanup_before_packaging(self, ctx: TaskContext) -> None:
        """Packager 的自动清理（§13）：变更归到 ``packager`` 名下，不污染 agent 归属。"""
        try:
            removed = self.packager.clean_work_dir(ctx.task_dir)
            if removed:
                ctx.log.info("打包前清理 %d 项残留", len(removed))
            ctx.ownership.update_after_settled("packager")
        except Exception as exc:  # pragma: no cover
            ctx.log.warning("清理残留失败: %s", exc)

    def _fail_stage7(self, ctx: TaskContext, stage: StageDef, reason: str) -> None:
        ctx.log.error("Stage 7 失败 → failed(%s): %s", stage.to_state.value, reason)
        ctx.state.terminate(failed_termination(stage.to_state.value, reason))
        ctx.save()

    def _check_judger_plan(self, ctx: TaskContext) -> str | None:
        """校验 runner 落盘的 ``.factory/agents/judger/plan.json``（共享约定 4）。

        ``plan.json`` / ``review.md`` 由 runner 从 Judger 的 ``<plan>`` / ``<message>`` 写出，编排器不生成。
        计划非法（``steps`` 为空或带 ``_error``）时返回错误文本，调用方据此重跑 Judger；
        合法时读取 ``review.md`` 作为质量评审记录（标注 ``bypass_risk`` 时写入 state.notes）。
        """
        plan_path = ctx.task_dir / ".factory" / "agents" / "judger" / "plan.json"
        review_path = plan_path.with_name("review.md")
        if not plan_path.exists():
            return f"runner 未落盘评审计划 {plan_path}"
        try:
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return f"plan.json 无法解析: {exc}"
        steps = plan.get("steps") if isinstance(plan, dict) else None
        if plan.get("_error") if isinstance(plan, dict) else True:
            return f"Judger 评审计划非法：{plan.get('_error')}"
        if not isinstance(steps, list) or not steps:
            return "Judger 评审计划缺少 steps"
        if review_path.exists():
            try:
                review = review_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                review = ""
            if "bypass_risk" in review.lower():
                ctx.state.notes.append(f"{utc_now_iso()} judger bypass_risk: {review[:300]}")
                ctx.log.warning("Judger 标记 bypass_risk：%s", review[:200])
            ctx.state.notes.append(f"{utc_now_iso()} judger review: {review_path}")
        ctx.log.info("Judger 评审计划 %d 步，交由 check_instruction_solvable 核验", len(steps))
        return None

    async def _package_and_verify(self, ctx: TaskContext, stage: StageDef) -> None:
        """Packager → ``check_package_ready`` → ``done``；复核失败时重新清理并打包，超过重试上限则 failed。"""
        batch_dir = self.config.dist_dir / self.batch_id
        attempts = 0
        while True:
            attempts += 1
            try:
                pkg = self.packager.package(ctx.task_dir, ctx.state, ctx.card, batch_dir=batch_dir)
                ctx.log.info("已打包 → %s", pkg.task_dir)
            except Exception as exc:
                ctx.log.error("打包异常: %s\n%s", exc, traceback.format_exc())
                if attempts > self.config.max_retries:
                    ctx.state.terminate(failed_termination(TaskState.PACKAGED.value, f"packager exception: {exc}"))
                    ctx.save()
                    return
                continue
            if ctx.state.state is not TaskState.PACKAGED:
                ctx.state.stage_fingerprint[TaskState.PACKAGED.value] = ctx.ownership.snapshot_fingerprint()
                ctx.state.transition(TaskState.PACKAGED, gate=",".join(self._stage_gates(ctx, stage)))
                ctx.save()
            outcome = await self.gate_runner.run(batch_dir, "check_package_ready")
            rec = ctx.state.set_gate_record("check_package_ready", outcome, TaskState.DONE.value)
            ctx.save()
            if outcome.ok:
                ctx.gate_first_pass.setdefault("check_package_ready", rec.first_pass_at or rec.at)
                ctx.state.transition(TaskState.DONE, gate="check_package_ready")
                ctx.save()
                ctx.log.info("交付包复核通过 → done")
                return
            ctx.log.warning("check_package_ready 未通过（exit=%s）: %s", outcome.exit_code, outcome.summary()[:300])
            if attempts > self.config.max_retries:
                ctx.state.terminate(failed_termination(TaskState.PACKAGED.value, f"check_package_ready failed: {outcome.summary()[:300]}"))
                ctx.save()
                return
            self._cleanup_before_packaging(ctx)


def _brief(value: Any, limit: int = 300) -> str:
    text = json.dumps(value, ensure_ascii=False, default=str)
    return text if len(text) <= limit else text[: limit - 1] + "…"


def infer_cve_id(source: Path) -> str:
    """从输入文件名或内容推断 CVE 编号（用于定位工作目录 ``work/<CVE-ID>/``）。"""
    name = Path(source).stem
    if name.upper().startswith("CVE-"):
        return name.upper()
    try:
        text = Path(source).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return name.upper()
    return extract_cve_id(text, name) or name.upper()


__all__ = ["AsyncOrchestrator", "TaskContext", "TaskRunResult", "PHASES", "failed_termination", "unsuitable_termination", "infer_cve_id"]
