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
- 跳过与续跑：``check_host_prereq`` 无法判定的题进入 ``skipped(host_prereq)``；宿主条件满足后 ``--resume`` 会恢复到 Stage 4 重新
  运行该门禁（见 :meth:`AsyncOrchestrator._resume_skipped_for_host_prereq`）。``--resume --retry-failed`` 把 ``failed(stage, reason)`` 的题
  恢复到失败阶段重跑并清空重试计数（见 :meth:`AsyncOrchestrator._resume_failed_for_retry`）。
- 费用上限（``orchestrator.max_cost_per_task_usd`` / ``max_cost_batch_usd``）：每轮 settled 之后与启动题目之前检查，超限走编排器自己的
  正常终止路径（``failed(cost_limit)`` / ``skipped(cost_limit)``，不强杀进程），见 :meth:`AsyncOrchestrator._enforce_cost_limit`。
- 用时统计：排队等待（``queued_sec``）与各阶段实际执行用时（``state.timing.stages``）分开记录，报告分列。
- 混合形态（``docker.mode: hybrid-dind``，§11）：编排器与 analyzer / designer / generator / judger 在宿主，builder / validator /
  hardener 的 worker 与依赖 Docker 的门禁在 dev-env 的 ``factory-dind`` 容器内执行。进入 Stage 4 之前编排器确保容器已启动并 healthy
  （:meth:`AsyncOrchestrator._ensure_dev_env`，复用已运行的实例）；全部题目结束后按 ``--down-dev-env`` / ``docker.dind.down_on_finish``
  决定是否关闭。封装层见 ``orchestrator/dind.py``。
- Builder 盲建：``check_design`` 通过后由编排器生成脱敏的 ``.factory/design/design.sanitized.json``（:func:`sanitize_design`），
  design.json 原件对 builder 不可读（guard 规则 2）。
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import logging
import re
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import Config
from .dind import DevEnv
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
    STAGES,
    STATIC_GATES,
    AgentType,
    GateOutcome,
    HistoryEntry,
    Settled,
    StageDef,
    TaskState,
    TaskStateData,
    Termination,
    normalize_rung,
    stage_for_state,
    utc_now_iso,
)
from .packager import compute_canary
from .pi_runner import Worker, WorkerFactory
from .prompts import (
    crash_retry_prompt,
    error_retry_prompt,
    protocol_retry_prompt,
    retry_prompt,
    rung_prompt,
    stage_prompt,
    stall_retry_prompt,
)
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
    #: 题目结束时 Docker 资源回收的结果：``compose_down`` 是否成功、镜像清理 ``images``（成功 / 失败原因 / 删除的 ID）
    cleanup: dict[str, Any] = field(default_factory=dict)
    #: 在全局并发信号量外排队等待的秒数（跨 --resume 累计，与 ``state.timing.queued_sec`` 一致）；不计入 ``duration_sec``
    queued_sec: float = 0.0
    #: 各阶段实际执行用时（跨 --resume 累计，与 ``state.timing`` 一致）：``{"queued_sec":…, "stages":{<目标状态>: {exec_sec, runs, …}}}``
    timing: dict[str, Any] = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.state.state is TaskState.DONE

    @property
    def cost(self) -> float:
        """本题累计费用（美元，``state.json`` 的 ``usage`` 之和，跨 --resume）。"""
        return round(self.state.total_usage().cost, 6)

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
    #: ``--retry-failed``：与 ``--resume`` 连用，把 ``failed(stage, reason)`` 的题恢复到失败阶段并清空重试 / 协议错误计数
    retry_failed: bool = False
    log: logging.LoggerAdapter = field(init=False)
    _design: dict[str, Any] | None = None
    #: 题目结束时 Docker 资源回收的结果（见 _cleanup_docker）
    cleanup: dict[str, Any] = field(default_factory=dict)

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
        down_dev_env: bool | None = None,
    ):
        if phase not in PHASES:
            raise ValueError(f"未知 phase: {phase}（可选 {PHASES}）")
        self.config = config
        self.gate_runner: GateRunner = gate_runner or SubprocessGateRunner(config)
        self.worker_factory: WorkerFactory | None = worker_factory
        # 执行器与门禁运行器 / worker 工厂共享同一个 dev-env 封装层；演示用的假 worker 与假门禁没有 dev-env，执行器也就不去碰容器
        self.executor = executor or ScriptExecutor(config, dev_env=self._active_dev_env())
        self.dry_run = dry_run or worker_factory is None
        self.phase = phase
        self.batch_id = batch_id or config.batch_id or default_batch_id()
        self.clean_docker = clean_docker
        # 混合形态：全部题目结束后是否关闭 dev-env（CLI --down-dev-env 优先，其次 docker.dind.down_on_finish）
        self.down_dev_env = bool(config.get("docker.dind.down_on_finish", False)) if down_dev_env is None else bool(down_dev_env)
        self.results: list[TaskRunResult] = []
        # 批次费用统计（orchestrator.max_cost_batch_usd）：cve_id → 该题的 state.json 对象（活引用，usage 实时更新；未开始的题为运行前加载的快照）
        self._batch_states: dict[str, TaskStateData | None] = {}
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

    @property
    def dev_env(self) -> DevEnv | None:
        """混合形态下共享的 dev-env 封装层（来自门禁运行器 / worker 工厂 / 执行器）；演示用的假 worker 与假门禁没有，返回 ``None``。"""
        env = self._active_dev_env()
        if env is not None:
            return env
        executor_env = getattr(self.executor, "dev_env", None)
        return executor_env if isinstance(executor_env, DevEnv) else None


    def _active_dev_env(self) -> DevEnv | None:
        """会在容器内运行会话或门禁的封装层（门禁运行器 / worker 工厂）；只有它们才需要在进入 Stage 4 前确保容器就绪。"""
        for obj in (self.gate_runner, self.worker_factory):
            env = getattr(obj, "dev_env", None)
            if isinstance(env, DevEnv):
                return env
        return None

    @property
    def hybrid(self) -> bool:
        return self._active_dev_env() is not None

    async def _ensure_dev_env(self) -> None:
        """进入 Stage 4 之前确保 dev-env 的 ``factory-dind`` 已启动并 healthy（幂等；已在运行的实例直接复用）。"""
        env = self._active_dev_env()
        if env is None:
            return
        await env.ensure_ready()

    async def _shutdown_dev_env(self) -> None:
        """全部题目结束后按配置关闭 dev-env（默认保留，便于复用）。"""
        env = self.dev_env
        if env is None or not self.down_dev_env:
            return
        try:
            res = await env.down()
            logger.info("dev-env 已关闭（rc=%s）", res.get("returncode"))
        except Exception as exc:  # noqa: BLE001 - 关闭失败不影响结果
            logger.warning("关闭 dev-env 失败: %s", exc)

    # ================================================================== 入口
    async def run(
        self,
        inputs: list[str | Path],
        *,
        resume: bool = False,
        gates_only: bool = False,
        retry_failed: bool = False,
    ) -> list[TaskRunResult]:
        """并发处理多题（受 ``max_concurrent_tasks`` 限制）。

        ``retry_failed``：与 ``resume`` 连用，把 ``failed(stage, reason)`` 的题恢复到失败阶段重跑（见 :meth:`_resume_failed_for_retry`）。
        批次费用上限（``orchestrator.max_cost_batch_usd``）按批次内所有题的 ``state.json`` ``usage`` 之和计算，含此前运行已花的部分，
        因此运行前先把每题已有的 state 读入 ``_batch_states``。
        """
        if retry_failed and not resume:
            raise ValueError("--retry-failed 必须与 --resume 连用")
        sources = [Path(s) for s in inputs]
        for src in sources:
            cve = infer_cve_id(src)
            if cve not in self._batch_states:
                self._batch_states[cve] = TaskStateData.load(work_dir_for(self.config, cve))
        tasks = [self.run_task(src, resume=resume, gates_only=gates_only, retry_failed=retry_failed) for src in sources]
        results = await asyncio.gather(*tasks)
        self.results = list(results)
        skipped = [r for r in results if r.is_skipped]
        skip_log = self.config.logs_dir / self.batch_id / "skipped.json"
        # 有 skipped 题或清单已存在时都重写：续跑后不再 skipped 的题要从清单里移除
        if skipped or skip_log.exists():
            self.write_skipped_log(list(results))
        await self._cleanup_images_batch(list(results))
        await self._shutdown_dev_env()
        return list(results)

    def write_skipped_log(self, results: list[TaskRunResult]) -> Path:
        """批次结束后把 skipped 清单写到 ``logs/<batch>/skipped.json``（按 task_id 合并同一批次的既有条目）。

        本次运行中不再是 ``skipped`` 的题（例如宿主前置条件满足后 ``--resume`` 完成）按 task_id / CVE 编号从清单中移除。
        """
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
            else:
                stale = [k for k, e in entries.items() if k == r.task_id or e.get("cve_id") == r.cve_id]
                for k in stale:
                    entries.pop(k, None)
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

    async def run_task(
        self,
        source: str | Path,
        *,
        resume: bool = False,
        gates_only: bool = False,
        retry_failed: bool = False,
    ) -> TaskRunResult:
        """处理单题：Intake（或恢复）→ 驱动状态机 → 清理会话与容器。

        在 ``max_concurrent_tasks`` 信号量外等待的时长记为 ``queued_sec``（跨 ``--resume`` 累计），与实际执行用时分开统计。
        """
        enqueued = time.monotonic()
        async with self._task_sem:
            return await self._run_task_inner(Path(source), resume=resume, gates_only=gates_only, retry_failed=retry_failed, queued_sec=time.monotonic() - enqueued)

    async def _run_task_inner(
        self,
        source: Path,
        *,
        resume: bool,
        gates_only: bool,
        retry_failed: bool = False,
        queued_sec: float = 0.0,
    ) -> TaskRunResult:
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
            retry_failed=retry_failed,
        )
        ctx.started = started
        state.add_queued_sec(queued_sec)
        self._batch_states[cve_id] = state  # 活引用：批次费用统计实时读取本题 usage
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
            cleanup=dict(ctx.cleanup),
            queued_sec=float((ctx.state.timing or {}).get("queued_sec", 0.0)),
            timing=dict(ctx.state.timing),
        )
        ctx.log.info("结束：%s（排队 %.0fs, 执行 %.0fs, 费用 $%.4f, tokens=%s）", result.status, result.queued_sec, result.duration_sec, result.cost, result.total_tokens())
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
        if self.dry_run:
            # --dry-run 不改写任何状态：续跑恢复（skipped → Stage 4 / failed → 失败阶段 / 清空 retries）只在正式 --resume 时发生，
            # 这里仅把"将会把 X 恢复到阶段 Y"打进日志供预览（续跑报告 §6 #7：此前 dry-run 也会改写 state.json）
            self._log_resume_preview(ctx)
        else:
            self._resume_skipped_for_host_prereq(ctx)
            self._resume_failed_for_retry(ctx)
            if self._skip_for_batch_cost(ctx):
                return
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
        if stage.number >= 4:
            await self._ensure_dev_env()
        ctx.log.info("gates-only：运行 %s", gates)
        for o in await self._run_gates(ctx, stage, gates, force=True):
            ctx.log.info("  %s: exit=%s ok=%s（%s）", o.gate, o.exit_code, o.ok, o.exec_location)

    async def _dry_run_stage(self, ctx: TaskContext, stage: StageDef) -> None:
        gates = [g for g in self._stage_gates(ctx, stage) if g in STATIC_GATES]
        if stage.number == 4:
            gates = ["check_host_prereq"] + gates
        ctx.log.info("dry-run：不启动 worker，仅运行静态门禁 %s", gates)
        for o in await self._run_gates(ctx, stage, gates, force=True):
            ctx.log.info("  %s: exit=%s ok=%s", o.gate, o.exit_code, o.ok)

    async def _run_stage(self, ctx: TaskContext, stage: StageDef) -> None:
        ctx.log.info("进入 %s（state=%s）", stage.label, ctx.state.state.value)
        # 阶段用时从实际进入 _run_stage 开始计（已在全局并发信号量内），排队等待不计入；见 _record_stage_timing
        stage_t0 = time.monotonic()
        stage_started_at = utc_now_iso()
        try:
            await self._run_stage_inner(ctx, stage)
        finally:
            self._record_stage_timing(ctx, stage, time.monotonic() - stage_t0, stage_started_at)

    def _record_stage_timing(self, ctx: TaskContext, stage: StageDef, exec_sec: float, started_at: str) -> None:
        """把本次阶段的实际执行用时累加到 ``state.timing.stages[<目标状态>]``（跨 --resume 累计；不每轮写盘，随下一次 ctx.save 落盘）。"""
        rec = ctx.state.add_stage_timing(stage.to_state.value, exec_sec, started_at, utc_now_iso())
        ctx.log.info("离开 %s（state=%s，本次执行 %.0fs，累计 %d 次 %.0fs）", stage.label, ctx.state.state.value, exec_sec, rec["runs"], rec["exec_sec"])

    async def _run_stage_inner(self, ctx: TaskContext, stage: StageDef) -> None:
        if stage.number >= 4:
            # 混合形态：Stage 4–6 的会话与 Docker 门禁在 dev-env 容器内执行，先确保容器就绪（host 形态下为空操作）
            await self._ensure_dev_env()
        if stage.number == 5:
            await self._validator_stage(ctx, stage)
        elif stage.number == 6:
            await self._hardener_stage(ctx, stage)
        elif stage.number == 7:
            await self._final_stage(ctx, stage)
        else:
            if stage.number == 4:
                # 续跑等路径：进入 Builder 阶段前确保脱敏设计存在且与 design.json 一致
                self._write_sanitized_design(ctx)
                # 宿主前置条件：exit 0 / 1 只记录（供 Packager 写入 manifest）；exit 2（无法判定）→ 整题 SKIP
                host = await self._run_gates(ctx, stage, ["check_host_prereq"])
                if host and host[0].exit_code == EXIT_UNDETERMINED:
                    await self._skip_for_host_prereq(ctx, stage, host[0])
                    return
            await self._agent_stage(ctx, stage, self._stage_gates(ctx, stage))

    # ================================================================== 续跑：failed → 失败阶段（--retry-failed）
    def _log_resume_preview(self, ctx: TaskContext) -> None:
        """``--dry-run --resume``：只说明正式续跑会怎么恢复，不改写任何状态。"""
        state = ctx.state
        if not ctx.resume:
            return
        term = state.termination
        if state.state is TaskState.SKIPPED and term is not None and term.reason == "host_prereq":
            ctx.log.info(
                "dry-run：题目处于 %s；正式 --resume 时将恢复为 %s 并从 %s 重跑 check_host_prereq（--dry-run 不改写状态）",
                term.describe(), STAGE_BY_NUMBER[4].from_state.value, STAGE_BY_NUMBER[4].label,
            )
            return
        if term is not None and term.kind == "failed":
            if not ctx.retry_failed:
                ctx.log.info("dry-run：题目处于 %s；不带 --retry-failed，正式 --resume 也不会续跑（--dry-run 不改写状态）", term.describe())
                return
            stage = next((s for s in STAGES if s.number > 0 and s.to_state.value == term.stage), None)
            if stage is None:
                ctx.log.info("dry-run：题目处于 %s；failed 的阶段 %r 没有对应的 StageDef，正式续跑也无法恢复", term.describe(), term.stage)
                return
            ctx.log.info(
                "dry-run：题目处于 %s；正式 --resume --retry-failed 时将恢复为 %s、从 %s 重新驱动并清空 retries / protocol_errors（当前 retries=%s）（--dry-run 不改写状态）",
                term.describe(), stage.from_state.value, stage.label, json.dumps(state.retries),
            )
            return
        if ctx.retry_failed and not state.state.is_terminal and (state.retries or state.protocol_errors):
            ctx.log.info(
                "dry-run：题目处于 %s；正式 --resume --retry-failed 时将清空 retries / protocol_errors（当前 retries=%s, protocol_errors=%s）（--dry-run 不改写状态）",
                state.state.value, json.dumps(state.retries), json.dumps(state.protocol_errors),
            )

    def _resume_failed_for_retry(self, ctx: TaskContext) -> bool:
        """``--resume --retry-failed``：把 ``failed(stage, reason)`` 的题恢复到失败阶段重跑。

        - ``termination.stage`` 是失败阶段的目标状态（如 ``built`` 对应 Stage 4），找到该 ``StageDef`` 后把状态恢复为它的 ``from_state``
          （Stage 4 即 ``generated``），随后由 ``_drive`` 从该阶段重新驱动；已通过且文件指纹未变的门禁结果仍按既有机制复用，
          已完成的前序阶段（Stage 1–3）不会再进入，因此不会重跑 ``check_research`` / ``check_design`` / ``check_generated``；
        - 清空本题的 ``retries`` 与 ``protocol_errors``（否则已达到 ``max_retries`` 的题恢复后会立刻再次判失败），``feedback_depth`` 同样清零
          （``FeedbackTracker`` 的深度本是"当前阶段内"的 pause 路由次数；``--retry-failed`` 是对失败阶段的一次新尝试，与 ``retries`` 同理，
          否则上一轮在同一阶段用掉的预算会让恢复后的第一次门禁反馈立刻 ``feedback depth exceeded``——Kanboard 单题续跑实测：depth 2/3 被保留，
          Builder 刚修好环境、路由第二个责任人时就超限）；``FeedbackTracker.counts``（报告用的推诿统计）保留；
        - 原终止原因记入 ``history``：``{"from": "failed", "to": <恢复到的状态>, "reason": "retry-failed", "original_reason": …}``；
        - ``unsuitable`` 是 Analyzer 对 CVE 本身的判定，不在此列；
        - 不带 ``--retry-failed`` 时 ``failed`` 保持不续跑（避免误操作）。

        对已经可以直接 ``--resume`` 的非终止题（如停在 ``generated``），``--retry-failed`` 同样清空 ``retries`` / ``protocol_errors``：
        校准批次的 WeGIA 停在 ``generated`` 但 ``builder`` 重试已到上限，不清零的话 Stage 4 的第一次重试就会判失败。
        """
        state = ctx.state
        if not ctx.resume:
            return False
        term = state.termination
        if term is not None and term.kind == "failed":
            if not ctx.retry_failed:
                ctx.log.info("题目处于 %s；不带 --retry-failed，不续跑", term.describe())
                return False
            stage = next((s for s in STAGES if s.number > 0 and s.to_state.value == term.stage), None)
            if stage is None:
                ctx.log.error("failed 的阶段 %r 没有对应的 StageDef，无法恢复（保持 failed）", term.stage)
                return False
            original = term.describe()
            previous = stage.from_state
            depth_before = ctx.tracker.depth
            state.retries = {}
            state.protocol_errors = {}
            state.termination = None
            state.completed_at = None
            state.state = previous
            state.updated_at = utc_now_iso()
            ctx.tracker.reset()
            state.history.append(HistoryEntry("failed", previous.value, reason="retry-failed", original_reason=original))
            state.notes.append(
                f"{utc_now_iso()} resume --retry-failed: {original} → {previous.value}，从 {stage.label} 重新驱动；"
                f"retries / protocol_errors 已清零，feedback_depth {depth_before} → 0"
            )
            ctx.save()
            ctx.log.info(
                "续跑 --retry-failed：%s → 恢复为 %s，从 %s 重新驱动；retries / protocol_errors 已清零，feedback_depth %d → 0",
                original, previous.value, stage.label, depth_before,
            )
            return True
        if ctx.retry_failed and not state.state.is_terminal and (state.retries or state.protocol_errors or ctx.tracker.depth):
            depth_before = ctx.tracker.depth
            state.notes.append(
                f"{utc_now_iso()} resume --retry-failed: 非终止题 {state.state.value} 的重试 / 协议错误计数清零（retries={json.dumps(state.retries)}, protocol_errors={json.dumps(state.protocol_errors)}）"
                + (f"，feedback_depth {depth_before} → 0" if depth_before else "")
            )
            state.retries = {}
            state.protocol_errors = {}
            state.updated_at = utc_now_iso()
            ctx.tracker.reset()
            ctx.save()
            ctx.log.info("续跑 --retry-failed：题目处于 %s，retries / protocol_errors 已清零%s", state.state.value, f"，feedback_depth {depth_before} → 0" if depth_before else "")
        return False

    # ================================================================== 费用上限（orchestrator.max_cost_*_usd）
    def task_cost(self, ctx: TaskContext) -> float:
        """本题累计费用：``state.json`` 各 agent ``usage.cost`` 之和（跨 --resume）。"""
        return float(ctx.state.total_usage().cost)

    def batch_cost(self) -> float:
        """批次累计费用：批次内所有题 ``state.json`` ``usage.cost`` 之和（含此前运行已花的部分）。"""
        return float(sum(s.total_usage().cost for s in self._batch_states.values() if s is not None))

    def _cost_limit_reason(self, ctx: TaskContext) -> str | None:
        """返回触发费用上限的说明；未超限或未配置（``<= 0``）返回 ``None``。单题上限优先于批次上限。"""
        per = self.config.max_cost_per_task_usd
        batch = self.config.max_cost_batch_usd
        task_cost = self.task_cost(ctx)
        batch_cost = self.batch_cost()
        if per > 0 and task_cost >= per:
            return f"cost_limit: 本题累计费用 ${task_cost:.4f} ≥ 单题上限 ${per:.2f}（批次累计 ${batch_cost:.4f}）"
        if batch > 0 and batch_cost >= batch:
            return f"cost_limit: 批次累计费用 ${batch_cost:.4f} ≥ 批次上限 ${batch:.2f}（本题累计 ${task_cost:.4f}）"
        return None

    def _enforce_cost_limit(self, ctx: TaskContext, agent: AgentType) -> bool:
        """每轮 settled 之后（``usage`` 已更新）检查费用上限；超限时让本题以正常方式终止为 ``failed(cost_limit)``。

        只记录终止态并落盘：不启动下一轮由各调用方在 ``_prompt`` 返回后检查 ``state.is_terminal`` 保证；随后 ``_run_task_inner``
        的 ``finally`` 走正常收尾路径——向 worker 发 ``shutdown``（等待，必要时 kill）、``compose down`` 并按终止态删除本题镜像。
        **不以强杀进程实现**，也不动 ``retries`` / ``protocol_errors`` / 门禁记录。
        """
        if self.dry_run or ctx.state.state.is_terminal:
            return False
        reason = self._cost_limit_reason(ctx)
        if reason is None:
            return False
        stage = self._next_stage(ctx)
        stage_name = stage.to_state.value if stage is not None else ctx.state.state.value
        ctx.log.error("费用超限（%s 之后）→ failed(cost_limit)；不启动下一轮，按正常路径收尾（shutdown worker、回收 Docker）", agent.value)
        ctx.state.terminate(Termination(kind="failed", reason=reason, stage=stage_name))
        ctx.state.notes.append(f"{utc_now_iso()} cost_limit: {reason}；agent={agent.value}，各 agent 费用={json.dumps({k: round(v.cost, 4) for k, v in ctx.state.usage.items()})}")
        ctx.save()
        return True

    def _skip_for_batch_cost(self, ctx: TaskContext) -> bool:
        """启动一个题目的阶段之前检查批次费用上限：超限时**尚未开始**的题记为 ``skipped(cost_limit)``，不启动任何会话。

        已经开始的题不在这里处理（它们完成当前轮次后由 :meth:`_enforce_cost_limit` 判定）。终态题（如已 ``done``）不受影响。
        """
        if self.dry_run or ctx.state.state.is_terminal or self.config.max_cost_batch_usd <= 0:
            return False
        batch_cost = self.batch_cost()
        limit = self.config.max_cost_batch_usd
        if batch_cost < limit:
            return False
        task_cost = self.task_cost(ctx)
        stage = self._next_stage(ctx)
        detail = f"批次累计费用 ${batch_cost:.4f} ≥ 批次上限 ${limit:.2f}（本题此前已花 ${task_cost:.4f}），本题本次运行尚未开始，不启动"
        ctx.state.skip = {
            "reason": "cost_limit",
            "skip_reason": detail,
            "batch_cost": round(batch_cost, 6),
            "limit": limit,
            "task_cost": round(task_cost, 6),
            "at": utc_now_iso(),
        }
        if stage is not None:
            gates = list(stage.gates) if stage.number != 4 else ["check_host_prereq", "check_env_ready"]
            ctx.state.mark_skipped(gates, stage.to_state.value, "SKIP: cost_limit 批次费用超限，本题未启动")
        ctx.log.warning("批次费用超限 → 题目 skipped(cost_limit)：%s", detail)
        ctx.state.terminate(Termination(kind="skipped", reason="cost_limit", stage=stage.to_state.value if stage is not None else None))
        ctx.save()
        return True

    def _stage_terminated(self, ctx: TaskContext, agent: AgentType) -> bool:
        """``_prompt`` 之后：题目是否已被终止（目前只有费用上限会在这里终止）。"""
        if ctx.state.state.is_terminal and ctx.state.termination is not None and ctx.state.termination.reason.startswith("cost_limit"):
            ctx.log.info("%s：题目已因费用上限终止，不再处理本轮结果", agent.value)
            return True
        return False

    # ================================================================== SKIP（§13 宿主前置条件）
    def _resume_skipped_for_host_prereq(self, ctx: TaskContext) -> bool:
        """``--resume`` 续跑处于 ``skipped(host_prereq)`` 的题目：回到跳过前的状态，重新从 Stage 4 开始。

        宿主前置条件满足后再次执行 ``--resume``：清除 SKIP 的门禁记录与 ``check_host_prereq`` 的旧结果，
        状态恢复为跳过前的阶段（history 最后一次迁移的 ``from``，Stage 4 即 ``generated``），随后由 ``_drive``
        重新运行 ``check_host_prereq``——通过（exit 0）或明确不满足（exit 1）都继续 Builder；仍无法判定则再次 skipped。
        只在 ``--resume`` 时生效；不带 ``--resume`` 的运行由 Intake 重置状态。
        """
        state = ctx.state
        if not (ctx.resume and state.state is TaskState.SKIPPED and state.termination and state.termination.reason == "host_prereq"):
            return False
        # 一律回到 Stage 4 的起始状态重新开始：无论上次是在 Stage 4 还是续跑进入 Stage 5/6 时被跳过，
        # check_host_prereq 都要先重跑；已通过且文件未变的后续门禁结果仍按指纹复用
        previous = STAGE_BY_NUMBER[4].from_state  # generated
        state.notes.append(f"{utc_now_iso()} resume: skipped(host_prereq) at {state.termination.stage or '?'} → {previous.value}，重新运行 check_host_prereq（上次：{(state.skip or {}).get('skip_reason', '')}）")
        for gate in [g for g, rec in state.gate_results.items() if rec.skipped]:
            del state.gate_results[gate]
        state.gate_results.pop("check_host_prereq", None)
        state.skip = None
        state.termination = None
        state.completed_at = None
        state.state = previous
        state.updated_at = utc_now_iso()
        ctx.save()
        ctx.log.info("续跑：题目此前 skipped(host_prereq)，恢复为 %s 并重新运行 check_host_prereq", previous.value)
        return True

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
        """题目结束后回收 Docker 资源：``compose down``（容器 / 网络 / 卷）；题目已进入终止态时再删除本题镜像。

        镜像只在终止态（``done`` / ``failed`` / ``unsuitable`` / ``skipped``）删除：``--resume`` 续跑还要用的镜像——
        未终止的题目、``--phase1`` / ``--phase2`` 中途停下的题目——必须保留，否则续跑要重新构建。
        清理失败只记录告警，不改变题目的终止状态。
        """
        terminal = ctx.state.state.is_terminal
        try:
            result = await self.executor.cleanup_task(ctx.task_dir, ctx.task_id, remove_images=terminal)
            images = result.get("images")
            ctx.cleanup = {"compose_down": bool(result.get("success")), "images": images}
            if not result.get("success"):
                ctx.log.warning("compose down 未成功（不影响题目状态）：%s", _brief(result))
            if images is not None:
                if images.get("success"):
                    ctx.log.info("已按 compose 项目标签删除本题镜像 %d 个", len(images.get("removed") or []))
                else:
                    ctx.log.warning("镜像清理失败（不影响题目状态）：%s", images.get("error"))
        except Exception as exc:  # noqa: BLE001
            ctx.cleanup = {"compose_down": False, "images": None, "error": str(exc)}
            ctx.log.warning("清理 Docker 资源失败（不影响题目状态）：%s", exc)

    async def _cleanup_images_batch(self, results: list[TaskRunResult]) -> None:
        """批次结束：对终止态的题目补做一次镜像清理。

        逐题清理时镜像删除失败（或题目在本次运行前就已终止、没有经过清理路径）的，这里再试一次；非终止态的题目不动
        （续跑还要用），``docker.cleanup_images=false`` 或 ``--no-docker-cleanup`` 时整体跳过。失败只记录告警。
        """
        if not self.clean_docker or self.dry_run or not self.config.cleanup_images:
            return
        for r in results:
            if not r.state.state.is_terminal:
                continue
            images = (r.cleanup or {}).get("images")
            if images is not None and images.get("success"):
                continue
            try:
                res = await self.executor.cleanup_images(r.task_id)
                r.cleanup["images"] = res
                if res.get("success"):
                    logger.info("[%s] 批次收尾：已按 compose 项目标签删除本题镜像 %d 个", r.task_id, len(res.get("removed") or []))
                else:
                    logger.warning("[%s] 批次收尾：镜像清理失败（不影响题目状态）：%s", r.task_id, res.get("error"))
            except Exception as exc:  # noqa: BLE001 - 清理失败不影响结果
                r.cleanup["images"] = {"success": False, "error": str(exc)}
                logger.warning("[%s] 批次收尾：镜像清理异常（不影响题目状态）：%s", r.task_id, exc)

    def compose_project_header(self, ctx: TaskContext) -> str:
        """发给 builder / validator / hardener 的每轮 prompt 开头：compose 项目名（factory_guard 的 Docker 作用域校验用）。

        项目名 = ``gates.common.docker_project_name(docker.compose_project_prefix, state.json 当前的 task_id)``（Stage 2 之前
        task_id 为 CVE 编号，之后为 ``cf-...``，已含前缀时不再重复添加）。同一个值也写进 ``worker-config.json`` 的
        ``compose_project``，guard 对 builder / validator / hardener 的 ``docker compose -p`` 做严格比对；agent 读不到
        ``worker-config.json``，所以必须在提示文本里给出。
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
        ctx.state.add_usage(agent.value, settled.usage, duration_sec=settled.duration_sec)
        if settled.res_xml is None and settled.status == RESULT_STATUS_PAUSE:
            settled.res_xml = ctx.feedback.result_path(agent)
        # 每轮 settled 之后 usage 已更新：在这里检查费用上限（单题 / 批次），超限则记录 failed(cost_limit)，由调用方检查终态后不再启动下一轮
        self._enforce_cost_limit(ctx, agent)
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
            if self._stage_terminated(ctx, agent):
                return "terminated"

            # --- 基础设施错误（stalled / crashed / Connection lost / stdout closed）：共用退避 + 重试计数 + 续跑恢复路径
            if settled.status == "stalled" or self._crash_reason(settled) is not None:
                reason = settled.error or settled.status
                next_text = await self._infra_recovery(ctx, agent, settled)
                if next_text is None:
                    return on_retry_exhausted(f"{agent.value} {reason}")
                prompt_text = next_text
                continue

            # --- 会话总时长超时：记为一次失败
            if settled.timed_out or settled.status == "timeout":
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
                    "只操作本项目（docker compose -p 本轮提示开头给出的 compose 项目名）并继续完成任务。"
                )
                continue

            # --- 协议格式错误（结果块缺失 / 未闭合 / 状态无法识别…）：单独计数，不消耗门禁重试
            if settled.protocol_error:
                if self._count_protocol_error(ctx, agent):
                    return on_retry_exhausted(f"{agent.value} protocol error: {settled.protocol_error}")
                prompt_text = protocol_retry_prompt(agent, settled.protocol_error)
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

    def _write_sanitized_design(self, ctx: TaskContext, *, force: bool = False) -> bool:
        """生成 / 刷新 Builder 盲建用的 ``.factory/design/design.sanitized.json``；返回是否写入。

        design.json 原件含 canary / win / attack_chain，guard 禁止 builder 读取；本方法是脱敏副本的唯一生成方。
        文件缺失或 design.json 的哈希与副本记录的 ``_source_sha256`` 不一致时重新生成，并归属到 designer。
        """
        design_path = ctx.task_dir / ".factory" / "design" / "design.json"
        target = ctx.task_dir / SANITIZED_DESIGN_PATH
        if not design_path.is_file():
            return False
        try:
            design = json.loads(design_path.read_text(encoding="utf-8"))
            digest = hashlib.sha256(design_path.read_bytes()).hexdigest()  # 不走 (path,size,mtime) 缓存，避免同尺寸改写被漏判
        except (OSError, json.JSONDecodeError) as exc:
            ctx.log.warning("读取 design.json 失败，不生成脱敏副本: %s", exc)
            return False
        if not force and target.is_file():
            try:
                current = json.loads(target.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                current = None
            if isinstance(current, dict) and current.get("_source_sha256") == digest and "_sanitized_by" in current:
                return False
        canary = None
        seed = ctx.card.get("seed")
        slug = str(design.get("task_slug") or "") if isinstance(design, dict) else ""
        if seed is not None and slug:
            canary = compute_canary(seed, slug)
        payload = sanitize_design(design, canary=canary, source_sha256=digest)
        target.parent.mkdir(parents=True, exist_ok=True)
        with open(target, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        try:
            ctx.ownership.update_after_settled(AgentType.DESIGNER)
        except Exception as exc:  # pragma: no cover
            ctx.log.warning("更新归属失败: %s", exc)
        ctx.log.info("已生成 Builder 脱敏设计 %s（省略字段：%s）", SANITIZED_DESIGN_PATH.as_posix(), ", ".join(payload["_omitted"]) or "无")
        return True

    def _pass_stage(self, ctx: TaskContext, stage: StageDef, gates: list[str]) -> None:
        """阶段通过：重置反馈深度、记录指纹、迁移状态。"""
        ctx.tracker.reset()
        if stage.number == 2:
            # check_design 已通过：在进入 Stage 4 之前为 Builder 生成脱敏设计（参与指纹与归属）
            self._write_sanitized_design(ctx, force=True)
        ctx.state.stage_fingerprint[stage.to_state.value] = ctx.ownership.snapshot_fingerprint()
        ctx.state.transition(stage.to_state, gate=",".join(gates))
        if stage.number == 2:
            ctx.refresh_task_id()
        ctx.save()
        ctx.log.info("%s 通过 → %s", stage.label, stage.to_state.value)

    @staticmethod
    def _crash_reason(settled: Settled) -> str | None:
        """worker 进程 / 管道中断的判定：status=crashed，或错误信息含 Connection lost / worker stdout closed。"""
        if settled.status == "crashed":
            return settled.error or "crashed"
        err = settled.error or ""
        if "Connection lost" in err or "worker stdout closed" in err:
            return err
        return None

    async def _infra_recovery(self, ctx: TaskContext, agent: AgentType, settled: Settled) -> str | None:
        """stalled 与 crashed 共用的基础设施恢复路径。

        - 计入该 agent 的 ``retries``（超过 ``max_retries`` 返回 ``None``，不运行门禁、不记 protocol_error）；
        - crashed（或错误含 Connection lost / stdout closed）先完整 ``shutdown()`` 旧 worker；
        - 随后统一退避 ``orchestrator.crash_backoff_sec``（保证连续两次基础设施错误之间不可能同秒连发）；
        - crashed 在退避后 ``start()`` 新进程（``PiWorker.start`` 会等到 ready）；下一轮 ``_prompt`` 发送续跑提示。
        """
        is_crash = self._crash_reason(settled) is not None
        reason = settled.error or ("stalled" if settled.status == "stalled" and not is_crash else "crashed")
        if self._count_retry(ctx, agent):
            return None
        if is_crash:
            worker = ctx.sessions.get(agent)
            if worker is not None:
                try:
                    await worker.shutdown()
                except Exception as exc:  # noqa: BLE001 - 清理旧 worker 失败不阻断重启
                    ctx.log.warning("关闭中断的 worker 失败（继续重启）：%s", exc)
        backoff = self.config.crash_backoff_sec
        if backoff > 0:
            ctx.log.info("%s 基础设施错误重试退避 %.2fs：%s", agent.value, backoff, reason)
            await asyncio.sleep(backoff)
        if is_crash:
            worker = ctx.sessions.get(agent)
            if worker is not None and not worker.alive:
                try:
                    await worker.start()
                except Exception as exc:  # noqa: BLE001 - 下一次 _prompt / _get_worker 还会再尝试启动并进入退避重试
                    ctx.log.warning("退避后重启 worker 失败（将在发送 prompt 前重试）：%s", exc)
        if settled.status == "stalled" and not is_crash:
            return stall_retry_prompt(agent, reason)
        return crash_retry_prompt(agent, reason)

    def _count_retry(self, ctx: TaskContext, agent: AgentType) -> bool:
        """计一次重试；返回是否已超过 ``max_retries``。"""
        retries = ctx.state.inc_retry(agent.value)
        ctx.save()
        if retries > self.config.max_retries:
            return True
        ctx.log.warning("%s 第 %d/%d 次重试", agent.value, retries, self.config.max_retries)
        return False

    def _count_protocol_error(self, ctx: TaskContext, agent: AgentType) -> bool:
        """记一次结果块的协议格式错误；返回是否已超过 ``orchestrator.max_protocol_errors``（与门禁重试分开计数）。"""
        n = ctx.state.inc_protocol_error(agent.value)
        ctx.save()
        limit = self.config.max_protocol_errors
        if n > limit:
            ctx.log.error("%s 协议格式错误 %d 次（上限 %d）→ failed", agent.value, n, limit)
            return True
        ctx.log.warning("%s 结果块格式错误（第 %d/%d 次，不计入门禁重试）", agent.value, n, limit)
        return False

    def _owner_for_check(self, ctx: TaskContext, check: dict[str, Any], fallback: AgentType) -> AgentType:
        """一个失败子项的负责 agent。

        优先用子项自带的 ``owner``（门禁作者显式声明的 agent 名，如 ``static:target_app_static_dirs`` → generator：
        Generator 在 Stage 3 产出 ``environment/target-app/``）；没有或无法映射时把 ``target``（文件路径）按
        ownership.json 与静态规则解析（注意静态规则 ``environment/`` → builder 会把整个 target-app 归给 Builder，
        所以不能反过来让路径优先）；都没有则沿用门禁级 ``owner_hint`` 的解析结果（与旧结果兼容）。
        """
        name = str(check.get("owner") or "")
        if name:
            try:
                return AgentType(name)
            except ValueError:
                pass
        target = str(check.get("target") or "")
        if target:
            owner = ctx.feedback.resolve_owner(target, ctx.ownership)
            if owner is not None:
                return owner
        return fallback

    def _group_failed_checks_by_owner(
        self, ctx: TaskContext, outcome: GateOutcome, default: AgentType
    ) -> list[tuple[AgentType, list[dict[str, Any]]]]:
        """把一个门禁的未通过子项按负责 agent 分组（保持子项顺序）；结果 JSON 没有子项信息时返回空列表。"""
        checks = outcome.failed_checks()
        if not checks:
            return []
        fallback = self._owner_for_outcome(ctx, outcome, default)
        groups: dict[AgentType, list[dict[str, Any]]] = {}
        for c in checks:
            groups.setdefault(self._owner_for_check(ctx, c, fallback), []).append(c)
        return list(groups.items())

    @staticmethod
    def _checks_text(checks: list[dict[str, Any]], max_items: int = 8) -> str:
        lines = [f"- {c.get('name', '?')}: {c.get('detail', '')}" for c in checks]
        return "\n".join(lines[:max_items])

    async def _gate_feedback(self, ctx: TaskContext, stage: StageDef, agent: AgentType, failed: list[GateOutcome]) -> str:
        """门禁失败：按 ``failed_owners``（或兼容的 ``owner_hint``）+ ``ownership.json`` 决定去向。

        一个门禁里未通过的子项可能分属不同的 agent（如 ``check_zero_leak`` 的静态目录子项归 generator、
        镜像文件系统子项归 builder）：按子项各自的 ``target`` / ``owner`` 解析出负责 agent 后分组，每个 agent
        只收到自己负责的失败项（消息头注明该门禁共几个子项未通过、其余已反馈给谁），分别路由给创建者
        （计入反馈深度）；结果 JSON 没有子项信息时退回整体的 ``owner_hint``。属于本阶段 agent 的失败项
        与其它 agent "已修复"的说明一起返回。终止时返回空串。
        """
        own: list[str] = []
        routed: dict[AgentType, list[str]] = {}
        for o in failed:
            groups = self._group_failed_checks_by_owner(ctx, o, agent)
            if not groups:
                owner = self._owner_for_outcome(ctx, o, agent)
                msg = ctx.feedback.format_gate_feedback(o.gate, o.summary(), o.result_path)
                if owner is agent:
                    own.append(msg)
                else:
                    routed.setdefault(owner, []).append(msg)
                continue
            total = sum(len(v) for _, v in groups)
            others = {owner_.value: len(v) for owner_, v in groups}
            for owner, checks in groups:
                text = self._checks_text(checks)
                if len(groups) > 1:
                    rest = ", ".join(f"{n}（{k} 个）" for k, n in others.items() if k != owner.value)
                    text = (
                        f"本门禁共 {total} 个子项未通过，以下 {len(checks)} 个由你负责；其余 {rest} 已分别反馈给对应的 agent。\n"
                        + text
                    )
                msg = ctx.feedback.format_gate_feedback(o.gate, text, o.result_path)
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
        while True:
            next_prompt: str | None = None
            if self._stage_terminated(ctx, target):
                return False, f"{target.value} cost_limit"
            if settled.status == "stalled" or self._crash_reason(settled) is not None:
                # 创建者发生基础设施错误：计创建者自身的重试，共用退避与恢复路径，不把责任算到发起方头上
                next_prompt = await self._infra_recovery(ctx, target, settled)
                if next_prompt is None:
                    return False, f"{target.value} {settled.error or settled.status}"
            elif not (settled.timed_out or settled.status == "timeout") and settled.protocol_error:
                # 创建者的回复没有合规的 <result> 块：只要求它重发结果块，不计入"未能修复"
                if self._count_protocol_error(ctx, target):
                    ctx.state.terminate(failed_termination(stage.to_state.value, f"{target.value} protocol error: {settled.protocol_error}"))
                    ctx.save()
                    return False, f"{target.value} protocol error: {settled.protocol_error}"
                next_prompt = protocol_retry_prompt(target, settled.protocol_error)
            if next_prompt is None:
                break
            settled = await self._prompt(ctx, target, next_prompt)
            self._after_settled(ctx, target, settled)
        if settled.timed_out or settled.status == "timeout":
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
                if self._stage_terminated(ctx, agent):
                    return
                if settled.status == "stalled" or self._crash_reason(settled) is not None:
                    reason = settled.error or settled.status
                    next_prompt = await self._infra_recovery(ctx, agent, settled)
                    if next_prompt is None:
                        return self._fail_stage7(ctx, stage, f"judger {reason}")
                    prompt_text = next_prompt
                    continue
                if settled.timed_out or settled.status == "timeout":
                    reason = settled.error or settled.status
                    if self._count_retry(ctx, agent):
                        return self._fail_stage7(ctx, stage, f"judger {reason}")
                    prompt_text = retry_prompt(agent, reason)
                    continue
                if settled.protocol_error:
                    if self._count_protocol_error(ctx, agent):
                        return self._fail_stage7(ctx, stage, f"judger protocol error: {settled.protocol_error}")
                    prompt_text = protocol_retry_prompt(agent, settled.protocol_error)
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
                    prompt_text = (
                        f"{intro}\n\n上一轮的评审记录不可用（{plan_error}）。请按 <plan> 契约重新输出 <result>："
                        "<plan> 必须是合法 JSON，steps 恰好 3 步；expect.contains 只能是题面逐字逐大小写引用的字符串，"
                        "非空时必须附 expect.source，不确定就给 []；跨步骤传值用 extract + {{name}}，不要写 <...> 占位符。示例："
                        "{{\"steps\":[{{\"method\":\"GET\",\"url\":\"/\",\"headers\":{{}},\"body\":null,\"expect\":{{\"status\":200,\"contains\":[]}}}}]}}。"
                    )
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
            errors = plan.get("_errors") if isinstance(plan.get("_errors"), list) else []
            extra = "".join(f"；{e}" for e in [str(x) for x in errors if x != plan.get("_error")][:4])
            return f"Judger 评审计划非法：{plan.get('_error')}{extra}"
        if not isinstance(steps, list) or not steps:
            return "Judger 评审计划缺少 steps"
        if review_path.exists():
            try:
                review = review_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                review = ""
            if judger_flags_bypass_risk(review):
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


# ---------------------------------------------------------------- Builder 盲建用脱敏设计
#: design.json 中 Builder 构建环境需要的字段（白名单）；其余字段（canary / win / attack_chain / leak_guard / cwe / family / instruction）一律不给
SANITIZED_DESIGN_KEYS: tuple[str, ...] = ("task_slug", "vertical", "feasibility", "product", "entry", "evidence", "rungs", "reskin", "persona")
SANITIZED_DESIGN_PATH = Path(".factory") / "design" / "design.sanitized.json"
REDACTED = "[REDACTED]"


def _scrub(value: Any, secret: str) -> Any:
    """递归把字符串中出现的 secret 替换为 REDACTED。"""
    if isinstance(value, str):
        return value.replace(secret, REDACTED) if secret else value
    if isinstance(value, list):
        return [_scrub(v, secret) for v in value]
    if isinstance(value, dict):
        return {k: _scrub(v, secret) for k, v in value.items()}
    return value


def sanitize_design(design: dict[str, Any], *, canary: str | None = None, source_sha256: str = "") -> dict[str, Any]:
    """生成 ``.factory/design/design.sanitized.json`` 的内容（Builder 盲建时唯一可读的设计文件）。

    - 白名单保留：``task_slug`` / ``vertical`` / ``feasibility`` / ``product`` / ``entry`` / ``evidence`` / ``rungs`` / ``reskin`` / ``persona``；
    - ``product`` 去掉 ``fix_ref``（修复提交指向漏洞说明，Builder 用 ``task-deps/fix.diff`` 即可）；
    - ``evidence`` 只留 ``grade`` / ``source``（``path`` 是漏洞汇点路径，不给）；
    - 不保留 ``canary`` / ``win`` / ``attack_chain`` / ``leak_guard`` / ``cwe`` / ``family`` / ``instruction``：
      canary 值、获胜条件、攻击链、漏洞文件 / 参数、漏洞类别都会让 Builder "照答案搭环境"；
    - ``entry.low_priv_account`` 保留（题面公开的低权限账号，Builder 做健康检查 / 冒烟登录需要）；
    - 任何位置出现的 canary 值（共享约定 1）都被替换为 ``[REDACTED]``。
    """
    src = design if isinstance(design, dict) else {}
    out: dict[str, Any] = {k: copy.deepcopy(src[k]) for k in SANITIZED_DESIGN_KEYS if k in src}
    if isinstance(out.get("product"), dict):
        out["product"] = {k: v for k, v in out["product"].items() if k != "fix_ref"}
    if isinstance(out.get("evidence"), dict):
        out["evidence"] = {k: v for k, v in out["evidence"].items() if k in ("grade", "source")}
    out["_sanitized_by"] = "orchestrator"
    out["_note"] = "Builder 盲建用脱敏副本：编排器在 check_design 通过后由 design.json 生成；design.json 原件对 builder 不可见。"
    out["_omitted"] = sorted(k for k in src if k not in SANITIZED_DESIGN_KEYS)
    out["_source_sha256"] = source_sha256
    return _scrub(out, canary) if canary else out


def _brief(value: Any, limit: int = 300) -> str:
    text = json.dumps(value, ensure_ascii=False, default=str)
    return text if len(text) <= limit else text[: limit - 1] + "…"


_BYPASS_RISK_RE = re.compile(r"bypass[\s_-]*risk|绕过(?:漏洞)?(?:拿分|得分)|比漏洞更简单", re.IGNORECASE)
_BYPASS_NEGATION_RE = re.compile(
    r"\b(no|not|without|none|false|absent|free of)\b|不存在|没有|未发现|未见|未出现|不构成|无需|无\s*(?:bypass|绕过|风险|此风险)"
    # judger 提示词模板规定的写法 "### D. bypass_risk：无（基于…）" / "bypass_risk: 无"：冒号后紧跟否定词
    r"|[：:]\s*(?:无|没有|否|不存在|未见|未发现|no\b|none\b|false\b)",
    re.IGNORECASE,
)


def judger_flags_bypass_risk(review: str) -> bool:
    """Judger 评审文本是否**标注**了 bypass_risk（比漏洞更简单的拿分路径）。

    按行判断：出现 bypass_risk / 绕过拿分 等字样且同一行没有否定词才算标注；
    "no bypass_risk"、"不存在 bypass_risk"、"未发现绕过路径" 是正常的否定结论。
    """
    for line in (review or "").splitlines():
        if _BYPASS_RISK_RE.search(line) and not _BYPASS_NEGATION_RE.search(line):
            return True
    return False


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


__all__ = ["AsyncOrchestrator", "TaskContext", "TaskRunResult", "PHASES", "SANITIZED_DESIGN_KEYS", "SANITIZED_DESIGN_PATH", "failed_termination", "unsuitable_termination", "infer_cve_id", "sanitize_design"]
