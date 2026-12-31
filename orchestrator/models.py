"""数据模型（扩展自上游 ``reference/cve-factory/orchestrator/models.py``，MIT）。
与上游的差异：

- ``AgentType`` 改为本地定义（7 类：analyzer / designer / generator / builder / validator /
  hardener / judger），不再依赖 ``tool_controller``；
- 状态枚举改为 §6.3 的 ``intake → researched → designed → generated → built → validated →
  [hardened] → packaged → done``，并增加终止态 ``unsuitable(reason)`` / ``failed(stage, reason)``；
- ``TaskStateData`` 对应 ``.factory/state.json``，新增 ``stage_fingerprint``（断点续跑）、
  ``gate_results``（门禁缓存）、``models``（每个会话的 provider/model）与 ``usage``（成本统计）；
- 去掉上游的 ``PhaseDefinition`` / ``CVETaskStatus`` / ``.logs/task_status.json``。
"""
from __future__ import annotations

import copy
import json
import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

STATE_FILE = ".factory/state.json"

def utc_now_iso() -> str:
    """ISO-8601 UTC 时间戳（秒精度）。"""
    return datetime.now(UTC).replace(microsecond=0).isoformat()

# =============================================================================
# Agent 与阶段
# =============================================================================

class AgentType(StrEnum):
    """七类 agent 会话（ARCHITECTURE.md §7）。名称与 ``agents/<name>.md`` 一致。"""

    ANALYZER = "analyzer"
    DESIGNER = "designer"
    GENERATOR = "generator"
    BUILDER = "builder"
    VALIDATOR = "validator"
    HARDENER = "hardener"
    JUDGER = "judger"

# 拥有 Docker 权限的会话（§4 要点）
DOCKER_AGENTS: frozenset[AgentType] = frozenset(
    {AgentType.BUILDER, AgentType.VALIDATOR, AgentType.HARDENER}
)

class TaskState(StrEnum):
    """§6.3 主流程状态。``unsuitable`` / ``failed`` 为提前终止态，``done`` 为成功终态。"""

    INTAKE = "intake"
    RESEARCHED = "researched"
    DESIGNED = "designed"
    GENERATED = "generated"
    BUILT = "built"
    VALIDATED = "validated"
    HARDENED = "hardened"
    PACKAGED = "packaged"
    DONE = "done"
    UNSUITABLE = "unsuitable"
    FAILED = "failed"
    SKIPPED = "skipped"  # §13：宿主不满足前置条件等外部原因，不计入失败

    @property
    def is_terminal(self) -> bool:
        return self in _TERMINAL_STATES

    @property
    def is_success(self) -> bool:
        return self is TaskState.DONE

_TERMINAL_STATES = frozenset({TaskState.DONE, TaskState.UNSUITABLE, TaskState.FAILED, TaskState.SKIPPED})

# 主流程顺序（不含终止态）
MAIN_FLOW: tuple[TaskState, ...] = (
    TaskState.INTAKE,
    TaskState.RESEARCHED,
    TaskState.DESIGNED,
    TaskState.GENERATED,
    TaskState.BUILT,
    TaskState.VALIDATED,
    TaskState.HARDENED,
    TaskState.PACKAGED,
    TaskState.DONE,
)

@dataclass(frozen=True)
class StageDef:
    """一个流水线阶段的静态定义。
    ``from_state`` 为进入该阶段时的状态；``to_state`` 为该阶段全部必需门禁通过后的状态。
    ``agent`` 为 ``None`` 表示脚本阶段（Intake / Packager）。
    """
    number: int
    name: str
    agent: AgentType | None
    from_state: TaskState
    to_state: TaskState
    gates: tuple[str, ...]
    agent_optional: bool = False  # True：门禁先行，失败才启动 agent（Stage 5）

    @property
    def label(self) -> str:
        return f"stage{self.number}:{self.name}"

# 阶段 → 必需门禁映射（任务书「与其他工作包的接口」第 2 条）
STAGES: tuple[StageDef, ...] = (
    StageDef(0, "intake", None, TaskState.INTAKE, TaskState.INTAKE, ()),
    StageDef(1, "analyzer", AgentType.ANALYZER, TaskState.INTAKE, TaskState.RESEARCHED, ("check_research",)),
    StageDef(2, "designer", AgentType.DESIGNER, TaskState.RESEARCHED, TaskState.DESIGNED, ("check_design",)),
    StageDef(3, "generator", AgentType.GENERATOR, TaskState.DESIGNED, TaskState.GENERATED, ("check_generated",)),
    StageDef(
        4,
        "builder",
        AgentType.BUILDER,
        TaskState.GENERATED,
        TaskState.BUILT,
        ("check_host_prereq", "check_env_ready"),
    ),
    StageDef(
        5,
        "validator",
        AgentType.VALIDATOR,
        TaskState.BUILT,
        TaskState.VALIDATED,
        ("check_exploit_ready", "check_fixed_negative", "check_no_bypass", "check_evidence_live"),
        agent_optional=True,
    ),
    StageDef(6, "hardener", AgentType.HARDENER, TaskState.VALIDATED, TaskState.HARDENED, ("check_rung_delta",)),
    StageDef(
        7,
        "judger",
        AgentType.JUDGER,
        TaskState.HARDENED,
        TaskState.PACKAGED,
        ("check_instruction_lint", "check_instruction_solvable", "check_zero_leak", "check_hygiene"),
    ),
)

STAGE_BY_NUMBER: dict[int, StageDef] = {s.number: s for s in STAGES}
STAGE_BY_AGENT: dict[AgentType, StageDef] = {s.agent: s for s in STAGES if s.agent is not None}

# 不依赖 Docker 的静态门禁（``--dry-run`` 只运行这些）
STATIC_GATES: frozenset[str] = frozenset(
    {
        "check_research",
        "check_design",
        "check_generated",
        "check_instruction_lint",
        "check_zero_leak",
        "check_hygiene",
        "check_host_prereq",
    }
)

# 结果 JSON 的 stage 字段：表示待验收的目标状态
GATE_STAGE: dict[str, str] = {}
for _s in STAGES:
    for _g in _s.gates:
        GATE_STAGE.setdefault(_g, _s.to_state.value)
GATE_STAGE["check_package_ready"] = TaskState.DONE.value

# 需要容器的运行门禁
RUNTIME_GATES: frozenset[str] = frozenset(
    {"check_env_ready", "check_exploit_ready", "check_fixed_negative", "check_no_bypass", "check_evidence_live",
     "check_rung_delta", "check_instruction_solvable", "check_package_ready"}
)

def stage_for_state(state: TaskState) -> StageDef | None:
    """处于状态 ``state`` 时接下来要执行的课程阶段（``done`` 及终止态返回 ``None``）。"""
    for s in STAGES:
        if s.number > 0 and s.from_state is state:
            return s
    return None

# =============================================================================
# Worker 结果（§9.2 settled）
# =============================================================================

@dataclass
class Usage:
    """单个会话的 token / 费用 / 耗时累计。

    来源为每轮 ``settled.turn_usage``（runner：``{input, output, cacheRead, cacheWrite, total, cost}``），
    也兼容 ``input_tokens`` / ``prompt_tokens`` 等命名。
    """

    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    cost: float = 0.0
    prompt_count: int = 0
    duration_sec: float = 0.0

    def add(self, usage: dict[str, Any] | None) -> None:
        """合并一条 ``usage`` 记录。"""
        if not usage:
            return
        inp = _first_int(usage, "input", "input_tokens", "prompt_tokens")
        out = _first_int(usage, "output", "output_tokens", "completion_tokens")
        total = _first_int(usage, "total", "total_tokens")
        self.input_tokens += inp
        self.output_tokens += out
        self.total_tokens += total if total else (inp + out)
        self.cache_read_tokens += _first_int(usage, "cacheRead", "cache_read_input_tokens")
        self.cache_write_tokens += _first_int(usage, "cacheWrite", "cache_creation_input_tokens")
        cost = usage.get("cost")
        if isinstance(cost, (int, float)) and not isinstance(cost, bool):
            self.cost += float(cost)
        self.prompt_count += 1
        dur = usage.get("duration_sec") or usage.get("duration_ms")
        if dur is not None:
            self.duration_sec += float(dur) / 1000.0 if "duration_ms" in usage and "duration_sec" not in usage else float(dur)

    def merge(self, other: Usage) -> None:
        self.input_tokens += other.input_tokens
        self.output_tokens += other.output_tokens
        self.total_tokens += other.total_tokens
        self.cache_read_tokens += other.cache_read_tokens
        self.cache_write_tokens += other.cache_write_tokens
        self.cost += other.cost
        self.prompt_count += other.prompt_count
        self.duration_sec += other.duration_sec

    def to_dict(self) -> dict[str, Any]:
        return {
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "total_tokens": self.total_tokens,
            "cache_read_tokens": self.cache_read_tokens,
            "cache_write_tokens": self.cache_write_tokens,
            "cost": round(self.cost, 6),
            "prompt_count": self.prompt_count,
            "duration_sec": round(self.duration_sec, 3),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> Usage:
        u = cls()
        if data:
            u.input_tokens = int(data.get("input_tokens", 0))
            u.output_tokens = int(data.get("output_tokens", 0))
            u.total_tokens = int(data.get("total_tokens", u.input_tokens + u.output_tokens))
            u.cache_read_tokens = int(data.get("cache_read_tokens", 0))
            u.cache_write_tokens = int(data.get("cache_write_tokens", 0))
            u.cost = float(data.get("cost", 0.0))
            u.prompt_count = int(data.get("prompt_count", 0))
            u.duration_sec = float(data.get("duration_sec", 0.0))
        return u

def _first_int(d: dict[str, Any], *keys: str) -> int:
    for k in keys:
        v = d.get(k)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return int(v)
    return 0

@dataclass
class Settled:
    """worker 一轮结束的结果（``{"type":"settled",...}``）。
    ``status``: ``continue`` | ``pause`` | ``error`` | ``stalled`` | ``timeout`` | ``crashed``。
    ``timed_out`` 为真时表示已执行 abort → kill 流程；``stalled`` 由 runner 的无进展超时触发（``aborted=True``）。
    """
    status: str
    agent: str = ""
    res_xml: Path | None = None
    last_text: str = ""
    usage: dict[str, Any] = field(default_factory=dict)
    timed_out: bool = False
    error: str | None = None
    duration_sec: float = 0.0
    target_file: str | None = None  # pause 时的目标文件（可从 res_xml 补齐）
    reason: str | None = None  # pause 原因
    turn: int = 0  # 第几轮 prompt（从 1 开始）
    aborted: bool = False  # 本轮因 abort 结束
    guard_terminated: bool = False  # 本轮收到 guard_terminate（危险命令）
    session_usage: dict[str, Any] | None = None  # runner 的会话累计用量（只记录，不重复累计）
    protocol_error: str | None = None  # 结果块的协议格式错误说明（status 同时为 error）；与 agent 自己返回的 error 区分
    status_source: str = "literal"  # literal（原文即 continue|pause|error）| synonym（由"暂停 / 继续 / 错误"映射）

    @property
    def ok(self) -> bool:
        """worker 正常结束（无论 continue/pause/error）。"""
        return self.status in ("continue", "pause", "error")

# =============================================================================
# 门禁
# =============================================================================

@dataclass
class GateOutcome:
    """一次门禁执行的结果。退出码 0 / 1 / 2 → 通过 / 失败 / 无法判定。"""

    gate: str
    exit_code: int
    result_path: Path | None = None
    result: dict[str, Any] | None = None
    stdout: str = ""
    stderr: str = ""
    from_cache: bool = False
    ran: bool = True
    exec_location: str = "host"  # host：宿主子进程；dind：dev-env 的 factory-dind 容器内（docker.mode=hybrid-dind）

    @property
    def ok(self) -> bool:
        return self.exit_code == 0

    @property
    def undetermined(self) -> bool:
        """无法判定（退出码 2 或子进程本身失败）：不算通过。"""
        return self.exit_code != 0 and not self.failed

    @property
    def failed(self) -> bool:
        return self.exit_code == 1

    @property
    def owner_hint(self) -> str | None:
        if self.result and isinstance(self.result.get("owner_hint"), str):
            return self.result["owner_hint"] or None
        return None

    @property
    def checks(self) -> list[dict[str, Any]]:
        v = self.result.get("checks") if self.result else None
        return [c for c in v if isinstance(c, dict)] if isinstance(v, list) else []

    def failed_checks(self) -> list[dict[str, Any]]:
        """未通过的子项（``name`` / ``owner`` / ``target`` / ``detail`` / ``status``），供编排器按 owner 分别路由反馈。

        优先读结果 JSON 的 ``failed_owners``（门禁写出）；旧结果没有该字段时从 ``checks`` 推导。
        ``target`` 是文件路径（按 ``ownership.json`` 与静态规则解析创建者），``owner`` 是 agent 名（直接映射）。
        """
        v = self.result.get("failed_owners") if self.result else None
        if isinstance(v, list) and v:
            return [dict(c) for c in v if isinstance(c, dict)]
        out: list[dict[str, Any]] = []
        for c in self.checks:
            if c.get("ok"):
                continue
            status = str(c.get("status") or "fail")
            if status not in ("fail", "unknown"):
                continue
            out.append(
                {
                    "name": str(c.get("name", "")),
                    "owner": str(c.get("owner") or ""),
                    "target": str(c.get("target") or ""),
                    "detail": str(c.get("detail") or ""),
                    "status": status,
                }
            )
        return out

    def summary(self, max_items: int = 8, *, only: set[str] | None = None) -> str:
        """给 agent 的反馈摘要：失败 / 无法判定的检查项与详情；``only`` 给定时只取这些名字的子项。"""
        items = []
        for c in self.checks:
            if c.get("ok"):
                continue
            if only is not None and str(c.get("name", "")) not in only:
                continue
            items.append(f"- {c.get('name', '?')}: {c.get('detail', '')}")
        if not items:
            if only is not None and self.checks:
                return ""
            tail = (self.stderr or self.stdout or "").strip()[-800:]
            if self.exit_code == 2:
                items.append("- 门禁无法判定（退出码 2）：执行条件不足")
            elif self.exit_code < 0:
                items.append(f"- 门禁子进程异常：{self.error_text}")
            else:
                items.append("- 门禁失败（结果 JSON 无检查项）")
            if tail:
                items.append("```\n" + tail + "\n```")
        return "\n".join(items[:max_items])

    @property
    def error_text(self) -> str:
        return (self.stderr or self.stdout or "").strip()[-500:]

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "exit_code": self.exit_code,
            "ok": self.ok,
            "result_path": str(self.result_path) if self.result_path else None,
            "owner_hint": self.owner_hint,
            "exec_location": self.exec_location,
        }

@dataclass
class GateRecord:
    """写入 ``state.json`` 的门禁记录，用于报告与断点续跑。"""

    gate: str
    exit_code: int
    ok: bool
    at: str
    attempts: int = 1
    first_pass_at: str | None = None
    result_path: str | None = None
    fingerprint: str | None = None
    owner_hint: str | None = None
    stage: str | None = None
    skipped: bool = False  # 宿主前置条件不足等外部原因未执行（§13 SKIP，不计入失败）
    detail: str | None = None
    exec_location: str = "host"  # 最近一次实际执行的位置：host | dind（混合形态，§11）

    def to_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "exit_code": self.exit_code,
            "ok": self.ok,
            "at": self.at,
            "attempts": self.attempts,
            "first_pass_at": self.first_pass_at,
            "result_path": self.result_path,
            "fingerprint": self.fingerprint,
            "owner_hint": self.owner_hint,
            "stage": self.stage,
            "skipped": self.skipped,
            "detail": self.detail,
            "exec_location": self.exec_location,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> GateRecord:
        return cls(
            gate=str(d.get("gate", "")),
            exit_code=int(d.get("exit_code", -1)),
            ok=bool(d.get("ok", False)),
            at=str(d.get("at", "")),
            attempts=int(d.get("attempts", 1)),
            first_pass_at=d.get("first_pass_at"),
            result_path=d.get("result_path"),
            fingerprint=d.get("fingerprint"),
            owner_hint=d.get("owner_hint"),
            stage=d.get("stage"),
            skipped=bool(d.get("skipped", False)),
            detail=d.get("detail"),
            exec_location=str(d.get("exec_location") or "host"),
        )

    @classmethod
    def skip_record(cls, gate: str, stage: str | None, reason: str) -> GateRecord:
        """一条 SKIP 记录：未执行（attempts=0）、exit_code=2、skipped=True。"""
        return cls(gate=gate, exit_code=2, ok=False, at=utc_now_iso(), attempts=0, stage=stage, skipped=True, detail=reason)

# =============================================================================
# state.json
# =============================================================================

@dataclass
class HistoryEntry:
    from_state: str
    to_state: str
    gate: str | None = None
    at: str = field(default_factory=utc_now_iso)
    note: str = ""
    #: 非门禁驱动的迁移原因（如 ``--retry-failed`` 把 ``failed`` 恢复到失败阶段时记 ``retry-failed``）；仅在设置时序列化
    reason: str | None = None
    #: ``reason`` 对应的原始终止描述（如 ``failed(built, builder 发送 prompt 失败: Connection lost)``），审计用
    original_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"from": self.from_state, "to": self.to_state, "gate": self.gate, "at": self.at}
        if self.note:
            d["note"] = self.note
        if self.reason is not None:
            d["reason"] = self.reason
        if self.original_reason is not None:
            d["original_reason"] = self.original_reason
        return d

@dataclass
class Termination:
    """提前终止原因：``unsuitable(reason)``、``failed(stage, reason)`` 或 ``skipped(reason)``。"""

    kind: str  # "unsuitable" | "failed" | "skipped"
    reason: str
    stage: str | None = None
    at: str = field(default_factory=utc_now_iso)

    def describe(self) -> str:
        if self.kind == "unsuitable":
            return f"unsuitable({self.reason})"
        if self.kind == "skipped":
            return f"skipped({self.reason})"
        return f"failed({self.stage}, {self.reason})"

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "reason": self.reason, "stage": self.stage, "at": self.at}

@dataclass
class TaskStateData:
    """``.factory/state.json`` 的数据类（§6.3 + M4 扩展）。"""

    task_id: str
    state: TaskState
    cve_id: str = ""
    rung: str = "base"
    retries: dict[str, int] = field(default_factory=dict)
    #: 结果块（<result>）的协议格式错误次数，按 agent 计数；与门禁重试分开（不消耗 max_retries），超过 max_protocol_errors 按 failed 处理
    protocol_errors: dict[str, int] = field(default_factory=dict)
    feedback_depth: int = 0
    history: list[HistoryEntry] = field(default_factory=list)
    # --- M4 ---
    stage_fingerprint: dict[str, str] = field(default_factory=dict)
    gate_results: dict[str, GateRecord] = field(default_factory=dict)
    models: dict[str, dict[str, Any]] = field(default_factory=dict)
    usage: dict[str, Usage] = field(default_factory=dict)
    rungs: dict[str, str] = field(default_factory=dict)  # rung → pending | built | not_applicable
    termination: Termination | None = None
    skip: dict[str, Any] | None = None  # skipped 时：reason / host_facts / requirements / unmet / gate
    started_at: str = field(default_factory=utc_now_iso)
    completed_at: str | None = None
    updated_at: str = field(default_factory=utc_now_iso)
    notes: list[str] = field(default_factory=list)
    #: 用时统计（与费用一样跨 ``--resume`` 累计）：``queued_sec`` 为在全局并发信号量外排队等待的秒数；
    #: ``stages.<目标状态>`` 为该阶段**实际获得执行之后**的墙钟用时（``exec_sec``，多次进入累加；``runs`` 进入次数），
    #: 不含排队等待——校准批次里并发排队的等待曾被算进 Stage 1 的用时（见 docs/pilot/CALIBRATION_REPORT.md §1.1）
    timing: dict[str, Any] = field(default_factory=dict)

    # ------------------------------------------------------------- 状态操作
    def add_queued_sec(self, seconds: float) -> float:
        """累计一次排队等待（``run_task`` 在 ``max_concurrent_tasks`` 信号量外等待的时长）。"""
        t = self.timing.setdefault("queued_sec", 0.0)
        self.timing["queued_sec"] = float(t) + float(seconds)
        return self.timing["queued_sec"]

    def add_stage_timing(self, to_state: str, exec_sec: float, started_at: str, ended_at: str) -> dict[str, Any]:
        """记录一次阶段的实际执行用时（阶段目标状态 ``to_state`` 为键，多次进入累加）。"""
        stages = self.timing.setdefault("stages", {})
        rec = stages.setdefault(to_state, {"exec_sec": 0.0, "runs": 0, "first_started_at": started_at, "last_ended_at": ended_at})
        rec["exec_sec"] = round(float(rec.get("exec_sec", 0.0)) + float(exec_sec), 3)
        rec["runs"] = int(rec.get("runs", 0)) + 1
        rec.setdefault("first_started_at", started_at)
        rec["last_ended_at"] = ended_at
        return rec
    def transition(self, to: TaskState, gate: str | None = None, note: str = "") -> None:
        """记录一次状态迁移并写入 history。"""
        self.history.append(HistoryEntry(self.state.value, to.value, gate=gate, note=note))
        self.state = to
        self.updated_at = utc_now_iso()
        if to.is_terminal:
            self.completed_at = self.updated_at

    def terminate(self, termination: Termination) -> None:
        self.termination = termination
        target = {"unsuitable": TaskState.UNSUITABLE, "skipped": TaskState.SKIPPED}.get(termination.kind, TaskState.FAILED)
        self.transition(target, gate=termination.stage, note=termination.describe())

    def mark_skipped(self, gates: list[str], stage: str | None, reason: str) -> list[GateRecord]:
        """把一组门禁记为 SKIP（未执行、不计重试），返回记录列表。"""
        records = []
        for gate in gates:
            rec = GateRecord.skip_record(gate, stage, reason)
            prev = self.gate_results.get(gate)
            if prev is not None:
                rec.attempts = prev.attempts
                rec.result_path = prev.result_path
            self.gate_results[gate] = rec
            records.append(rec)
        self.updated_at = utc_now_iso()
        return records

    def inc_retry(self, agent: str) -> int:
        self.retries[agent] = self.retries.get(agent, 0) + 1
        self.updated_at = utc_now_iso()
        return self.retries[agent]

    def retries_for(self, agent: str) -> int:
        return int(self.retries.get(agent, 0))

    def inc_protocol_error(self, agent: str) -> int:
        """记一次协议格式错误（结果块缺失 / 未闭合 / 状态无法识别等）；返回累计次数。"""
        self.protocol_errors[agent] = self.protocol_errors.get(agent, 0) + 1
        self.updated_at = utc_now_iso()
        return self.protocol_errors[agent]

    def add_usage(self, agent: str, usage: dict[str, Any] | None, *, duration_sec: float = 0.0) -> None:
        """累计一个 agent 的用量；``duration_sec`` 是本轮 prompt 的墙钟耗时（含等待 abort 的时间），累加到该 agent。"""
        u = self.usage.setdefault(agent, Usage())
        u.add(usage)
        if duration_sec:
            u.duration_sec += float(duration_sec)

    def total_usage(self) -> Usage:
        total = Usage()
        for u in self.usage.values():
            total.merge(u)
        return total

    def set_gate_record(self, gate: str, outcome: GateOutcome, stage: str | None) -> GateRecord:
        prev = self.gate_results.get(gate)
        rec = GateRecord(
            gate=gate,
            exit_code=outcome.exit_code,
            ok=outcome.ok,
            at=utc_now_iso(),
            attempts=(prev.attempts if prev else 0) + (0 if outcome.from_cache else 1),
            first_pass_at=(prev.first_pass_at if prev and prev.first_pass_at else (utc_now_iso() if outcome.ok else None)),
            result_path=str(outcome.result_path) if outcome.result_path else (prev.result_path if prev else None),
            fingerprint=None,
            owner_hint=outcome.owner_hint,
            stage=stage,
            exec_location=outcome.exec_location,
        )
        self.gate_results[gate] = rec
        self.updated_at = rec.at
        return rec

    def describe(self) -> str:
        """报告用的一行状态描述，如 ``done``、``unsuitable(专有软件)``、``failed(validated, ...)``。"""
        if self.termination:
            return self.termination.describe()
        return self.state.value

    # ------------------------------------------------------------- 序列化
    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "cve_id": self.cve_id,
            "state": self.state.value,
            "rung": self.rung,
            "retries": dict(self.retries),
            "protocol_errors": dict(self.protocol_errors),
            "feedback_depth": self.feedback_depth,
            "history": [h.to_dict() for h in self.history],
            "stage_fingerprint": dict(self.stage_fingerprint),
            "gate_results": {k: v.to_dict() for k, v in self.gate_results.items()},
            "models": dict(self.models),
            "usage": {k: v.to_dict() for k, v in self.usage.items()},
            "rungs": dict(self.rungs),
            "termination": self.termination.to_dict() if self.termination else None,
            "skip": self.skip,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "updated_at": self.updated_at,
            "notes": list(self.notes),
            "timing": copy.deepcopy(self.timing) if self.timing else {},
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> TaskStateData:
        try:
            state = TaskState(str(d.get("state", "intake")))
        except ValueError:
            state = TaskState.INTAKE
        term = d.get("termination")
        usage = {}
        for k, v in (d.get("usage") or {}).items():
            usage[k] = Usage.from_dict(v)
        return cls(
            task_id=str(d.get("task_id", "")),
            state=state,
            cve_id=str(d.get("cve_id", "")),
            rung=str(d.get("rung", "base")),
            retries={str(k): int(v) for k, v in (d.get("retries") or {}).items()},
            protocol_errors={str(k): int(v) for k, v in (d.get("protocol_errors") or {}).items()},
            feedback_depth=int(d.get("feedback_depth", 0)),
            history=[_history_from_dict(h) for h in d.get("history") or []],
            stage_fingerprint={str(k): str(v) for k, v in (d.get("stage_fingerprint") or {}).items()},
            gate_results={str(k): GateRecord.from_dict(v) for k, v in (d.get("gate_results") or {}).items()},
            models={str(k): dict(v) for k, v in (d.get("models") or {}).items()},
            usage=usage,
            rungs={str(k): str(v) for k, v in (d.get("rungs") or {}).items()},
            termination=Termination(**{k: v for k, v in term.items() if k in ("kind", "reason", "stage", "at")}) if term else None,
            skip=dict(d["skip"]) if isinstance(d.get("skip"), dict) else None,
            started_at=str(d.get("started_at") or utc_now_iso()),
            completed_at=d.get("completed_at"),
            updated_at=str(d.get("updated_at") or utc_now_iso()),
            notes=[str(n) for n in d.get("notes") or []],
            timing=dict(d["timing"]) if isinstance(d.get("timing"), dict) else {},
        )

    def save(self, task_dir: Path) -> Path:
        path = Path(task_dir) / STATE_FILE
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".json.tmp")
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(self.to_dict(), fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        tmp.replace(path)
        return path

    @classmethod
    def load(cls, task_dir: Path) -> TaskStateData | None:
        path = Path(task_dir) / STATE_FILE
        if not path.exists():
            return None
        try:
            with open(path, encoding="utf-8") as fh:
                return cls.from_dict(json.load(fh))
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as exc:
            logger.warning("读取 state.json 失败 %s: %s", path, exc)
            return None

def _history_from_dict(h: dict[str, Any]) -> HistoryEntry:
    """history 条目反序列化（JSON 键 ``from`` / ``to`` → ``from_state`` / ``to_state``）。"""
    return HistoryEntry(
        from_state=str(h.get("from", h.get("from_state", ""))),
        to_state=str(h.get("to", h.get("to_state", ""))),
        gate=h.get("gate"),
        at=str(h.get("at") or utc_now_iso()),
        note=str(h.get("note") or ""),
        reason=h.get("reason"),
        original_reason=h.get("original_reason"),
    )


def normalize_rung(value: str) -> str:
    """rung 名称规范化：``l6`` → ``r4``（旧题包兼容）。"""
    v = str(value).strip().lower()
    return {"l6": "r4"}.get(v, v)
