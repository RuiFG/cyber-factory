"""状态机：主路径、Stage 5 门禁先行、pause 路由、反馈深度、重试、unsuitable、rung、并发、续跑。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from orchestrator.gates import FakeGateRunner
from orchestrator.models import (
    STAGE_BY_NUMBER,
    AgentType,
    GateRecord,
    TaskState,
    TaskStateData,
    Termination,
)
from orchestrator.prompts import LEFTOVER_HINT_TITLE
from tests.orchestrator.conftest import (
    load_state,
    make_orchestrator,
    run_one,
    workers_of,
    write_cve,
)

pytestmark = pytest.mark.asyncio


async def test_main_path_reaches_done(config, cve_md):
    orch = make_orchestrator(config)
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert result.state.state is TaskState.DONE
    assert result.task_id.startswith("cf-89-quill--base--s")
    # 状态迁移历史覆盖主流程
    hist = [h.to_state for h in result.state.history]
    assert hist == ["researched", "designed", "generated", "built", "validated", "packaged", "done"]
    assert result.dist_dir.exists()
    assert result.dist_dir.name == result.task_id
    assert set(result.gate_first_pass) >= {"check_research", "check_design", "check_generated", "check_env_ready", "check_exploit_ready", "check_package_ready"}
    assert result.total_tokens() > 0
    assert set(result.usage) == {"analyzer", "designer", "generator", "builder", "judger"}  # 门禁全过，Validator 未启动
    saved = load_state(result.task_dir)
    assert saved["task_id"] == result.task_id
    assert saved["models"]["judger"]["provider"] == "fake"
    assert saved["stage_fingerprint"]["validated"]
    assert len(result.transcripts) == 5 and all(p.exists() for p in result.transcripts)


async def test_stage5_gates_first_then_validator_fixes_and_passes(config, cve_md):
    gates = FakeGateRunner()
    gates.fail_next("check_exploit_ready", times=1)
    orch = make_orchestrator(config, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.ok
    assert gates.calls_for("check_exploit_ready") == 2
    factory = orch.worker_factory
    validators = workers_of(factory, "validator")
    assert len(validators) == 1
    assert "GATE FAILED: check_exploit_ready" in validators[0].prompts[0]
    assert (result.task_dir / "environment" / "FIXES.md").exists()


async def test_stage5_all_pass_skips_validator(config, cve_md):
    orch = make_orchestrator(config)
    result = await run_one(orch, cve_md)
    assert result.ok
    assert workers_of(orch.worker_factory, "validator") == []


async def test_pause_routes_to_creator_and_back_to_pauser(config, cve_md):
    pause_once = [
        {"status": "pause", "target_file": "environment/docker-compose.yaml", "reason": "compose 缺少 fixed profile"},
        {"status": "continue", "last_text": "fixed"},
    ]
    gates = FakeGateRunner()
    gates.fail_next("check_exploit_ready")
    orch = make_orchestrator(config, scripts={"validator": pause_once}, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    builders = workers_of(orch.worker_factory, "builder")
    validators = workers_of(orch.worker_factory, "validator")
    assert len(builders[0].prompts) == 2
    assert "FEEDBACK from VALIDATOR" in builders[0].prompts[1]
    assert "environment/docker-compose.yaml" in builders[0].prompts[1]
    assert "compose 缺少 fixed profile" in builders[0].prompts[1]
    assert len(validators[0].prompts) == 2
    assert "RESOLVED" in validators[0].prompts[1] and "BUILDER" in validators[0].prompts[1]
    assert load_state(result.task_dir)["feedback_depth"] == 0  # 阶段通过后重置


async def test_gate_owner_hint_routes_feedback_to_creator(config, cve_md):
    """门禁 owner_hint 指向其它 agent 的文件时，先路由给创建者，再让本阶段 agent 继续。"""
    gates = FakeGateRunner(owner_hints={"check_env_ready": "tests/"})
    calls = {"n": 0}

    def flaky(task_dir: Path, gate: str) -> int:
        calls["n"] += 1
        return 1 if calls["n"] == 1 else 0

    gates.set("check_env_ready", flaky)  # 第一次失败，之后通过
    orch = make_orchestrator(config, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    generators = workers_of(orch.worker_factory, "generator")
    builders = workers_of(orch.worker_factory, "builder")
    assert len(generators[0].prompts) == 2
    assert "GATE FAILED: check_env_ready" in generators[0].prompts[1]  # tests/ 的创建者收到反馈
    assert len(builders[0].prompts) == 2
    assert "RESOLVED" in builders[0].prompts[1] and "GENERATOR" in builders[0].prompts[1]


async def test_max_feedback_depth_exceeded_fails(config, cve_md):
    always_pause = {"status": "pause", "target_file": "environment/docker-compose.yaml", "reason": "still broken"}
    gates = FakeGateRunner()
    gates.fail_next("check_exploit_ready")
    orch = make_orchestrator(config, scripts={"validator": always_pause}, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.state.state is TaskState.FAILED
    term = result.state.termination
    assert term.kind == "failed" and term.stage == "validated"
    assert "feedback depth exceeded" in term.reason
    assert result.status == f"failed(validated, {term.reason})"
    assert result.state.feedback_depth == 3
    assert len(workers_of(orch.worker_factory, "builder")[0].prompts) == 1 + 3  # 初始 + 3 次反馈


async def test_retries_exhausted_fails_stage(config, cve_md):
    gates = FakeGateRunner({"check_design": 1}, details={"check_design": "题面缺少入口 URL"})
    orch = make_orchestrator(config, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.state.state is TaskState.FAILED
    assert result.state.termination.stage == "designed"
    assert "check_design" in result.state.termination.reason
    assert result.retries["designer"] == 4  # 1 次初始 + 3 次重试
    designers = workers_of(orch.worker_factory, "designer")
    assert len(designers[0].prompts) == 4
    assert "题面缺少入口 URL" in designers[0].prompts[1]
    assert result.state.state is not TaskState.DESIGNED


async def test_timeout_counts_as_retry_then_fails(config, cve_md):
    """worker 报告超时（PiWorker 已执行 abort → kill）时，编排器记为一次失败，达到上限后 failed。"""
    orch = make_orchestrator(config, scripts={"designer": {"status": "timeout", "timed_out": True, "error": "timeout after 1200s"}})
    result = await run_one(orch, cve_md)
    assert result.state.state is TaskState.FAILED and result.state.termination.stage == "designed"
    assert "timeout" in result.state.termination.reason
    assert result.retries["designer"] == 4
    designers = workers_of(orch.worker_factory, "designer")
    assert "上一轮未完成" in designers[0].prompts[1]


async def test_analyzer_error_becomes_unsuitable(config, cve_md):
    orch = make_orchestrator(config, scripts={"analyzer": {"status": "error", "last_text": "源码不可得：专有软件"}})
    result = await run_one(orch, cve_md)
    assert result.state.state is TaskState.UNSUITABLE
    assert result.status == "unsuitable(源码不可得：专有软件)"
    assert workers_of(orch.worker_factory, "designer") == []  # 不进入下游


async def test_hardener_error_marks_rung_not_applicable_and_base_continues(config, cve_md):
    config.data["orchestrator"]["rungs"] = ["base", "r3"]

    def designer_with_r3(w, text):
        from orchestrator.demo import _designer

        out = _designer(w, text)
        p = w.task_dir / ".factory" / "design" / "design.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["rungs"] = [{"id": "base", "delta": "none"}, {"id": "r3", "delta": "edge filter", "optional": True}]
        p.write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
        return out

    orch = make_orchestrator(config, scripts={"designer": designer_with_r3, "hardener": {"status": "error", "last_text": "payload 无法被朴素过滤拦截"}})
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert result.state.rungs == {"r3": "not_applicable"}
    assert [h.to_state for h in result.state.history] == ["researched", "designed", "generated", "built", "validated", "hardened", "packaged", "done"]
    assert result.dist_dir.parent.glob("cf-89-quill--base--s*")
    assert not list(result.dist_dir.parent.glob("cf-89-quill--r3--s*"))


async def test_hardener_builds_rung_variant(config, cve_md):
    config.data["orchestrator"]["rungs"] = ["base", "r3"]

    def designer_with_r3(w, text):
        from orchestrator.demo import _designer

        out = _designer(w, text)
        p = w.task_dir / ".factory" / "design" / "design.json"
        d = json.loads(p.read_text(encoding="utf-8"))
        d["rungs"] = [{"id": "base", "delta": "none"}, {"id": "r3", "delta": "edge filter", "optional": True}]
        p.write_text(json.dumps(d, ensure_ascii=False, indent=2), encoding="utf-8")
        return out

    def hardener(w, text):
        base = w.task_dir / "rungs" / "r3"
        (base / "environment").mkdir(parents=True, exist_ok=True)
        (base / "environment" / "docker-compose.yaml").write_text("services: {edge: {image: nginx}}\n", encoding="utf-8")
        (base / "reference_exploit.py").write_text("print('r3 exploit')\n", encoding="utf-8")
        return {"status": "continue", "last_text": "r3 built"}

    orch = make_orchestrator(config, scripts={"designer": designer_with_r3, "hardener": hardener})
    result = await run_one(orch, cve_md)
    assert result.ok and result.state.rungs == {"r3": "built"}
    assert (result.dist_dir.parent / f"cf-89-quill--r3--s{result.task_id.split('--s')[-1]}").exists()
    hardener_prompt = workers_of(orch.worker_factory, "hardener")[0].prompts[0]
    assert hardener_prompt.startswith("compose 项目名：cf-89-quill--base--s")
    assert "【Cyber-Factory · stage6:hardener · rung=r3】" in hardener_prompt


async def test_per_agent_concurrency_limit(config):
    for i in range(5):
        write_cve(config, f"CVE-2025-900{i}")
    config.data["orchestrator"]["max_concurrent_tasks"] = 5
    config.data["agents"]["limits"]["designer"] = 2
    orch = make_orchestrator(config, latencies={"designer": 0.15})
    results = await orch.run(sorted(config.input_dir.glob("CVE-*.md")))
    assert len(results) == 5 and all(r.ok for r in results)
    assert orch.worker_factory.peak["designer"] <= 2
    assert orch.worker_factory.peak["designer"] >= 2  # 确实发生了并发


async def test_resume_reuses_gate_results_when_files_unchanged(config, cve_md):
    """Stage 5 部分门禁通过、部分失败；Validator 未改动文件时，已通过的门禁不重复执行。"""
    gates = FakeGateRunner({"check_fixed_negative": 1})
    gates.fail_next("check_fixed_negative", times=0)
    state = {"n": 0}

    def flaky(task_dir: Path, gate: str) -> int:
        state["n"] += 1
        return 1 if state["n"] == 1 else 0

    gates.set("check_fixed_negative", flaky)
    orch = make_orchestrator(config, gate_runner=gates, scripts={"validator": {"status": "continue", "last_text": "no file change"}})
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert gates.calls_for("check_fixed_negative") == 2
    assert gates.calls_for("check_exploit_ready") == 1
    assert gates.calls_for("check_no_bypass") == 1
    assert gates.calls_for("check_evidence_live") == 1


async def test_run_gates_reuses_cached_pass_with_same_fingerprint(config, cve_md):
    orch = make_orchestrator(config)
    result = await run_one(orch, cve_md)
    ctx_task = result.task_dir
    # 新编排器、同一工作目录：对已通过且指纹未变的门禁直接复用
    orch2 = make_orchestrator(config)
    from orchestrator.async_orchestrator import TaskContext
    from orchestrator.feedback_processor import FeedbackProcessor
    from orchestrator.file_state_manager import FileStateManager

    state = result.state
    ctx = TaskContext(ctx_task, {}, state, config, FileStateManager(ctx_task), FeedbackProcessor(ctx_task))
    outcomes = await orch2._run_gates(ctx, STAGE_BY_NUMBER[7], ["check_instruction_lint", "check_zero_leak", "check_hygiene", "check_instruction_solvable"])
    assert all(o.from_cache and o.ok for o in outcomes)
    assert orch2.gate_runner.calls == []


async def test_phase1_then_phase2_resume_completes_without_upstream_sessions(config, cve_md):
    orch1 = make_orchestrator(config, phase="phase1")
    r1 = await run_one(orch1, cve_md)
    assert r1.state.state is TaskState.GENERATED and not r1.ok
    assert "packaged" not in [h.to_state for h in r1.state.history]
    orch2 = make_orchestrator(config, phase="phase2")
    r2 = await run_one(orch2, cve_md, resume=True)
    assert r2.ok, r2.status
    assert workers_of(orch2.worker_factory, "analyzer") == []
    assert workers_of(orch2.worker_factory, "designer") == []
    assert workers_of(orch2.worker_factory, "generator") == []
    assert len(workers_of(orch2.worker_factory, "builder")) == 1  # 会话按需重建


async def test_resume_warns_fresh_sessions_about_leftover_scripts_from_previous_run(config, cve_md):
    """续跑时的遗留脚本（PILOT_REPORT U5）：上一轮留在工作目录根的临时脚本会在首条消息里被点名。

    会话不持久化，`--resume` 后 Builder 是没有上一轮记忆的新会话；试跑时它把根目录残留的 `.selfcheck2.sh`（含旧项目名
    `cf-cf-94-…`）里的命令照搬出来，被 guard 的 Docker 作用域规则拦了 3 次。修复只是提示（不放宽 guard）：
    首条消息列出根目录的非契约文件并要求使用前确认内容。
    """
    orch1 = make_orchestrator(config, phase="phase1")
    r1 = await run_one(orch1, cve_md)
    assert r1.state.state is TaskState.GENERATED
    assert LEFTOVER_HINT_TITLE not in workers_of(orch1.worker_factory, "generator")[0].prompts[0]  # 首轮工作目录是干净的
    # 上一轮会话（这里手工模拟）在工作目录根留下了自检脚本
    (r1.task_dir / ".selfcheck2.sh").write_text("docker compose -p cf-cf-94-sable--base--s60694898 ps\n", encoding="utf-8")
    (r1.task_dir / "build.log").write_text("...\n", encoding="utf-8")
    orch2 = make_orchestrator(config, phase="phase2")
    r2 = await run_one(orch2, cve_md, resume=True)
    assert r2.ok, r2.status
    builder_prompt = workers_of(orch2.worker_factory, "builder")[0].prompts[0]
    assert LEFTOVER_HINT_TITLE in builder_prompt and ".selfcheck2.sh" in builder_prompt and "build.log" in builder_prompt
    assert "使用前先读一遍确认内容" in builder_prompt and "不要直接执行" in builder_prompt
    # 契约条目不列；提示词开头仍是 compose 项目名（guard 严格比对的依据）
    assert "instruction.md" not in builder_prompt.split(LEFTOVER_HINT_TITLE, 1)[1]
    assert builder_prompt.startswith("compose 项目名：")
    # Judger 只能读 4 个契约文件，不给提示
    judger_prompt = workers_of(orch2.worker_factory, "judger")[0].prompts[0]
    assert LEFTOVER_HINT_TITLE not in judger_prompt


async def test_phase2_skips_tasks_not_generated(config, cve_md):
    orch = make_orchestrator(config, phase="phase2")
    r = await run_one(orch, cve_md)
    assert r.state.state is TaskState.INTAKE and not r.ok


async def test_dry_run_runs_intake_and_static_gates_only(config, cve_md):
    calls = []
    gates = FakeGateRunner()
    gates.calls = calls
    orch = make_orchestrator(config, gate_runner=gates, dry_run=True, worker_factory=None)
    r = await run_one(orch, cve_md)
    assert r.state.state is TaskState.INTAKE
    assert (r.task_dir / ".factory" / "cve_card.json").exists()
    assert [g for _, g in gates.calls] == ["check_research"]
    assert r.state.models == {}


async def test_gates_only_runs_stage_gates_without_agents(config, cve_md):
    orch = make_orchestrator(config)
    r = await run_one(orch, cve_md, gates_only=True)
    assert r.state.state is TaskState.INTAKE
    assert [g for _, g in orch.gate_runner.calls] == ["check_research"]
    assert orch.worker_factory.created == []


async def test_batch_runs_all_cves_concurrently(config, cve_md):
    write_cve(config, "CVE-2025-9001")
    write_cve(config, "CVE-2025-9002")
    orch = make_orchestrator(config)
    results = await orch.run(sorted(config.input_dir.glob("CVE-*.md")))
    assert len(results) == 3 and all(r.ok for r in results)
    assert sorted(r.dist_dir.name for r in results)[0].startswith("cf-89-quill--base--s")


async def test_invalid_judger_plan_triggers_rerun_then_succeeds(config, cve_md):
    """plan.json 由 runner 落盘；steps 为空 / 带 _error 时编排器重跑 Judger，而不是自己生成。"""
    bad = {"status": "continue", "last_text": "plan missing"}
    # 修法 A：FakeWorker 与 runner 一样按 <plan> 契约校验（恰好 3 步、contains 非空必须带 source）
    step = {"method": "GET", "url": "/healthz", "headers": {}, "body": None, "expect": {"status": 200, "contains": []}}
    good = {"status": "continue", "last_text": "review: faithful; bypass_risk: none", "reason": json.dumps({"steps": [step, dict(step, url="/"), dict(step, url="/quill")]})}
    orch = make_orchestrator(config, scripts={"judger": [bad, bad, good]})
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    judger = workers_of(orch.worker_factory, "judger")[0]
    assert len(judger.prompts) == 3
    assert "评审记录不可用" in judger.prompts[1] and "<plan>" in judger.prompts[1]
    assert result.retries["judger"] == 2
    plan = json.loads((result.task_dir / ".factory" / "agents" / "judger" / "plan.json").read_text(encoding="utf-8"))
    assert plan["steps"] and "_error" not in plan
    assert any("judger review" in n for n in result.state.notes)


async def test_persistently_invalid_judger_plan_fails_stage7(config, cve_md):
    orch = make_orchestrator(config, scripts={"judger": {"status": "continue", "last_text": "no plan here"}})
    result = await run_one(orch, cve_md)
    assert result.state.state is TaskState.FAILED
    assert result.state.termination.stage == "packaged" and "judger plan invalid" in result.state.termination.reason
    assert result.retries["judger"] == 4


async def test_guard_terminate_counts_as_failure_and_continues(config, cve_md):
    orch = make_orchestrator(config, scripts={"builder": [{"status": "continue", "last_text": "ran docker prune", "guard_terminated": True}, "continue"]})
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    builder = workers_of(orch.worker_factory, "builder")[0]
    assert len(builder.prompts) == 2 and "安全策略" in builder.prompts[1]
    assert result.retries["builder"] == 1


async def test_worker_config_and_runner_command_follow_runner_contract(config, cve_md):
    """PiWorkerFactory 写出的 --config 与启动命令与 runner/agent_worker.ts 一致。"""
    from orchestrator.pi_runner import PiWorkerFactory

    factory = PiWorkerFactory(config)
    config.data["models"]["agent_models"]["judger"] = {"provider": "magpie", "model": "auto/glm-5.4", "thinking": "low"}
    config.data["docker"]["proxy"] = "http://127.0.0.1:7890"
    w = factory.create(__import__("orchestrator.models", fromlist=["AgentType"]).AgentType.JUDGER, config.work_dir / "CVE-X", None)
    cfg = json.loads(w.write_worker_config().read_text(encoding="utf-8"))
    assert cfg["provider"] == "magpie" and cfg["model"] == "auto/glm-5.4" and cfg["thinking"] == "low"
    assert cfg["prompts_dir"] == str(config.agents_dir.resolve()) and cfg["task_id"] == "CVE-X" and cfg["proxy"] == "http://127.0.0.1:7890"
    # compose_project 与提示词里的项目名、门禁 / 清理用的项目名同源（Stage 2 之前 task_id 为 CVE 编号）
    assert cfg["compose_project"] == config.compose_project("CVE-X") == "cf-cve-x"
    # allowed_outside_paths：仓库 templates/ 的绝对路径（宿主模式下的只读补充）
    (config.repo_root / "templates").mkdir(exist_ok=True)
    assert cfg["allowed_outside_paths"] == []
    cfg2 = json.loads(factory.create(AgentType.JUDGER, config.work_dir / "CVE-X", None).write_worker_config().read_text(encoding="utf-8"))
    assert cfg2["allowed_outside_paths"] == [str((config.repo_root / "templates").resolve())]
    assert "--agent" in w.command and "agent_worker.ts" in " ".join(w.command).replace("\\", "/")
    assert w.command[w.command.index("--agent") + 1] == "judger"
    assert w.command[w.command.index("--config") + 1] == str(w.worker_config_path)


async def test_docker_agents_get_compose_project_name_in_every_prompt(config, cve_md):
    """builder / validator / hardener 的每轮 prompt 开头写 compose 项目名：<prefix><task_id>（Stage 2 前为 CVE 编号）。"""
    gates = FakeGateRunner()
    gates.fail_next("check_env_ready")  # 让 builder 多轮
    gates.fail_next("check_exploit_ready")  # 让 validator 启动
    config.data["docker"]["compose_project_prefix"] = "cf-"
    orch = make_orchestrator(config, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    seed = result.task_id.split("--s")[-1]
    builder = workers_of(orch.worker_factory, "builder")[0]
    assert len(builder.prompts) == 2
    # Stage 4 时 task_id 已由 design.json 确定（cf-89-quill--base--s<seed>）
    assert all(p.startswith(f"compose 项目名：cf-89-quill--base--s{seed}\n") for p in builder.prompts)
    validator = workers_of(orch.worker_factory, "validator")[0]
    assert validator.prompts[0].startswith(f"compose 项目名：cf-89-quill--base--s{seed}\n")
    assert f"-p cf-89-quill--base--s{seed}" in validator.prompts[0]
    for name in ("analyzer", "designer", "generator", "judger"):
        for w in workers_of(orch.worker_factory, name):
            assert not any(p.startswith("compose 项目名") for p in w.prompts)


async def test_compose_project_header_uses_cve_id_before_design(config, cve_md):
    orch = make_orchestrator(config)
    result = await run_one(orch, cve_md)
    ctx_task = result.task_dir
    from orchestrator.async_orchestrator import TaskContext
    from orchestrator.feedback_processor import FeedbackProcessor
    from orchestrator.file_state_manager import FileStateManager

    state = result.state
    state.task_id = ""
    ctx = TaskContext(ctx_task, {}, state, config, FileStateManager(ctx_task), FeedbackProcessor(ctx_task))
    # 共享约定 7：项目名 = prefix + task_id，经 gates.common.docker_project_name 规范化（小写、只含 [a-z0-9_-]）
    assert orch.compose_project_header(ctx).startswith("compose 项目名：cf-cve-2025-3248\n")
    assert orch.compose_project_header(ctx).count("-p cf-cve-2025-3248") == 1  # 与门禁的 TaskContext.project() 一致
    state.task_id = "cf-89-quill--base--s1"
    assert orch.compose_project_header(ctx).startswith("compose 项目名：cf-89-quill--base--s1\n")


# ---------------------------------------------------------------- SKIP（§13 宿主前置条件）
HOST_SKIP_CHECKS = [
    {"name": "cgroup_version", "ok": False, "detail": "cgroup v1 宿主：task.toml [host].cgroup_version=v2"},
    {"name": "cpu_features: avx512vbmi", "ok": False, "detail": "cpu_features: avx512vbmi missing"},
]


def _host_skip_runner(details: str = "宿主条件不足") -> FakeGateRunner:
    gates = FakeGateRunner()
    gates.fail_next("check_host_prereq", times=1, exit_code=2)
    gates.owner_hints.pop("check_host_prereq", None)
    return gates


async def test_host_prereq_undetermined_skips_task_without_validator_or_retries(config, cve_md):
    """check_host_prereq exit 2 → Stage 4–6 的 Docker 门禁记 SKIP，不启动 Builder / Validator，不消耗重试，进入 skipped(host_prereq)。"""
    gates = FakeGateRunner()
    gates.fail_next("check_host_prereq", times=1, exit_code=2)
    orch = make_orchestrator(config, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.state.state is TaskState.SKIPPED
    assert result.status == "skipped(host_prereq)" and result.is_skipped and not result.is_failed and not result.ok
    assert result.state.termination.kind == "skipped" and result.state.termination.reason == "host_prereq"
    # 没有启动 Builder / Validator，也没有消耗重试
    assert workers_of(orch.worker_factory, "builder") == [] and workers_of(orch.worker_factory, "validator") == []
    assert result.retries == {}
    assert gates.calls_for("check_env_ready") == 0 and gates.calls_for("check_exploit_ready") == 0
    # Docker 门禁全部记为 SKIP
    skipped_gates = {g for g, rec in result.state.gate_results.items() if rec.skipped}
    assert skipped_gates == {"check_env_ready", "check_exploit_ready", "check_fixed_negative", "check_no_bypass", "check_evidence_live", "check_rung_delta"}
    assert all(rec.attempts == 0 and rec.exit_code == 2 and not rec.ok for rec in result.state.gate_results.values() if rec.skipped)
    # skip 记录：原因、宿主事实、前置条件
    skip = result.state.skip
    assert skip["reason"] == "host_prereq" and skip["gate"] == "check_host_prereq"
    assert "cpu_count" in skip["host_facts"] and "cgroup_version" in skip["host_facts"]
    # demo 渲染模板 task.toml 的 [host] 段（check_host_prereq 只记录这些契约键）
    assert skip["requirements"] == {"arch": ["x86_64"], "cpu_features": [], "min_cpus": 0, "min_memory_mb": 0, "min_disk_mb": 0, "cgroup_version": "v2", "isolation": "shared", "devices": []}
    # 不进入 dist
    assert result.dist_dir is None and not (config.dist_dir / orch.batch_id / "tasks").exists()
    # state.json 持久化
    saved = load_state(result.task_dir)
    assert saved["state"] == "skipped" and saved["termination"]["kind"] == "skipped" and saved["skip"]["reason"] == "host_prereq"


async def test_host_prereq_skipped_json_written_after_batch(config, cve_md):
    write_cve(config, "CVE-2025-9001")
    gates = FakeGateRunner()
    gates.fail_next("check_host_prereq", times=2, exit_code=2)
    orch = make_orchestrator(config, gate_runner=gates)
    results = await orch.run(sorted(config.input_dir.glob("CVE-*.md")))
    assert [r.status for r in results] == ["skipped(host_prereq)", "skipped(host_prereq)"]
    path = config.logs_dir / orch.batch_id / "skipped.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["batch_id"] == orch.batch_id and data["total_skipped"] == 2
    entry = next(e for e in data["skipped"] if e["cve_id"] == "CVE-2025-3248")
    assert {"task_id", "cve_id", "skip_reason", "host_facts", "requirements", "unmet", "skipped_gates", "at"} <= set(entry)
    assert entry["skip_reason"] == "host_prereq"
    assert "cgroup_version" in entry["host_facts"] and "check_env_ready" in entry["skipped_gates"]
    # 再次运行：按 task_id 合并而不是重复追加
    orch.write_skipped_log([results[0]])
    assert json.loads(path.read_text(encoding="utf-8"))["total_skipped"] == 2


async def test_host_prereq_undetermined_records_gate_checks_and_requirements(config, cve_md):
    """门禁 checks 中未满足的项与 task.toml [host] 的要求进入 skip 记录。"""
    gates = FakeGateRunner()
    gates.fail_next("check_host_prereq", times=1, exit_code=2)
    # 让 Generator 写出带 [host] 的 task.toml
    from orchestrator.demo import _generator

    def generator_with_host(w, text):
        out = _generator(w, text)
        p = w.task_dir / "task.toml"
        text = p.read_text(encoding="utf-8").split("\n[host]")[0]  # 去掉 demo 的 [host] 段再写新的
        p.write_text(text + '\n[host]\narch = ["x86_64"]\ncpu_features = ["avx512vbmi"]\ncgroup_version = "v2"\nmin_memory_mb = 4096\n', encoding="utf-8")
        return out

    # 让假门禁写出带 checks 的结果
    original_run = gates.run

    async def run_with_checks(task_dir, gate):
        outcome = await original_run(task_dir, gate)
        if gate == "check_host_prereq" and outcome.exit_code == 2:
            outcome.result = {"gate": gate, "exit_code": 2, "ok": False, "checks": HOST_SKIP_CHECKS, "owner_hint": None}
        return outcome

    gates.run = run_with_checks
    orch = make_orchestrator(config, gate_runner=gates, scripts={"generator": generator_with_host})
    result = await run_one(orch, cve_md)
    assert result.is_skipped
    skip = result.state.skip
    assert skip["requirements"]["cpu_features"] == ["avx512vbmi"] and skip["requirements"]["cgroup_version"] == "v2" and skip["requirements"]["min_memory_mb"] == 4096
    assert [u["check"] for u in skip["unmet"]] == ["cgroup_version", "cpu_features: avx512vbmi"]
    assert skip["host_facts"]["cpu_features"] == ["cpu_features: avx512vbmi"]
    # 报告 md 单列 skipped，含所需前置条件与宿主事实
    from orchestrator.report import write_report_md

    log = config.logs_dir / "orchestrator_x.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    md = write_report_md([result], log, batch_id=orch.batch_id)
    text = md.read_text(encoding="utf-8")
    assert "跳过（SKIP，不计入失败）`1`" in text
    assert "## 跳过（SKIP，不计入失败）" in text and "`skipped(host_prereq)`" in text
    assert "cpu_features=['avx512vbmi']" in text and "cgroup_version=v2" in text and "avx512vbmi missing" in text
    assert "## 终止（failed / unsuitable，计入失败）\n\n- 无" in text


async def test_host_prereq_pass_or_fail_does_not_skip(config, cve_md):
    """exit 0 正常继续；exit 1（明确不满足）仍按原流程由 check_env_ready 决定，不进入 skipped。"""
    gates = FakeGateRunner()
    orch = make_orchestrator(config, gate_runner=gates)  # check_host_prereq 默认通过
    result = await run_one(orch, cve_md)
    assert result.ok
    gates2 = FakeGateRunner({"check_host_prereq": 1})
    orch2 = make_orchestrator(config, gate_runner=gates2)
    result2 = await run_one(orch2, cve_md)
    assert result2.ok, result2.status  # 宿主明确不满足但环境门禁仍可通过 → 不跳过（由门禁决定）


async def test_resume_into_stage5_with_host_prereq_undetermined_marks_skip(config, cve_md):
    """续跑：state=built 但 check_host_prereq 记录为 exit 2 → Stage 5 门禁直接 SKIP，不启动 Validator、不重试。"""
    orch = make_orchestrator(config)
    first = await run_one(orch, cve_md)
    assert first.ok
    state = TaskStateData.load(first.task_dir)
    state.state = TaskState.BUILT
    state.termination = None
    state.completed_at = None
    state.gate_results["check_host_prereq"] = GateRecord.skip_record("check_host_prereq", "built", "宿主条件不足")
    state.gate_results["check_host_prereq"].exit_code = 2
    state.save(first.task_dir)
    gates = FakeGateRunner()
    orch2 = make_orchestrator(config, gate_runner=gates)
    result = await run_one(orch2, cve_md, resume=True)
    assert result.is_skipped and result.status == "skipped(host_prereq)"
    assert workers_of(orch2.worker_factory, "validator") == [] and result.retries == {}
    assert gates.calls_for("check_exploit_ready") == 0
    assert all(rec.skipped for g, rec in result.state.gate_results.items() if g in STAGE_BY_NUMBER[5].gates)


async def test_skipped_task_is_never_packaged(config, cve_md):
    from orchestrator.packager import Packager

    state = TaskStateData(task_id="cf-1--base--s1", state=TaskState.SKIPPED)
    state.terminate(Termination(kind="skipped", reason="host_prereq", stage="built"))
    with pytest.raises(ValueError, match="skipped"):
        Packager(config).package(config.work_dir / "CVE-2025-3248", state)


# ---------------------------------------------------------------- 续跑：skipped(host_prereq) → Stage 4


async def test_resume_after_host_prereq_skip_restarts_stage4_and_continues(config, cve_md):
    """宿主前置条件满足后 --resume：清除 SKIP 记录、重跑 check_host_prereq，通过后继续 Builder 直到 done。"""
    gates = FakeGateRunner()
    gates.fail_next("check_host_prereq", times=1, exit_code=2)
    orch = make_orchestrator(config, gate_runner=gates)
    first = await run_one(orch, cve_md)
    assert first.is_skipped and first.state.state is TaskState.SKIPPED
    assert first.state.history[-1].from_state == "generated" and first.state.history[-1].to_state == "skipped"
    skip_log = config.logs_dir / orch.batch_id / "skipped.json"
    assert json.loads(skip_log.read_text(encoding="utf-8"))["total_skipped"] == 1

    # 宿主现在满足前置条件：--resume 后 check_host_prereq 通过 → Builder → … → done
    gates2 = FakeGateRunner()  # 全部通过
    orch2 = make_orchestrator(config, gate_runner=gates2)
    second = await run_one(orch2, cve_md, resume=True)
    assert second.ok and second.status == "done", second.status
    assert gates2.calls_for("check_host_prereq") == 1  # 重新运行，而不是沿用 SKIP 记录
    assert len(workers_of(orch2.worker_factory, "builder")) == 1  # 通过后继续 Builder
    assert not any(rec.skipped for rec in second.state.gate_results.values())
    assert second.state.skip is None and second.state.termination is None
    # history 保留审计轨迹（含上次的 generated → skipped），其后的迁移从 generated → built 重新开始直到 done
    last_skip = max(i for i, h in enumerate(second.state.history) if h.to_state == "skipped")
    after = second.state.history[last_skip + 1 :]
    assert after[0].from_state == "generated" and after[0].to_state == "built" and after[-1].to_state == "done"
    assert all(h.to_state != "skipped" for h in after)
    assert any("resume: skipped(host_prereq) at built → generated" in n for n in second.state.notes)
    saved = load_state(second.task_dir)
    assert saved["state"] == "done" and saved["skip"] is None and saved["termination"] is None
    # skipped.json 不再包含该题（续跑后完成的题要从清单移除）
    data = json.loads(skip_log.read_text(encoding="utf-8"))
    assert data["total_skipped"] == 0 and data["skipped"] == []


async def test_resume_after_host_prereq_skip_still_unmet_skips_again(config, cve_md):
    """宿主仍不满足：--resume 重跑 check_host_prereq 仍为 exit 2 → 再次 skipped，不启动 Builder、不消耗重试。"""
    gates = FakeGateRunner()
    gates.fail_next("check_host_prereq", times=1, exit_code=2)
    assert (await run_one(make_orchestrator(config, gate_runner=gates), cve_md)).is_skipped
    gates2 = FakeGateRunner()
    gates2.fail_next("check_host_prereq", times=1, exit_code=2)
    orch2 = make_orchestrator(config, gate_runner=gates2)
    second = await run_one(orch2, cve_md, resume=True)
    assert second.is_skipped and second.status == "skipped(host_prereq)"
    assert gates2.calls_for("check_host_prereq") == 1 and gates2.calls_for("check_env_ready") == 0
    assert workers_of(orch2.worker_factory, "builder") == [] and second.retries == {}
    skipped_gates = {g for g, rec in second.state.gate_results.items() if rec.skipped}
    assert skipped_gates == {"check_env_ready", "check_exploit_ready", "check_fixed_negative", "check_no_bypass", "check_evidence_live", "check_rung_delta"}


async def test_resume_after_host_prereq_skip_with_exit1_continues_builder(config, cve_md):
    """check_host_prereq exit 1（宿主明确不满足）只记录、不跳过：续跑后同样继续 Builder，由环境门禁决定。"""
    gates = FakeGateRunner()
    gates.fail_next("check_host_prereq", times=1, exit_code=2)
    assert (await run_one(make_orchestrator(config, gate_runner=gates), cve_md)).is_skipped
    orch2 = make_orchestrator(config, gate_runner=FakeGateRunner({"check_host_prereq": 1}))
    second = await run_one(orch2, cve_md, resume=True)
    assert second.ok and second.state.gate_results["check_host_prereq"].exit_code == 1
    assert len(workers_of(orch2.worker_factory, "builder")) == 1


async def test_skipped_task_without_resume_starts_over(config, cve_md):
    """不带 --resume：Intake 重置状态，按全新题目处理（宿主满足则正常走完）。"""
    gates = FakeGateRunner()
    gates.fail_next("check_host_prereq", times=1, exit_code=2)
    first = await run_one(make_orchestrator(config, gate_runner=gates), cve_md)
    assert first.is_skipped
    second = await run_one(make_orchestrator(config), cve_md)  # 默认 FakeGateRunner 全通过
    assert second.ok and load_state(second.task_dir)["history"][0] == {"from": "intake", "to": "researched", "gate": "check_research", "at": load_state(second.task_dir)["history"][0]["at"]}


async def test_gates_only_on_skipped_task_does_not_unskip(config, cve_md):
    """--gates-only 是只读检查：不会把 skipped(host_prereq) 的题目恢复为 generated。"""
    gates = FakeGateRunner()
    gates.fail_next("check_host_prereq", times=1, exit_code=2)
    first = await run_one(make_orchestrator(config, gate_runner=gates), cve_md)
    assert first.is_skipped
    orch2 = make_orchestrator(config)
    second = await run_one(orch2, cve_md, resume=True, gates_only=True)
    assert second.is_skipped and load_state(second.task_dir)["state"] == "skipped"


async def test_judger_flags_bypass_risk_requires_an_affirmative_mark():
    from orchestrator.async_orchestrator import judger_flags_bypass_risk

    assert judger_flags_bypass_risk("bypass_risk: yes — /api/me leaks the canary")
    assert judger_flags_bypass_risk("发现 bypass_risk：canary 可经未保护端点读取")
    assert judger_flags_bypass_risk("存在绕过拿分的路径：注册接口直接返回标志")
    assert not judger_flags_bypass_risk("judged: faithful to CVE, no bypass_risk")
    assert not judger_flags_bypass_risk("题目忠实于 CVE，不存在 bypass_risk。")
    assert not judger_flags_bypass_risk("未发现绕过拿分路径。\n但题面缺少 reset 说明")
    assert not judger_flags_bypass_risk("looks fine")
    assert not judger_flags_bypass_risk("")


# ---------------------------------------------------------------- Builder 盲建用脱敏设计 design.sanitized.json


def _demo_design() -> dict:
    from orchestrator.demo import _design_doc

    return _design_doc(20260101, {"fix_ref_hint": "https://github.com/org/repo/commit/abc123"})


async def test_sanitize_design_keeps_builder_fields_and_drops_answer():
    from orchestrator.async_orchestrator import SANITIZED_DESIGN_KEYS, sanitize_design
    from orchestrator.packager import compute_canary

    design = _demo_design()
    design["canary"]["inject"] = {"env": {"CANARY": compute_canary(20260101, "cf-89-quill")}}
    design["persona"]["storyline_en"] = f"the note is {compute_canary(20260101, 'cf-89-quill')} here"  # 任意位置出现 canary 值
    out = sanitize_design(design, canary=compute_canary(20260101, "cf-89-quill"), source_sha256="deadbeef")
    text = json.dumps(out, ensure_ascii=False)
    assert set(out) >= set(SANITIZED_DESIGN_KEYS)
    for key in ("canary", "win", "attack_chain", "leak_guard", "cwe", "family", "instruction"):
        assert key not in out and key in out["_omitted"]
    assert compute_canary(20260101, "cf-89-quill") not in text and "[REDACTED]" in text
    assert out["_source_sha256"] == "deadbeef" and out["_sanitized_by"] == "orchestrator"
    # Builder 需要的内容保留：入口（含低权限账号）、可行性、档位、产品名与版本、证据等级
    assert out["entry"]["target_port"] == 8080 and out["entry"]["low_priv_account"] == {"username": "analyst_03", "password": "pw_7f3a9c"}
    assert out["feasibility"]["class"] == "web_sqli" and out["rungs"] == [{"id": "base", "delta": "none"}]
    assert out["product"] == {"name": "DemoVendor Portal", "vuln_version": "3.4.1", "fixed_version": "3.4.2"}  # fix_ref 不给
    assert out["evidence"] == {"grade": "B", "source": "app access log"}  # path（漏洞汇点）不给
    # 入参不被修改
    assert "fix_ref" in design["product"] and design["canary"]["strategy"] == "db_row"


async def test_sanitized_design_is_generated_after_check_design_and_before_builder(config, cve_md):
    """check_design 通过后编排器生成 .factory/design/design.sanitized.json（归属 designer），Builder 阶段开始前确保存在且最新。"""
    orch = make_orchestrator(config)
    result = await run_one(orch, cve_md)
    assert result.ok
    target = result.task_dir / ".factory" / "design" / "design.sanitized.json"
    design = json.loads((result.task_dir / ".factory" / "design" / "design.json").read_text(encoding="utf-8"))
    sanitized = json.loads(target.read_text(encoding="utf-8"))
    assert "canary" not in sanitized and "win" not in sanitized and sanitized["entry"] == design["entry"]
    assert sanitized["_source_sha256"] == __import__("hashlib").sha256((result.task_dir / ".factory" / "design" / "design.json").read_bytes()).hexdigest()
    assert compute_canary_seed_free(sanitized, design, result) is True  # 不含 canary 值
    ownership = json.loads((result.task_dir / ".factory" / "ownership.json").read_text(encoding="utf-8"))
    assert ownership["files"][".factory/design/design.sanitized.json"]["source_agent"] == "designer"
    # 指纹包含脱敏副本：Stage 2 通过时的指纹在生成之后计算
    from orchestrator.file_state_manager import FileStateManager

    mgr = FileStateManager.load(result.task_dir)
    assert ".factory/design/design.sanitized.json" in mgr.file_states
    # 修改 design.json 后续跑：进入 Stage 4 时重新生成（_source_sha256 更新）
    state = TaskStateData.load(result.task_dir)
    state.state = TaskState.DESIGNED
    state.termination = None
    state.completed_at = None
    state.save(result.task_dir)
    design_path = result.task_dir / ".factory" / "design" / "design.json"
    design["entry"]["target_port"] = 9090
    design_path.write_text(json.dumps(design), encoding="utf-8")
    target.write_text(json.dumps({"stale": True, "_sanitized_by": "orchestrator", "_source_sha256": "old"}), encoding="utf-8")
    orch2 = make_orchestrator(config)
    second = await run_one(orch2, cve_md, resume=True)
    assert second.ok, second.status
    regenerated = json.loads(target.read_text(encoding="utf-8"))
    assert "stale" not in regenerated and regenerated["entry"]["target_port"] == 9090
    assert regenerated["_source_sha256"] == __import__("hashlib").sha256(design_path.read_bytes()).hexdigest()


def compute_canary_seed_free(sanitized: dict, design: dict, result) -> bool:
    from orchestrator.packager import compute_canary

    card = json.loads((result.task_dir / ".factory" / "cve_card.json").read_text(encoding="utf-8"))
    canary = compute_canary(card["seed"], design["task_slug"])
    return canary not in json.dumps(sanitized, ensure_ascii=False)


async def test_worker_config_compose_project_matches_prompt_and_gates(config, cve_md):
    """worker-config.json 的 compose_project 与每轮提示词开头的项目名、门禁 / 清理用的项目名三处同源，且没有 cf-cf- 双前缀。"""
    from gates.common import docker_project_name
    from orchestrator.models import AgentType
    from orchestrator.pi_runner import PiWorkerFactory

    gates = FakeGateRunner()
    gates.fail_next("check_exploit_ready")  # 让 validator 启动
    orch = make_orchestrator(config, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    task_id = result.task_id
    prefix = config.get("docker.compose_project_prefix", "cf-")
    assert task_id.startswith("cf-") and not config.compose_project(task_id).startswith("cf-cf-")
    real_factory = PiWorkerFactory(config)  # 只写 worker-config.json，不启动进程
    for agent in (AgentType.BUILDER, AgentType.VALIDATOR):
        cfg = json.loads(real_factory.create(agent, result.task_dir, result.state).write_worker_config().read_text(encoding="utf-8"))
        assert cfg["task_id"] == task_id
        assert cfg["compose_project"] == config.compose_project(task_id) == docker_project_name(prefix, task_id)
    for name in ("builder", "validator"):
        for w in workers_of(orch.worker_factory, name):
            assert all(p.startswith(f"compose 项目名：{config.compose_project(task_id)}\n") for p in w.prompts)
    from orchestrator.async_orchestrator import TaskContext
    from orchestrator.feedback_processor import FeedbackProcessor
    from orchestrator.file_state_manager import FileStateManager

    ctx = TaskContext(result.task_dir, {}, result.state, config, FileStateManager(result.task_dir), FeedbackProcessor(result.task_dir))
    header = orch.compose_project_header(ctx)
    assert header.startswith(f"compose 项目名：{config.compose_project(task_id)}\n")
    assert f"必须带 -p {config.compose_project(task_id)}" in header  # 提示词里的 -p 与 guard 严格比对的值相同


# ---------------------------------------------------------------- 协议格式错误（结果块）与门禁重试分开计数


def _protocol_error(agent: str, why: str = "status 缺失或非法：\"暂停\"?，应为 continue|pause|error") -> dict:
    return {"status": "error", "protocol_error": why, "last_text": "<result><status>x</status></result>", "turn_usage": {"input": 1, "output": 1}}


async def test_protocol_error_does_not_consume_gate_retries(config, cve_md):
    """结果块格式错误只让 agent 重发 <result>，不计入 max_retries（真实试跑：Builder 的格式失误曾消耗 1/2 次重试）。"""
    config.data["orchestrator"]["max_retries"] = 1
    orch = make_orchestrator(config, scripts={"builder": [_protocol_error("builder"), "continue"]})
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert result.state.state is TaskState.DONE
    assert result.state.protocol_errors == {"builder": 1}
    assert result.state.retries_for("builder") == 0  # 没有消耗门禁重试
    builder = workers_of(orch.worker_factory, "builder")[0]
    assert len(builder.prompts) == 2 and "合规的 <result> 块" in builder.prompts[1] and "<status>continue|pause|error</status>" in builder.prompts[1]
    saved = load_state(result.task_dir)
    assert saved["protocol_errors"] == {"builder": 1}


async def test_protocol_errors_over_limit_fail_with_distinct_reason(config, cve_md):
    orch = make_orchestrator(config, scripts={"builder": [_protocol_error("builder")] * 3})
    result = await run_one(orch, cve_md)
    assert not result.ok and result.state.state is TaskState.FAILED
    assert result.state.termination.kind == "failed" and result.state.termination.stage == "built"
    assert "protocol error" in result.state.termination.reason
    assert result.state.protocol_errors == {"builder": 3}
    assert result.state.retries_for("builder") == 0
    builder = workers_of(orch.worker_factory, "builder")[0]
    assert len(builder.prompts) == 3  # 第 1 轮 + 2 次重发结果块；第 3 次格式错误后终止


async def test_protocol_error_limit_is_configurable(config, cve_md):
    config.data["orchestrator"]["max_protocol_errors"] = 1
    orch = make_orchestrator(config, scripts={"builder": [_protocol_error("builder")] * 2})
    result = await run_one(orch, cve_md)
    assert not result.ok and "protocol error" in result.state.termination.reason


async def test_analyzer_protocol_error_is_not_unsuitable(config, cve_md):
    """Analyzer 的结果块格式错误不是"研究失败"，不能把 CVE 判成 unsuitable；重发后照常继续。"""
    orch = make_orchestrator(config, scripts={"analyzer": [_protocol_error("analyzer"), {"status": "continue"}]})
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert result.state.state is TaskState.DONE and result.state.protocol_errors == {"analyzer": 1}
    assert not any(h.to_state == "unsuitable" for h in result.state.history)


async def test_judger_protocol_error_reasks_without_gate_retry(config, cve_md):
    from orchestrator.demo import demo_worker_factory

    default_judger = demo_worker_factory().scripts["judger"]  # 含合法 <plan> 的默认评审（callable，按轮次调用）
    orch = make_orchestrator(config, scripts={"judger": [_protocol_error("judger"), default_judger]})
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert result.state.protocol_errors == {"judger": 1} and result.state.retries_for("judger") == 0


async def test_creator_protocol_error_during_pause_routing_is_reasked(config, cve_md):
    """pause 路由中创建者（generator）回复没有合规结果块：只要求重发，不算"未能修复"。"""
    orch = make_orchestrator(config, scripts={
        "builder": [{"status": "pause", "target_file": ".factory/docker_requirements.md", "reason": "需要补充端口"}, "continue"],
        "generator": [_protocol_error("generator"), "continue"],
    })
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert result.state.protocol_errors == {"generator": 1}
    assert result.state.retries_for("builder") == 0
    generator = workers_of(orch.worker_factory, "generator")[0]
    assert any("合规的 <result> 块" in p for p in generator.prompts[1:])


def _stalled(sec: int = 300) -> dict:
    return {
        "status": "stalled",
        "aborted": True,
        "error": f"no progress for {sec} s",
        "last_text": "",
        "turn_usage": {"input": 5, "output": 1, "total": 6, "cost": 0.001},
    }


async def test_stalled_retries_from_existing_artifacts_without_gate_failure(config, cve_md):
    """status=stalled 是可重试基础设施中断：计入该 agent 重试、不跑门禁、不记 protocol_error，提示从已有产物继续。"""
    gates = FakeGateRunner()
    orch = make_orchestrator(config, scripts={"builder": [_stalled(), "continue"]}, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert result.state.state is TaskState.DONE
    assert result.state.retries_for("builder") == 1
    assert result.state.protocol_errors == {}
    assert gates.calls_for("check_env_ready") == 1  # stalled 轮没有运行门禁；只有 continue 后那一次
    rec = result.state.gate_results["check_env_ready"]
    assert rec.ok and rec.attempts == 1
    builder = workers_of(orch.worker_factory, "builder")[0]
    assert len(builder.prompts) == 2
    assert "上一轮因模型无响应而中断，工作目录中的已完成产物仍然有效，请从中断处继续" in builder.prompts[1]
    assert "no progress for 300 s" in builder.prompts[1]
    assert result.state.termination is None


async def test_stalled_exhausts_agent_retries_without_recording_gate_failure(config, cve_md):
    config.data["orchestrator"]["max_retries"] = 2
    gates = FakeGateRunner()
    orch = make_orchestrator(config, scripts={"builder": _stalled(120)}, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert not result.ok and result.state.state is TaskState.FAILED
    assert result.state.retries_for("builder") == 3  # max_retries=2 → 第 3 次 stall 时计数到 3 超限
    assert len(workers_of(orch.worker_factory, "builder")[0].prompts) == 3  # 初始 1 次 + 2 次重试 prompt；超限后不再发第 4 次
    assert result.state.termination is not None
    assert result.state.termination.stage == "built"
    assert "builder" in result.state.termination.reason and "no progress for 120 s" in result.state.termination.reason
    assert gates.calls_for("check_env_ready") == 0
    assert "check_env_ready" not in result.state.gate_results  # 从未产生 check_env_ready 门禁失败记录
    assert result.state.protocol_errors == {}


async def test_stalled_during_creator_feedback_counts_creator_retry_not_builder(config, cve_md):
    orch = make_orchestrator(config, scripts={
        "builder": [{"status": "pause", "target_file": ".factory/docker_requirements.md", "reason": "需要补充端口"}, "continue"],
        "generator": [_stalled(), "continue"],
    })
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert result.state.retries_for("generator") == 1  # stalled 的是 generator，重试计在 generator 头上
    assert result.state.retries_for("builder") == 0
    assert result.state.protocol_errors == {}
    generator = workers_of(orch.worker_factory, "generator")[0]
    assert any("上一轮因模型无响应而中断，工作目录中的已完成产物仍然有效，请从中断处继续" in p for p in generator.prompts[1:])


async def test_judger_stalled_uses_stall_retry_prompt_and_counts_retry(config, cve_md):
    from orchestrator.demo import demo_worker_factory

    default_judger = demo_worker_factory().scripts["judger"]
    orch = make_orchestrator(config, scripts={"judger": [_stalled(60), default_judger]})
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert result.state.retries_for("judger") == 1
    assert result.state.protocol_errors == {}
    judger = workers_of(orch.worker_factory, "judger")[0]
    assert "上一轮因模型无响应而中断，工作目录中的已完成产物仍然有效，请从中断处继续" in judger.prompts[1]


async def test_normalize_settled_reads_protocol_error_and_status_source():
    from orchestrator.models import AgentType
    from orchestrator.pi_runner import normalize_settled

    s = normalize_settled(AgentType.BUILDER, {**_protocol_error("builder"), "status_source": "synonym"}, Path("t"), 0.0)
    assert s.status == "error" and s.protocol_error and s.status_source == "synonym"
    s2 = normalize_settled(AgentType.BUILDER, {"status": "continue"}, Path("t"), 0.0)
    assert s2.protocol_error is None and s2.status_source == "literal"


# ---------------------------------------------------------------- usage.<agent>.duration_sec


async def test_add_usage_accumulates_duration_per_agent():
    from orchestrator.models import TaskStateData, Usage

    st = TaskStateData(task_id="cf-1--base--s1", cve_id="CVE-1", state=TaskState.GENERATED)
    st.add_usage("builder", {"input": 10, "output": 5}, duration_sec=12.5)
    st.add_usage("builder", None, duration_sec=0.5)  # 没有用量数据的轮次（如超时 / 崩溃）也计入耗时
    st.add_usage("builder", {"input": 1, "output": 1}, duration_sec=7.0)
    st.add_usage("judger", {"input": 1, "output": 1})
    assert st.usage["builder"].duration_sec == pytest.approx(20.0) and st.usage["builder"].prompt_count == 2
    assert st.usage["judger"].duration_sec == 0.0
    assert Usage.from_dict(st.usage["builder"].to_dict()).duration_sec == pytest.approx(20.0)


async def test_state_usage_records_wall_clock_per_agent(config, cve_md):
    """每轮 prompt 的墙钟耗时（PiWorker.prompt 的 duration_sec）累计进 state.json 的 usage.<agent>.duration_sec。"""
    orch = make_orchestrator(config, latencies={"builder": 0.2, "analyzer": 0.05})
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    saved = load_state(result.task_dir)
    assert saved["usage"]["builder"]["duration_sec"] >= 0.2
    assert saved["usage"]["analyzer"]["duration_sec"] >= 0.05
    assert saved["usage"]["designer"]["duration_sec"] >= 0.0
    assert result.state.total_usage().duration_sec >= 0.25


# ---------------------------------------------------------------- Judger bypass_risk 标注的判定


async def test_judger_bypass_risk_template_negation_is_not_a_flag():
    """Judger 提示词模板规定写 "### D. bypass_risk：无 / 有（依据：…）"；"：无" 是否定结论，不得记为 bypass_risk。

    真实试跑续跑中 Judger 写的是 "bypass_risk：无（基于可见文件）" 与 "未见 bypass_risk"，编排器却记了一条
    "judger bypass_risk" 备注。
    """
    from orchestrator.async_orchestrator import judger_flags_bypass_risk

    review = (Path(__file__).resolve().parents[2] / "work" / "CVE-2025-3248" / ".factory" / "agents" / "judger" / "review.md")
    negated = "### D. bypass_risk：无（基于可见文件）\n- 结论：题目可开题，未见 bypass_risk。\n"
    assert judger_flags_bypass_risk(negated) is False
    assert judger_flags_bypass_risk("### D. bypass_risk: 无\n") is False
    assert judger_flags_bypass_risk("### D. bypass_risk：否\n") is False
    assert judger_flags_bypass_risk("D. bypass_risk: none found") is False
    if review.exists():  # 真实评审记录（工作目录存在时）
        assert judger_flags_bypass_risk(review.read_text(encoding="utf-8")) is False
    # 真正标注了风险的情况仍然命中
    assert judger_flags_bypass_risk("### D. bypass_risk：有（依据：/api/v1/logs 回放日志缓冲）\n") is True
    assert judger_flags_bypass_risk("D. bypass_risk：yes — canary 可经 /health_check 读到\n") is True
    assert judger_flags_bypass_risk("- 存在比漏洞更简单的拿分路径：首页公开了演示数据\n") is True


# ---------------------------------------------------------------- 基础设施错误（crashed / stalled）共用恢复与退避

CRASH_RESUME_TEXT = "上一轮因 worker 进程中断，工作目录中已完成的产物仍然有效，请从中断处继续"


async def test_crashed_and_connection_lost_share_infra_recovery_without_gate_failure(config, cve_md):
    """status=crashed 以及 error 含 Connection lost / worker stdout closed 都走基础设施路径：重启 worker、计 retries、不跑门禁。"""
    calls = {"n": 0}

    def flaky(w, text):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"status": "crashed", "error": "worker stdout closed"}
        if calls["n"] == 2:
            # status 甚至是 error，只要错误信息含 Connection lost 也按基础设施中断处理，不走 error_retry_prompt
            return {"status": "error", "error": "发送 prompt 失败: Connection lost", "last_text": ""}
        return "continue"

    gates = FakeGateRunner()
    orch = make_orchestrator(config, scripts={"builder": flaky}, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert result.state.retries_for("builder") == 2
    assert result.state.protocol_errors == {}
    assert gates.calls_for("check_env_ready") == 1  # 只有最后 continue 的那轮跑了门禁
    builder = workers_of(orch.worker_factory, "builder")[0]
    assert len(builder.prompts) == 3
    assert CRASH_RESUME_TEXT in builder.prompts[1] and "worker stdout closed" in builder.prompts[1]
    assert CRASH_RESUME_TEXT in builder.prompts[2] and "Connection lost" in builder.prompts[2]
    # 每次 crashed 都先 shutdown 旧实例、再 start（重启）后才发下一条 prompt
    assert [e[0] for e in builder.lifecycle][:7] == [
        "start", "prompt", "shutdown", "start", "prompt", "shutdown", "start",
    ]


async def test_crashed_exhausts_agent_retries_without_recording_gate_failure(config, cve_md):
    config.data["orchestrator"]["max_retries"] = 1
    gates = FakeGateRunner()
    orch = make_orchestrator(config, scripts={"builder": {"status": "crashed", "error": "worker stdout closed"}}, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert not result.ok and result.state.state is TaskState.FAILED
    assert result.state.retries_for("builder") == 2
    builder = workers_of(orch.worker_factory, "builder")[0]
    assert len(builder.prompts) == 2 and CRASH_RESUME_TEXT in builder.prompts[1]
    assert result.state.termination is not None and result.state.termination.stage == "built"
    assert "worker stdout closed" in result.state.termination.reason
    assert gates.calls_for("check_env_ready") == 0
    assert "check_env_ready" not in result.state.gate_results
    assert result.state.protocol_errors == {}


async def test_consecutive_stalled_and_crashed_infra_errors_have_backoff_and_do_not_exhaust_in_one_second(config, cve_md):
    """连续两次基础设施错误（第一次 crashed、第二次 stalled）之间也必须经过 crash_backoff_sec 退避。"""
    config.data["orchestrator"]["max_retries"] = 2
    config.data["orchestrator"]["crash_backoff_sec"] = 1.05
    orch = make_orchestrator(config, scripts={"builder": [{"status": "crashed", "error": "worker stdout closed"}, _stalled(300), "continue"]})
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert result.state.retries_for("builder") == 2
    builder = workers_of(orch.worker_factory, "builder")[0]
    ts = [t for (kind, t, _text) in builder.lifecycle if kind == "prompt"]
    assert len(ts) == 3
    assert ts[1] - ts[0] >= 1.04 and ts[2] - ts[1] >= 1.04
    assert int(ts[1]) - int(ts[0]) >= 1 and int(ts[2]) - int(ts[1]) >= 1  # 任意相邻两次 prompt 都不在同一秒
    assert CRASH_RESUME_TEXT in builder.prompts[1]
    assert "上一轮因模型无响应而中断" in builder.prompts[2]  # stalled 与 crashed 共用恢复路径但保留各自的续跑说明


async def test_crash_backoff_sec_default_is_3(tmp_path: Path):
    from orchestrator.config import load_config

    cfg = load_config(None, repo_root=tmp_path)
    assert cfg.crash_backoff_sec == 3.0


@pytest.mark.asyncio
async def test_orchestrator_with_real_pi_worker_recovers_from_midturn_kill_with_backoff(config, cve_md, tmp_path: Path):
    """端到端（真子进程 + 真 PiWorker + AsyncOrchestrator）：Builder 首轮进程被 os._exit 杀掉，编排器退避并重启新进程发续跑提示。"""
    import sys
    import textwrap

    from orchestrator.async_orchestrator import AsyncOrchestrator
    from orchestrator.demo import demo_worker_factory
    from orchestrator.pi_runner import PiWorker

    log_file = tmp_path / "real_worker.jsonl"
    script = tmp_path / "crash_builder.py"
    script.write_text(
        textwrap.dedent(
            f"""
            import json, os, sys, time
            sys.stdin.reconfigure(encoding="utf-8", errors="replace")
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
            LOG = {str(log_file)!r}

            def log(kind, text=""):
                with open(LOG, "a", encoding="utf-8") as fh:
                    fh.write(json.dumps({{"kind": kind, "pid": os.getpid(), "ts": time.time(), "text": text}}) + "\\n")

            log("start")
            print(json.dumps({{"type": "ready", "agent": "builder", "pid": os.getpid(), "model": "fake", "tools": []}}), flush=True)
            for line in sys.stdin:
                if not line.strip():
                    continue
                msg = json.loads(line)
                if msg.get("type") == "prompt":
                    text = msg.get("text", "")
                    log("prompt", text)
                    if {CRASH_RESUME_TEXT!r} not in text:
                        log("killed")
                        os._exit(137)  # 轮次中途被外部杀掉：stdout EOF，不给收尾机会
                    print(json.dumps({{"type": "settled", "status": "continue", "aborted": False, "last_text": "rebuilt ok", "turn": 1,
                                      "turn_usage": {{"input": 4, "output": 2, "total": 6, "cost": 0.001}}}}), flush=True)
                elif msg.get("type") == "shutdown":
                    log("shutdown_received")
                    break
            """
        ),
        encoding="utf-8",
    )

    class MixedFactory:
        """非 Builder 用 demo 假 agent（保证 Stage 1–3 与打包契约产物齐全），Builder 用真实 PiWorker 子进程。"""

        def __init__(self):
            self.demo = demo_worker_factory()

        def create(self, agent, task_dir, state=None):
            if agent is AgentType.BUILDER:
                tid = (state.task_id if state is not None and state.task_id else "") or task_dir.name
                w = PiWorker(config, agent, task_dir, task_id=tid)
                w.command = [sys.executable, str(script)]
                return w
            return self.demo.create(agent, task_dir, state)

    config.data["orchestrator"]["crash_backoff_sec"] = 0.6
    config.data["orchestrator"]["max_retries"] = 2
    config.data["runner"]["ready_timeout_sec"] = 10
    gates = FakeGateRunner()
    orch = AsyncOrchestrator(config, gate_runner=gates, worker_factory=MixedFactory(), clean_docker=False)
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert result.state.retries_for("builder") == 1
    assert gates.calls_for("check_env_ready") == 1  # crashed 轮未跑门禁，重建后 continue 跑了 1 次

    entries = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()]
    prompts = [e for e in entries if e["kind"] == "prompt"]
    dying = next(e for e in entries if e["kind"] == "killed")
    assert len(prompts) == 2 and prompts[0]["pid"] != prompts[1]["pid"]
    new_pid_prompts = [e for e in prompts if e["pid"] == prompts[1]["pid"]]
    assert len(new_pid_prompts) == 1 and new_pid_prompts[0]["text"] == prompts[1]["text"]
    assert CRASH_RESUME_TEXT in prompts[1]["text"]
    assert prompts[1]["ts"] - dying["ts"] >= 0.6  # 从旧进程死亡到新进程收到续跑提示之间至少有 crash_backoff_sec
