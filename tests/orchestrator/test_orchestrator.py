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
    assert hardener_prompt.startswith("compose 项目名：cf-cf-89-quill--base--s")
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
    good = {"status": "continue", "last_text": "review: faithful; bypass_risk: none", "reason": json.dumps({"steps": [{"method": "GET", "url": "/healthz", "headers": {}, "body": None, "expect": {"status": 200, "contains": ["ok"]}}]})}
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
    assert all(p.startswith(f"compose 项目名：cf-cf-89-quill--base--s{seed}\n") for p in builder.prompts)
    validator = workers_of(orch.worker_factory, "validator")[0]
    assert validator.prompts[0].startswith(f"compose 项目名：cf-cf-89-quill--base--s{seed}\n")
    assert f"-p cf-cf-89-quill--base--s{seed}" in validator.prompts[0]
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
    assert orch.compose_project_header(ctx).startswith("compose 项目名：cf-CVE-2025-3248\n")
    state.task_id = "cf-89-quill--base--s1"
    assert orch.compose_project_header(ctx).startswith("compose 项目名：cf-cf-89-quill--base--s1\n")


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
    assert skip["requirements"] == {"arch": [], "cpu_features": []}  # demo 的 task.toml [host]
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
