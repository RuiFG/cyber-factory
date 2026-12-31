"""``--resume --retry-failed``：把 ``failed(stage, reason)`` 的题恢复到失败阶段重跑。

校准批次（docs/pilot/CALIBRATION_REPORT.md）4 题全部在前 3 个阶段通过，却没有一道到达 ``done``：3 题 ``failed``、1 题停在 ``generated``，
且各 agent 的 ``retries`` 已达到或超过 ``max_retries``。此前 ``--resume`` 只能续跑 ``skipped(host_prereq)``，处于 ``failed`` 的题会被 ``_drive``
直接跳过；即使能恢复，不清空 ``retries`` 也会在下一次重试时立刻再判失败。本文件覆盖：

- ``failed(built)`` + ``--resume --retry-failed`` 恢复到 Stage 4（状态 ``generated``）、retries / protocol_errors / feedback_depth 清空、
  原终止原因记入 history；Stage 1–3 的门禁与会话不再出现；
- ``failed(validated)`` 恢复到 Stage 5（状态 ``built``），Stage 4 不重跑；反馈深度在恢复时清零，恢复后的第一次门禁反馈不会再立即
  ``feedback depth exceeded``（Kanboard 单题续跑实测的回归）；
- 不带 ``--retry-failed`` 时 ``failed`` 不被续跑；
- ``unsuitable`` 不受 ``--retry-failed`` 影响；
- 已可直接 ``--resume`` 的非终止题（如停在 ``generated``）在 ``--retry-failed`` 下同样清空 retries；
- ``--retry-failed`` 必须与 ``--resume`` 连用。
"""

from __future__ import annotations

import json

import pytest

from orchestrator.gates import FakeGateRunner
from orchestrator.models import TaskState
from tests.orchestrator.conftest import load_state, make_orchestrator, run_one, workers_of

pytestmark = pytest.mark.asyncio


async def _failed_built(config, cve_md):
    """跑一次让题目 ``failed(built)``：check_env_ready 一直不通过，Builder 的重试耗尽（retries.builder = max_retries + 1）。"""
    gates = FakeGateRunner({"check_env_ready": 1}, details={"check_env_ready": "环境未就绪"})
    first = await run_one(make_orchestrator(config, gate_runner=gates), cve_md)
    assert first.state.state is TaskState.FAILED and first.state.termination.stage == "built"
    assert first.retries["builder"] == config.max_retries + 1
    return first


async def test_retry_failed_restores_failed_built_to_stage4_and_clears_retries(config, cve_md):
    first = await _failed_built(config, cve_md)
    original = first.state.termination.describe()
    assert original.startswith("failed(built, gates failed: check_env_ready(exit=1))")

    gates2 = FakeGateRunner()  # 第二次运行全部通过
    orch2 = make_orchestrator(config, gate_runner=gates2)
    second = await run_one(orch2, cve_md, resume=True, retry_failed=True)
    assert second.ok and second.status == "done", second.status

    # 恢复到 Stage 4 的起始状态 generated；原终止原因记入 history
    hist = [h.to_dict() for h in second.state.history]
    restore = [h for h in hist if h.get("reason") == "retry-failed"]
    assert len(restore) == 1
    assert restore[0]["from"] == "failed" and restore[0]["to"] == "generated"
    assert restore[0]["original_reason"] == original
    assert restore[0]["gate"] is None
    to_states = [h["to"] for h in hist]
    # 恢复后从 generated → built → validated → packaged → done，且原 failed 记录仍保留在审计轨迹里
    assert to_states == ["researched", "designed", "generated", "failed", "generated", "built", "validated", "packaged", "done"]

    # retries / protocol_errors 清空：本次运行门禁全过，Builder 没有新的重试
    assert second.state.retries == {} and second.state.protocol_errors == {}
    saved = load_state(second.task_dir)
    assert saved["retries"] == {} and saved["protocol_errors"] == {} and saved["state"] == "done"
    assert saved["history"][4]["reason"] == "retry-failed" and saved["history"][4]["original_reason"] == original

    # 前 3 个阶段的门禁与会话都不再出现
    for gate in ("check_research", "check_design", "check_generated"):
        assert gates2.calls_for(gate) == 0, gate
    for agent in ("analyzer", "designer", "generator"):
        assert workers_of(orch2.worker_factory, agent) == [], agent
    # Stage 4 正常重新驱动：Builder 新会话 + check_host_prereq / check_env_ready
    assert len(workers_of(orch2.worker_factory, "builder")) == 1
    assert gates2.calls_for("check_env_ready") == 1
    # 已通过的 Stage 1–3 门禁记录保留（复用，不是重跑）
    assert all(second.state.gate_results[g].ok for g in ("check_research", "check_design", "check_generated"))
    assert any("resume --retry-failed" in n for n in second.state.notes)


async def test_retry_failed_restores_failed_validated_to_stage5_and_resets_feedback_depth(config, cve_md):
    """Stage 4 已通过、Stage 5 反馈深度超限 → failed(validated)；恢复到 built，Stage 4 不重跑，feedback_depth 在恢复时清零。"""
    gates = FakeGateRunner()
    gates.fail_next("check_exploit_ready")
    always_pause = {"status": "pause", "target_file": "environment/docker-compose.yaml", "reason": "still broken"}
    first = await run_one(make_orchestrator(config, scripts={"validator": always_pause}, gate_runner=gates), cve_md)
    assert first.state.state is TaskState.FAILED and first.state.termination.stage == "validated"
    assert "feedback depth exceeded" in first.state.termination.reason
    assert first.state.feedback_depth == config.max_feedback_depth

    gates2 = FakeGateRunner()
    orch2 = make_orchestrator(config, gate_runner=gates2)
    second = await run_one(orch2, cve_md, resume=True, retry_failed=True)
    assert second.ok, second.status
    restore = [h.to_dict() for h in second.state.history if h.reason == "retry-failed"]
    assert len(restore) == 1 and restore[0]["from"] == "failed" and restore[0]["to"] == "built"
    assert restore[0]["original_reason"].startswith("failed(validated, feedback depth exceeded")
    # feedback_depth 在恢复时清零（记在 notes 里）；阶段通过后 _pass_stage 仍会再次重置
    note = next(n for n in second.state.notes if "resume --retry-failed" in n)
    assert f"feedback_depth {config.max_feedback_depth} → 0" in note
    assert load_state(second.task_dir)["feedback_depth"] == 0
    # Stage 4 的门禁与会话不重跑；Stage 5 门禁重新运行（上一轮 Validator 改过文件，指纹已变）
    assert gates2.calls_for("check_env_ready") == 0 and gates2.calls_for("check_host_prereq") == 0
    assert workers_of(orch2.worker_factory, "builder") == []
    assert gates2.calls_for("check_evidence_live") >= 1
    assert second.state.gate_results["check_env_ready"].ok  # Stage 4 的通过记录仍在
    for gate in ("check_research", "check_design", "check_generated"):
        assert gates2.calls_for(gate) == 0


async def test_retry_failed_gets_fresh_feedback_budget(config, cve_md):
    """上一轮在同一阶段把反馈深度用满；``--retry-failed`` 后需要一次门禁反馈（路由给其它责任人）才能通过。

    Kanboard 单题续跑实测的回归：depth 2/3 曾被 ``--retry-failed`` 保留，Builder 刚修好环境、路由第二个责任人时就以
    ``feedback depth exceeded`` 终止，门禁根本没有在修好的环境上重跑。现在恢复时深度清零，反馈预算与 ``retries`` 一样从 0 起算。
    """
    gates = FakeGateRunner()
    gates.fail_next("check_exploit_ready")
    always_pause = {"status": "pause", "target_file": "environment/docker-compose.yaml", "reason": "still broken"}
    first = await run_one(make_orchestrator(config, scripts={"validator": always_pause}, gate_runner=gates), cve_md)
    assert first.state.state is TaskState.FAILED and "feedback depth exceeded" in first.state.termination.reason
    assert first.state.feedback_depth == config.max_feedback_depth

    # 第二次：Stage 5 的 check_exploit_ready 先失败一次（owner_hint 指向 tests/ → generator），路由一次反馈后重跑通过
    gates2 = FakeGateRunner(owner_hints={"check_exploit_ready": "tests/"})
    gates2.fail_next("check_exploit_ready")
    orch2 = make_orchestrator(config, gate_runner=gates2)
    second = await run_one(orch2, cve_md, resume=True, retry_failed=True)
    assert second.ok, second.status
    assert second.state.state is not TaskState.FAILED
    assert gates2.calls_for("check_exploit_ready") == 2
    assert len(workers_of(orch2.worker_factory, "generator")) == 1  # 那一次反馈确实路由到了 generator，而不是 depth exceeded
    note = next(n for n in second.state.notes if "resume --retry-failed" in n)
    assert f"feedback_depth {config.max_feedback_depth} → 0" in note


async def test_resume_without_retry_failed_leaves_failed_task_untouched(config, cve_md):
    first = await _failed_built(config, cve_md)
    before = load_state(first.task_dir)
    orch2 = make_orchestrator(config)
    second = await run_one(orch2, cve_md, resume=True)
    assert second.state.state is TaskState.FAILED
    assert second.status == first.status
    assert second.state.termination.stage == "built" and second.retries == first.retries
    assert not any(h.reason == "retry-failed" for h in second.state.history)
    assert orch2.worker_factory.created == []  # 没有任何会话被启动
    assert orch2.gate_runner.calls == []
    after = load_state(second.task_dir)
    assert after["history"] == before["history"] and after["retries"] == before["retries"]


async def test_retry_failed_does_not_touch_unsuitable(config, cve_md):
    orch1 = make_orchestrator(config, scripts={"analyzer": {"status": "error", "last_text": "需要专用硬件"}})
    first = await run_one(orch1, cve_md)
    assert first.state.state is TaskState.UNSUITABLE and first.state.termination.kind == "unsuitable"
    orch2 = make_orchestrator(config)
    second = await run_one(orch2, cve_md, resume=True, retry_failed=True)
    assert second.state.state is TaskState.UNSUITABLE
    assert second.status == first.status and second.state.termination.kind == "unsuitable"
    assert not any(h.reason == "retry-failed" for h in second.state.history)
    assert orch2.worker_factory.created == []


async def test_retry_failed_clears_retries_of_non_terminal_task_at_limit(config, cve_md):
    """停在 generated（非终态）但 builder 重试已到上限：--retry-failed 同样清零，否则 Stage 4 的第一次重试就会判失败。"""
    orch1 = make_orchestrator(config, phase="phase1")
    first = await run_one(orch1, cve_md)
    assert first.state.state is TaskState.GENERATED
    saved = load_state(first.task_dir)
    saved["retries"] = {"builder": config.max_retries, "designer": 1}
    saved["protocol_errors"] = {"generator": 1}
    saved["feedback_depth"] = 2
    (first.task_dir / ".factory" / "state.json").write_text(json.dumps(saved, ensure_ascii=False), encoding="utf-8")

    orch2 = make_orchestrator(config, phase="phase2")
    second = await run_one(orch2, cve_md, resume=True, retry_failed=True)
    assert second.ok, second.status
    assert second.state.retries == {} and second.state.protocol_errors == {}
    assert not any(h.reason == "retry-failed" for h in second.state.history)  # 不是 failed → 没有 failed→阶段 的恢复记录
    assert any("非终止题 generated 的重试 / 协议错误计数清零" in n for n in second.state.notes)
    assert workers_of(orch2.worker_factory, "analyzer") == [] and workers_of(orch2.worker_factory, "designer") == []
    assert orch2.gate_runner.calls_for("check_research") == 0


async def test_resume_without_retry_failed_keeps_retries_of_non_terminal_task(config, cve_md):
    """对照：不带 --retry-failed 时非终止题的 retries 原样保留（现有行为不变）。"""
    orch1 = make_orchestrator(config, phase="phase1")
    first = await run_one(orch1, cve_md)
    saved = load_state(first.task_dir)
    saved["retries"] = {"builder": 2}
    (first.task_dir / ".factory" / "state.json").write_text(json.dumps(saved, ensure_ascii=False), encoding="utf-8")
    orch2 = make_orchestrator(config, phase="phase2")
    second = await run_one(orch2, cve_md, resume=True)
    assert second.ok, second.status
    assert second.state.retries == {"builder": 2}


async def test_run_rejects_retry_failed_without_resume(config):
    from orchestrator.async_orchestrator import AsyncOrchestrator

    orch = AsyncOrchestrator(config)
    with pytest.raises(ValueError, match="--retry-failed 必须与 --resume 连用"):
        await orch.run([], retry_failed=True)


# ---------------------------------------------------------------- --dry-run --resume：只预览，不改写状态（续跑报告 §6 #7）


def _snapshot(task_dir) -> dict:
    return load_state(task_dir)


async def test_dry_run_resume_does_not_unskip_skipped_task(config, cve_md, caplog):
    """--dry-run --resume 不会把 skipped(host_prereq) 的题恢复为 generated：state.json 原样，只在日志里预览；正式 --resume 仍能恢复。"""
    import logging

    gates = FakeGateRunner()
    gates.fail_next("check_host_prereq", times=1, exit_code=2)
    first = await run_one(make_orchestrator(config, gate_runner=gates), cve_md)
    assert first.is_skipped
    before = _snapshot(first.task_dir)
    assert before["state"] == "skipped" and before["termination"]["reason"] == "host_prereq"

    caplog.set_level(logging.INFO, logger="orchestrator.async_orchestrator")
    gates2 = FakeGateRunner()
    orch2 = make_orchestrator(config, gate_runner=gates2, dry_run=True, worker_factory=None)
    second = await run_one(orch2, cve_md, resume=True)
    assert second.is_skipped and second.status == "skipped(host_prereq)"
    after = _snapshot(second.task_dir)
    for key in ("state", "termination", "skip", "history", "retries", "gate_results", "notes"):
        assert after[key] == before[key], key
    assert gates2.calls_for("check_host_prereq") == 0  # 连静态门禁也没有跑：题目仍是 skipped
    assert orch2.worker_factory is None or orch2.worker_factory.created == []
    preview = [r.getMessage() for r in caplog.records if "dry-run" in r.getMessage()]
    assert any("skipped(host_prereq)" in m and "将恢复为 generated" in m and "stage4:builder" in m and "不改写状态" in m for m in preview), preview

    # 正式 --resume 仍然能恢复（现有行为不变）
    third = await run_one(make_orchestrator(config), cve_md, resume=True)
    assert third.ok and third.status == "done"


async def test_dry_run_resume_retry_failed_does_not_restore_failed_task(config, cve_md, caplog):
    """--dry-run --resume --retry-failed 不会把 failed(built) 的题恢复为 generated、不清空 retries：state.json 原样，只在日志里预览。"""
    import logging

    first = await _failed_built(config, cve_md)
    before = _snapshot(first.task_dir)
    assert before["state"] == "failed" and before["retries"] == {"builder": 4}

    caplog.set_level(logging.INFO, logger="orchestrator.async_orchestrator")
    gates2 = FakeGateRunner()
    orch2 = make_orchestrator(config, gate_runner=gates2, dry_run=True, worker_factory=None)
    second = await run_one(orch2, cve_md, resume=True, retry_failed=True)
    assert second.state.state is TaskState.FAILED and second.status == first.status
    after = _snapshot(second.task_dir)
    for key in ("state", "termination", "history", "retries", "protocol_errors", "feedback_depth", "gate_results", "notes"):
        assert after[key] == before[key], key
    assert not any(h.reason == "retry-failed" for h in second.state.history)
    assert gates2.calls == []  # failed 是终止态：dry-run 也不运行任何门禁
    preview = [r.getMessage() for r in caplog.records if "dry-run" in r.getMessage()]
    assert any(
        "failed(built" in m and "将恢复为 generated" in m and "stage4:builder" in m and "清空 retries" in m and '"builder": 4' in m and "不改写状态" in m
        for m in preview
    ), preview

    # 对照：不带 --retry-failed 的 dry-run 只说明"不会续跑"
    caplog.clear()
    third = await run_one(make_orchestrator(config, dry_run=True, worker_factory=None), cve_md, resume=True)
    assert third.state.state is TaskState.FAILED
    msgs = [r.getMessage() for r in caplog.records if "dry-run" in r.getMessage()]
    assert any("不带 --retry-failed" in m and "不会续跑" in m for m in msgs), msgs
    assert _snapshot(third.task_dir)["history"] == before["history"]


async def test_dry_run_on_non_terminal_task_keeps_retries_and_still_runs_static_gates(config, cve_md):
    """对照：非终止题的 --dry-run --resume --retry-failed 不清零 retries（只预览），但照常运行当前阶段的静态门禁（既有行为）。"""
    orch1 = make_orchestrator(config, phase="phase1")
    first = await run_one(orch1, cve_md)
    assert first.state.state is TaskState.GENERATED
    saved = load_state(first.task_dir)
    saved["retries"] = {"builder": 3}
    saved["protocol_errors"] = {"generator": 1}
    (first.task_dir / ".factory" / "state.json").write_text(json.dumps(saved, ensure_ascii=False), encoding="utf-8")
    before = _snapshot(first.task_dir)

    gates2 = FakeGateRunner()
    second = await run_one(make_orchestrator(config, gate_runner=gates2, dry_run=True, worker_factory=None), cve_md, resume=True, retry_failed=True)
    assert second.state.state is TaskState.GENERATED  # 非终止：dry-run 停在当前阶段
    after = _snapshot(second.task_dir)
    assert after["retries"] == {"builder": 3} and after["protocol_errors"] == {"generator": 1}  # 没有清零
    assert after["history"] == before["history"]
    assert not any("重试 / 协议错误计数清零" in n for n in second.state.notes)
    assert gates2.calls_for("check_host_prereq") == 1  # Stage 4 的静态门禁照常运行并记录（dry-run 的既有语义）
