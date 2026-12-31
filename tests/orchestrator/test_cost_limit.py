"""内建费用上限（``orchestrator.max_cost_per_task_usd`` / ``orchestrator.max_cost_batch_usd``）。

校准批次的上一位 worker 因为编排器没有费用控制，自己写了外部脚本 ``kill_task.py`` 在单题超过 $10 时 ``taskkill /F /T`` 强杀 worker，
结果把"达到预算上限"污染成了 ``Connection lost`` / ``worker stdout closed``，编排器在一秒内对着死管道连发 prompt 烧光重试
（docs/pilot/CALIBRATION_REPORT.md §5 / §10 建议 1-3）。内建机制必须走编排器自己的正常终止路径：

- 位置 ①：每轮 ``settled`` 之后（``usage`` 已更新）检查单题 / 批次上限，超限则**不启动下一轮**，记 ``failed(cost_limit)``，随后由
  ``_run_task_inner`` 的 ``finally`` 正常收尾：向 worker 发 ``shutdown``（等待，必要时 kill）、``compose down``、按终止态删除本题镜像；
  **不强杀进程**，不动 ``retries`` / ``protocol_errors`` / 门禁记录；
- 位置 ②：启动一个题目的阶段之前检查批次上限，尚未开始的题记 ``skipped(cost_limit)``，不启动任何会话；
- ``0`` 表示不限；费用取 ``state.json`` 的 ``usage`` 累计，跨 ``--resume``。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from orchestrator.models import TaskState
from orchestrator.script_executor import LABEL_IMAGE_RM, ScriptExecutor
from tests.orchestrator.conftest import (
    load_state,
    make_orchestrator,
    run_one,
    workers_of,
    write_cve,
)
from tests.orchestrator.test_image_cleanup import NEIGHBORS, ImageStoreRunner

pytestmark = pytest.mark.asyncio

BUILDER_COST = 10.0  # 每轮 Builder prompt 的费用（FakeWorker 在 settled.usage 为空时回落到 factory.usage[agent]）


def _cost_factory():
    from orchestrator.demo import demo_worker_factory

    factory = demo_worker_factory()
    for agent in ("analyzer", "designer", "generator", "builder", "validator", "judger"):
        factory.usage[agent] = {**factory.usage[agent], "cost": 1.0}
    return factory


def _set_cost(factory, agent: str, cost: float) -> None:
    factory.usage[agent] = {**factory.usage[agent], "cost": cost}


async def test_per_task_limit_terminates_as_failed_cost_limit_without_killing(config, cve_md):
    """单题超限：Builder 第一轮 settled 后费用 ≥ 上限 → 不再启动下一轮，failed(built, cost_limit …)，retries 不动，没有下一轮 prompt。"""
    config.data["orchestrator"]["max_cost_per_task_usd"] = 8.0
    factory = _cost_factory()
    _set_cost(factory, "builder", BUILDER_COST)
    orch = make_orchestrator(config, worker_factory=factory)
    result = await run_one(orch, cve_md)
    assert result.state.state is TaskState.FAILED
    term = result.state.termination
    assert term.kind == "failed" and term.stage == "built" and term.reason.startswith("cost_limit")
    assert "本题累计费用" in term.reason and "单题上限 $8.00" in term.reason
    assert result.status.startswith("failed(built, cost_limit")
    # Stage 1–3 的费用 $3 + Builder 第一轮 $10 = $13；Builder 只收到 1 条 prompt（没有下一轮）
    assert result.cost == pytest.approx(13.0)
    builders = workers_of(factory, "builder")
    assert len(builders) == 1 and len(builders[0].prompts) == 1
    assert builders[0].closed is True and builders[0].killed is False  # 正常 shutdown，不是 kill
    assert result.state.retries == {}  # 不计入重试
    # 后续阶段没有启动
    assert workers_of(factory, "validator") == [] and workers_of(factory, "judger") == []
    assert result.state.state is not TaskState.DONE
    saved = load_state(result.task_dir)
    assert saved["state"] == "failed" and saved["termination"]["reason"].startswith("cost_limit")
    assert any("cost_limit" in n for n in saved["notes"])


async def test_per_task_limit_is_checked_after_settled_not_before(config, cve_md):
    """检查发生在 settled 之后：上限 $10 时 Builder 第一轮 $10 不超（>= 才触发），第二轮反馈轮才超限。"""
    config.data["orchestrator"]["max_cost_per_task_usd"] = 14.0
    factory = _cost_factory()
    _set_cost(factory, "builder", BUILDER_COST)
    from orchestrator.gates import FakeGateRunner

    gates = FakeGateRunner()
    gates.fail_next("check_env_ready", times=1)  # 第一轮门禁失败 → Builder 收到反馈再跑一轮 → 累计 $23 ≥ $14 → 终止
    orch = make_orchestrator(config, scripts=None, gate_runner=gates, worker_factory=factory)
    result = await run_one(orch, cve_md)
    assert result.state.state is TaskState.FAILED and result.state.termination.reason.startswith("cost_limit")
    builders = workers_of(factory, "builder")
    assert len(builders[0].prompts) == 2  # 第二轮是门禁反馈轮；它的 settled 触发超限，没有第三轮
    assert result.cost == pytest.approx(23.0)


async def test_cost_limit_failure_cleans_docker_like_any_terminal_state(config, cve_md):
    """超限终止是终态：compose down + 按 compose 项目标签删除本题镜像（复用镜像清理的既有路径）。"""
    config.data["orchestrator"]["max_cost_per_task_usd"] = 8.0
    factory = _cost_factory()
    _set_cost(factory, "builder", BUILDER_COST)
    runner = ImageStoreRunner(default_images=["img-x", "img-y"])  # 任意 task_id 下都有本题镜像，覆盖删除路径
    orch = make_orchestrator(config, worker_factory=factory, clean_docker=True, executor=ScriptExecutor(config, runner=runner, dev_env=None))
    result = await run_one(orch, cve_md)
    assert result.state.termination.reason.startswith("cost_limit")
    assert any(c[:3] == ["docker", "compose", "-p"] for c, _ in runner.commands)  # compose down
    assert runner.labeled(LABEL_IMAGE_RM), "终态必须删除本题镜像"
    assert result.cleanup["compose_down"] is True and result.cleanup["images"]["success"] is True
    assert sorted(result.cleanup["images"]["removed"] or []) == ["img-x", "img-y"]
    # 邻居项目不动
    assert all(runner.images[p] for p in NEIGHBORS)


async def test_batch_limit_skips_tasks_that_have_not_started(config, cve_md):
    """批次超限：已开始的题完成当前轮次后 failed(cost_limit)，尚未开始的题 skipped(cost_limit)、不启动会话。"""
    config.data["orchestrator"]["max_cost_batch_usd"] = 5.0
    config.data["orchestrator"]["max_concurrent_tasks"] = 1  # 顺序执行：第一题先跑，第二题排队
    other = write_cve(config, "CVE-2025-0002")
    factory = _cost_factory()
    _set_cost(factory, "analyzer", 3.0)  # 第一题：analyzer $3 < $5 → designer +$1 = $4 → generator +$1 = $5 ≥ $5 → failed(cost_limit)
    orch = make_orchestrator(config, worker_factory=factory)
    results = await orch.run([cve_md, other])
    assert len(results) == 2
    failed = [r for r in results if r.state.termination and r.state.termination.kind == "failed" and r.state.termination.reason.startswith("cost_limit")]
    skipped = [r for r in results if r.is_skipped]
    assert len(failed) == 1 and failed[0].state.state is TaskState.FAILED
    assert "批次累计费用" in failed[0].state.termination.reason and "批次上限 $5.00" in failed[0].state.termination.reason
    assert failed[0].cost == pytest.approx(5.0)
    assert len(skipped) == 1 and skipped[0].state.skip["reason"] == "cost_limit"
    assert skipped[0].state.termination.kind == "skipped" and skipped[0].state.termination.reason == "cost_limit"
    assert skipped[0].cost == 0.0  # 没花一分钱
    assert skipped[0].state.skip["batch_cost"] == pytest.approx(5.0) and skipped[0].state.skip["limit"] == 5.0
    # 第二题没有启动任何会话；它的门禁记为 SKIP
    cve2 = skipped[0].cve_id
    assert [w for w in factory.created if w.task_dir.name == cve2] == []
    assert {g for g, rec in skipped[0].state.gate_results.items() if rec.skipped} == {"check_research"}
    # skipped.json 记录
    skip_log = config.logs_dir / orch.batch_id / "skipped.json"
    data = json.loads(skip_log.read_text(encoding="utf-8"))
    assert data["total_skipped"] == 1 and data["skipped"][0]["skip_reason"] == "cost_limit"
    assert "批次累计费用" in data["skipped"][0]["skip_detail"]
    # 退出状态：failed 计入失败，skipped 不计入
    assert failed[0].is_failed and not skipped[0].is_failed


async def test_batch_limit_counts_prior_run_costs_across_resume(config, cve_md):
    """批次费用取各题 state.json 的 usage 累计（含此前运行已花的部分）：续跑时上一轮的费用也算进批次。"""
    # 第一轮：无上限，跑到 phase1 结束（generated），费用 = analyzer + designer + generator
    orch1 = make_orchestrator(config, phase="phase1", worker_factory=_cost_factory())
    first = await run_one(orch1, cve_md)
    assert first.state.state is TaskState.GENERATED and first.cost == pytest.approx(3.0)
    # 第二轮：批次上限 $3（恰好等于已花的部分）→ 题目尚未开始即 skipped(cost_limit)
    config.data["orchestrator"]["max_cost_batch_usd"] = 3.0
    orch2 = make_orchestrator(config, phase="phase2", worker_factory=_cost_factory())
    second = await run_one(orch2, cve_md, resume=True)
    assert second.is_skipped and second.state.skip["reason"] == "cost_limit"
    assert second.cost == pytest.approx(3.0) and workers_of(orch2.worker_factory, "builder") == []
    assert "本题此前已花 $3.0000" in second.state.skip["skip_reason"]


async def test_zero_means_unlimited(config, cve_md):
    """缺省 0 表示不限：即使每轮 $1000 也照常跑到 done。"""
    assert config.max_cost_per_task_usd == 0.0 and config.max_cost_batch_usd == 0.0
    factory = _cost_factory()
    for a in list(factory.usage):
        _set_cost(factory, a, 1000.0)
    result = await run_one(make_orchestrator(config, worker_factory=factory), cve_md)
    assert result.ok and result.status == "done"
    assert result.cost >= 5000.0


async def test_cost_limit_not_applied_in_dry_run_or_gates_only(config, cve_md):
    """--gates-only / --dry-run 不启动会话，费用不变，不受上限影响。"""
    orch = make_orchestrator(config, phase="phase1", worker_factory=_cost_factory())
    first = await run_one(orch, cve_md)
    assert first.state.state is TaskState.GENERATED and first.cost == pytest.approx(3.0)
    config.data["orchestrator"]["max_cost_per_task_usd"] = 0.001  # 已花的 $3 早已超限
    orch2 = make_orchestrator(config, worker_factory=None, dry_run=True)
    second = await run_one(orch2, cve_md, resume=True, gates_only=True)
    assert second.state.state is TaskState.GENERATED and not second.state.termination
    orch3 = make_orchestrator(config, worker_factory=None, dry_run=True)
    third = await run_one(orch3, cve_md, resume=True)
    assert third.state.state is TaskState.GENERATED and not third.state.termination
    assert second.cost == pytest.approx(3.0) and third.cost == pytest.approx(3.0)


async def test_cost_limit_during_creator_feedback_terminates_task(config, cve_md):
    """反馈轮里创建者（Generator）的费用超限同样终止：pause → 路由给 Generator → 其 settled 触发上限 → 整题 failed(cost_limit)。"""
    config.data["orchestrator"]["max_cost_per_task_usd"] = 5.5
    factory = _cost_factory()
    from orchestrator.gates import FakeGateRunner

    gates = FakeGateRunner()
    pause_once = [
        {"status": "pause", "target_file": "tests/check.py", "reason": "check.py 缺少 canary 判定"},
        {"status": "continue", "last_text": "fixed"},
    ]
    orch = make_orchestrator(config, scripts={"builder": pause_once}, gate_runner=gates, worker_factory=factory)
    result = await run_one(orch, cve_md)
    # Stage 1–3 = $3，Builder 首轮 $1 = $4，Generator 反馈轮 $1 = $5 < $5.5，Builder 继续轮 $1 = $6 ≥ $5.5 → 终止
    assert result.state.state is TaskState.FAILED and result.state.termination.reason.startswith("cost_limit")
    assert result.cost == pytest.approx(6.0)
    assert workers_of(factory, "judger") == []


async def test_report_md_has_cost_column_queued_exec_and_batch_total(config, cve_md, tmp_path: Path):
    """报告 md：每题一行增加"费用(USD)""排队(s)""执行(s)"，表尾给出批次合计，另有阶段用时表。"""
    from orchestrator.report import write_report_md

    factory = _cost_factory()
    _set_cost(factory, "builder", 2.5)
    result = await run_one(make_orchestrator(config, worker_factory=factory), cve_md)
    assert result.cost == pytest.approx(6.5)  # analyzer / designer / generator / judger 各 $1 + builder $2.5（门禁全过，Validator 未启动）
    log = config.logs_dir / "orchestrator_20260101_000000.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    md = write_report_md([result], log, config=config, batch_id="CAL-T")
    text = md.read_text(encoding="utf-8")
    assert "| CVE | task_id | 状态 | 门禁首次通过 | 重试 | token（in / out / total） | 费用(USD) | 排队(s) | 执行(s) | 工作目录 |" in text
    assert f"| {result.cve_id} | `{result.task_id}` | done |" in text and "| 6.5000 |" in text
    assert "| **合计（1 题）** |" in text and "| **6.5000** |" in text
    assert "## 阶段用时（分钟，不含排队）" in text
    assert "| CVE | 排队(min) | S1 | S2 | S3 | S4 | S5 | S6 | S7 | 执行合计(min) |" in text
    assert f"| {result.cve_id} | 0.0 |" in text
    assert "| **合计** |" in text and "| **6.5000** |" in text  # 按 agent 汇总也有合计
    # 上限写进报告
    config.data["orchestrator"]["max_cost_per_task_usd"] = 12.0
    md = write_report_md([result], log, config=config, batch_id="CAL-T")
    assert "费用上限：单题 $12.00" in md.read_text(encoding="utf-8")


async def test_config_rejects_negative_cost_limits(tmp_path: Path):
    from orchestrator.config import load_config

    cfg = tmp_path / "c.yaml"
    cfg.write_text("orchestrator:\n  max_cost_per_task_usd: -1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="max_cost_per_task_usd 必须 ≥ 0"):
        load_config(cfg, repo_root=tmp_path)
    cfg.write_text("orchestrator:\n  max_cost_batch_usd: -0.5\n", encoding="utf-8")
    with pytest.raises(ValueError, match="max_cost_batch_usd 必须 ≥ 0"):
        load_config(cfg, repo_root=tmp_path)
