"""阶段用时与排队时长分开统计（``state.timing`` / ``TaskRunResult.queued_sec``）。

校准报告 §1.1：``max_concurrent_tasks=2`` 下 Vite 与 WeGIA 两题排队等了约 185 分钟，外部汇总脚本把"批次起点 → Stage 1 完成"
当成 Stage 1 的用时，于是显示 3 个多小时。编排器现在自己记录：排队时长（在全局并发信号量外等待的秒数，``queued_sec``）与
各阶段**实际获得执行之后**的墙钟用时（``timing.stages.<目标状态>.exec_sec``）分开，报告分列。

"排队 100 秒、执行 10 秒"在这里按比例缩小为：A 题的 Analyzer 占着唯一槽位 0.6 秒，B 题排队 ≥ 0.6 秒后只用几十毫秒就跑完 Stage 1。
"""

from __future__ import annotations

import asyncio

import pytest

from orchestrator.report import write_report_md
from tests.orchestrator.conftest import (
    load_state,
    make_orchestrator,
    run_one,
    write_cve,
)

pytestmark = pytest.mark.asyncio

SLOW_ANALYZER_SEC = 1.0  # A 题 Analyzer 的模拟耗时：同时是 B 题排队时长的下界；断言用相对值而不是绝对阈值，避免负载下抖动


def _slow_analyzer_for(cve_dir_name: str):
    """返回 Analyzer 脚本：只对指定工作目录（CVE 编号）的题目 sleep，其余按 demo 脚本正常产出。"""
    from orchestrator.demo import _analyzer

    def script(w, text):
        if w.task_dir.name == cve_dir_name:
            async def run():
                await asyncio.sleep(SLOW_ANALYZER_SEC)
                return _analyzer(w, text)

            return run()
        return _analyzer(w, text)

    return script


async def test_queued_time_is_separate_from_stage_execution_time(config, cve_md):
    """排队 100 s / 执行 10 s 的缩小版：B 题排队 ≥ 1.0 s，自己整段执行远小于此；排队不计入任何阶段的用时。

    阈值全部相对于 ``SLOW_ANALYZER_SEC``（而不是写死的绝对秒数）：假流水线的 7 个阶段有真实文件 I/O，
    全量并行跑测试时 B 的执行时长可到 0.3–0.5 s，绝对阈值 0.3 会抖动。
    """
    config.data["orchestrator"]["max_concurrent_tasks"] = 1
    other = write_cve(config, "CVE-2025-0002")
    orch = make_orchestrator(config)
    orch.worker_factory.scripts["analyzer"] = _slow_analyzer_for("CVE-2025-3248")  # A 题慢，占住唯一槽位
    results = await orch.run([cve_md, other])
    a, b = results  # 顺序执行：A 先拿到槽位，B 排队
    assert a.ok and b.ok

    # B 在信号量外至少等了 A 的 Analyzer 那么久；B 自己的整段执行比这段排队还短（排队占主导）
    assert b.queued_sec >= SLOW_ANALYZER_SEC - 0.05, b.queued_sec
    assert b.duration_sec < SLOW_ANALYZER_SEC, b.duration_sec
    # A 没有排队
    assert a.queued_sec < 0.05

    # 阶段用时从实际进入 _run_stage 开始计：B 的 Stage 1 远小于排队时长，而不是"批次起点 → researched"的 ≥ 1 s
    b_stage1 = b.timing["stages"]["researched"]["exec_sec"]
    assert b_stage1 < SLOW_ANALYZER_SEC / 2 and b_stage1 == pytest.approx(load_state(b.task_dir)["timing"]["stages"]["researched"]["exec_sec"])
    a_stage1 = a.timing["stages"]["researched"]["exec_sec"]
    assert a_stage1 >= SLOW_ANALYZER_SEC - 0.05  # A 自己的 Analyzer 确实慢，这段算执行
    # 各阶段 exec_sec 之和 ≈ 执行总时长（不含排队）
    assert sum(s["exec_sec"] for s in b.timing["stages"].values()) == pytest.approx(b.duration_sec, abs=0.5)
    # queued_sec 单独记录在 state.json，且与执行时长无关
    saved = load_state(b.task_dir)
    assert saved["timing"]["queued_sec"] == pytest.approx(b.queued_sec)
    assert set(saved["timing"]["stages"]) >= {"researched", "designed", "generated", "built", "validated", "packaged"}
    for rec in saved["timing"]["stages"].values():
        assert rec["runs"] == 1 and rec["first_started_at"] <= rec["last_ended_at"]


async def test_wrong_way_history_minus_batch_start_includes_queue(config, cve_md):
    """对照：用 history 时间戳减批次起点会把排队算进去（校准报告的错误口径），timing.stages 不会。"""
    from datetime import UTC, datetime

    config.data["orchestrator"]["max_concurrent_tasks"] = 1
    other = write_cve(config, "CVE-2025-0002")
    orch = make_orchestrator(config)
    orch.worker_factory.scripts["analyzer"] = _slow_analyzer_for("CVE-2025-3248")
    batch_start = datetime.now(UTC)
    _a, b = await orch.run([cve_md, other])
    researched_at = next(h.at for h in b.state.history if h.to_state == "researched")
    naive_way = (datetime.fromisoformat(researched_at) - batch_start).total_seconds()
    # 错误口径 ≥ 1 s（含排队），正确口径远小于此
    assert naive_way >= SLOW_ANALYZER_SEC - 1.0
    assert b.timing["stages"]["researched"]["exec_sec"] < SLOW_ANALYZER_SEC / 2


async def test_stage_timing_accumulates_across_resume(config, cve_md):
    """跨 --resume 累计：phase1 跑过 Stage 1–3，phase2 续跑不再进入这些阶段（runs 保持 1、exec_sec 不变），queued_sec 累加。"""
    orch1 = make_orchestrator(config, phase="phase1")
    first = await run_one(orch1, cve_md)
    t1 = load_state(first.task_dir)["timing"]
    assert set(t1["stages"]) == {"researched", "designed", "generated"} and all(r["runs"] == 1 for r in t1["stages"].values())
    orch2 = make_orchestrator(config, phase="phase2")
    second = await run_one(orch2, cve_md, resume=True)
    assert second.ok
    t2 = load_state(second.task_dir)["timing"]
    for key in ("researched", "designed", "generated"):
        assert t2["stages"][key] == t1["stages"][key]  # 没有重跑：用时与次数都不变
    assert set(t2["stages"]) >= {"built", "validated", "packaged"}
    assert second.timing["queued_sec"] == pytest.approx(t2["queued_sec"])


async def test_reentered_stage_accumulates_runs_and_exec_sec(config, cve_md):
    """同一阶段因重试再次进入时 runs 增加、exec_sec 累加（阶段用时是该阶段所有执行的墙钟之和）。"""
    orch = make_orchestrator(config)
    result = await run_one(orch, cve_md)
    assert result.ok
    # 主路径每个阶段只进入一次
    assert all(r["runs"] == 1 for r in result.timing["stages"].values())
    # 手工模拟"续跑后再次进入 Stage 4"：直接调用 _record_stage_timing
    from orchestrator.async_orchestrator import TaskContext
    from orchestrator.feedback_processor import FeedbackProcessor
    from orchestrator.file_state_manager import FileStateManager
    from orchestrator.models import STAGE_BY_NUMBER

    ctx = TaskContext(result.task_dir, {}, result.state, config, FileStateManager(result.task_dir), FeedbackProcessor(result.task_dir))
    before = result.state.timing["stages"]["built"]["exec_sec"]
    orch._record_stage_timing(ctx, STAGE_BY_NUMBER[4], 12.345, "2026-01-01T00:00:00+00:00")
    rec = result.state.timing["stages"]["built"]
    assert rec["runs"] == 2 and rec["exec_sec"] == pytest.approx(before + 12.345, abs=0.01)


async def test_report_lists_queued_and_exec_separately_with_stage_table(config, cve_md):
    config.data["orchestrator"]["max_concurrent_tasks"] = 1
    other = write_cve(config, "CVE-2025-0002")
    orch = make_orchestrator(config)
    orch.worker_factory.scripts["analyzer"] = _slow_analyzer_for("CVE-2025-3248")
    results = await orch.run([cve_md, other])
    log = config.logs_dir / "orchestrator_20260101_000000.log"
    log.parent.mkdir(parents=True, exist_ok=True)
    text = write_report_md(results, log, config=config, batch_id="CAL-T").read_text(encoding="utf-8")
    lines = text.splitlines()
    # 每题一行：表头含 费用(USD) / 排队(s) / 执行(s)
    header = next(line for line in lines if line.startswith("| CVE | task_id |"))
    assert "费用(USD)" in header and "排队(s)" in header and "执行(s)" in header
    cols = [c.strip() for c in header.split("|")[1:-1]]
    row_b = next(line for line in lines if line.startswith("| CVE-2025-0002 | `"))
    cells = [c.strip() for c in row_b.split("|")[1:-1]]
    queued_cell = float(cells[cols.index("排队(s)")])
    exec_cell = float(cells[cols.index("执行(s)")])
    # 原始值：B 排队 ≥ 1 s、Stage 1 实际执行远小于此（分离性质本身由上一个用例验证，这里只确认报告如实反映）
    b = results[1]
    assert b.queued_sec >= SLOW_ANALYZER_SEC - 0.05 and b.timing["stages"]["researched"]["exec_sec"] < SLOW_ANALYZER_SEC / 2
    # 格式化后的单元格可解析且不把两者弄反
    assert queued_cell >= 1 and exec_cell <= queued_cell, (queued_cell, exec_cell)
    # 阶段用时表：排队(min) 一列 + S1…S7，排队不计入任何阶段
    stage_header = next(line for line in lines if line.startswith("| CVE | 排队(min) | S1 |"))
    scols = [c.strip() for c in stage_header.split("|")[1:-1]]
    stage_row_b = next(line for line in lines if line.startswith("| CVE-2025-0002 | ") and line.count("|") == len(scols) + 1 and "`" not in line)
    scells = [c.strip() for c in stage_row_b.split("|")[1:-1]]
    assert 0 <= float(scells[scols.index("排队(min)")]) < 0.1  # 1 s → 0.02 min，保留 1 位小数为 0.0（真实排队是分钟级）
    s1_minutes, s1_runs = scells[scols.index("S1")].rstrip("）").split("（")
    assert 0 <= float(s1_minutes) < 0.1 and s1_runs == "1"  # Stage 1 实际执行远小于 1 s，只进入 1 次
    assert "## 阶段用时（分钟，不含排队）" in text
    assert all(r.ok for r in results)
