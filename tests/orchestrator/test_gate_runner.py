"""SubprocessGateRunner：python -m gates.run 子进程、退出码映射、结果文件选择、超时。"""

from __future__ import annotations

import sys
import textwrap
from datetime import UTC, datetime
from pathlib import Path

import pytest

from orchestrator.config import Config, load_config
from orchestrator.gates import (
    EXIT_FAIL,
    EXIT_PASS,
    EXIT_UNDETERMINED,
    RESULT_TS_FORMAT,
    FakeGateRunner,
    SubprocessGateRunner,
    gate_timestamp,
    latest_result_path,
    load_result,
    package_gates_dir,
    packaged_task_gates_dir,
    parse_gate_timestamp,
    result_dirs_for,
    write_result,
)

FAKE_GATES_RUN = textwrap.dedent(
    """
    import argparse, json, os, sys, time
    p = argparse.ArgumentParser()
    p.add_argument("--task", required=True)
    p.add_argument("--gates", required=True)
    p.add_argument("--config")  # 编排器会把 config.yaml 传给门禁子进程；假模块忽略
    a = p.parse_args()
    gate = a.gates.split(",")[0]
    spec = os.environ.get("FAKE_GATE_SPEC", "")  # "exit:sleep"
    exit_code, sleep = (spec.split(":") + ["0"])[:2]
    time.sleep(float(sleep))
    # FAKE_GATE_OUT：模拟 gates.run 在 package 模式单题下的输出位置 logs/<batch>/<task_id>/gates/
    d = os.environ.get("FAKE_GATE_OUT") or os.path.join(a.task, ".factory", "gates")
    os.makedirs(d, exist_ok=True)
    if os.environ.get("FAKE_GATE_NO_RESULT") != "1":
        if os.environ.get("FAKE_GATE_FIXED_NAME") == "1":
            ts = "20260101T000000Z"  # 固定文件名：模拟真实门禁同一秒内重写同名文件
        else:
            ts = time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + f"{time.time_ns() % 1_000_000_000:09d}" + "Z"
        with open(os.path.join(d, f"{gate}.{ts}.json"), "w", encoding="utf-8") as fh:
            json.dump({"gate": gate, "stage": "built", "exit_code": int(exit_code), "ok": int(exit_code) == 0,
                       "checks": [{"name": "cache_files", "ok": False, "detail": "发现 tests/__pycache__/"}] if int(exit_code) == 1 else [],
                       "owner_hint": "tests/", "raw_log": None}, fh)
    print("gate output 中文汇总")
    sys.exit(int(exit_code))
    """
)


def host_config(root: Path) -> Config:
    """宿主形态的配置：本文件验证宿主子进程的行为，固定 docker.mode=host（混合形态见 test_dind.py）。"""
    cfg = load_config(None, repo_root=root)
    cfg.data["docker"]["mode"] = "host"
    return cfg


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """临时"仓库"：含假 gates 包。"""
    (tmp_path / "gates").mkdir()
    (tmp_path / "gates" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "gates" / "run.py").write_text(FAKE_GATES_RUN, encoding="utf-8")
    return tmp_path


def make_runner(repo: Path, spec: str, no_result: bool = False, timeout: float = 30.0) -> SubprocessGateRunner:
    cfg = host_config(repo)
    cfg.data["runner"]["python"] = sys.executable
    env = {"FAKE_GATE_SPEC": spec}
    if no_result:
        env["FAKE_GATE_NO_RESULT"] = "1"
    import os

    return SubprocessGateRunner(cfg, cwd=repo, timeout=timeout, env={**os.environ, **env})


@pytest.mark.asyncio
async def test_exit_codes_map_to_pass_fail_undetermined(repo: Path):
    task = repo / "task"
    task.mkdir()
    ok = await make_runner(repo, "0").run(task, "check_hygiene")
    assert ok.ok and ok.exit_code == EXIT_PASS and ok.result["gate"] == "check_hygiene"
    assert ok.owner_hint == "tests/"
    fail = await make_runner(repo, "1").run(task, "check_hygiene")
    assert fail.failed and not fail.ok and fail.exit_code == EXIT_FAIL
    assert "cache_files" in fail.summary()
    undet = await make_runner(repo, "2").run(task, "check_hygiene")
    assert undet.undetermined and not undet.ok and undet.exit_code == EXIT_UNDETERMINED
    assert "无法判定" in undet.summary()


@pytest.mark.asyncio
async def test_exit_zero_without_result_file_is_undetermined(repo: Path):
    task = repo / "task"
    task.mkdir()
    out = await make_runner(repo, "0", no_result=True).run(task, "check_design")
    assert out.exit_code == EXIT_UNDETERMINED and not out.ok and out.result is None


@pytest.mark.asyncio
async def test_timeout_is_undetermined_and_killed(repo: Path):
    task = repo / "task"
    task.mkdir()
    out = await make_runner(repo, "0:5", timeout=0.5).run(task, "check_env_ready")
    assert out.exit_code < 0 or out.exit_code == EXIT_UNDETERMINED
    assert not out.ok


@pytest.mark.asyncio
async def test_missing_module_is_undetermined_not_defect(tmp_path: Path):
    cfg = host_config(tmp_path)  # 没有 gates 包
    cfg.data["runner"]["python"] = sys.executable
    out = await SubprocessGateRunner(cfg, cwd=tmp_path, timeout=30).run(tmp_path, "check_research")
    assert out.exit_code == EXIT_UNDETERMINED and not out.ok


@pytest.mark.asyncio
async def test_package_ready_results_are_read_from_logs_dir(repo: Path):
    batch = repo / "dist" / "CAL-X"
    (batch / "tasks" / "t").mkdir(parents=True)
    cfg = host_config(repo)
    cfg.data["runner"]["python"] = sys.executable
    import os

    runner = SubprocessGateRunner(cfg, cwd=repo, timeout=30, env={**os.environ, "FAKE_GATE_SPEC": "0"})
    # 假模块把结果写进 <batch>/.factory/gates；真实门禁写 logs/<batch>/gates。两种位置都应能读到。
    out = await runner.run(batch, "check_package_ready")
    assert out.ok and out.result_path is not None
    assert package_gates_dir(batch, cfg.logs_dir) == cfg.logs_dir / "CAL-X" / "gates"
    # 子进程命令带 --config（编排器使用的 config.yaml 原样交给门禁）；环境强制 UTF-8，中文汇总不再被按 GBK 解码成乱码
    assert runner.command(batch, "check_package_ready")[-2:] == ["--config", str(cfg.source_path)]
    child_env = runner.child_env()
    assert child_env["PYTHONIOENCODING"] == "utf-8" and child_env["PYTHONUTF8"] == "1" and child_env["FAKE_GATE_SPEC"] == "0"
    assert out.stdout.strip() == "gate output 中文汇总"


@pytest.mark.asyncio
async def test_packaged_single_task_results_are_read_from_logs_batch_task_dir(repo: Path):
    """package 模式单题：<batch>/tasks/<task_id>/ 的结果写在 logs/<batch>/<task_id>/gates/，编排器必须能找到。"""
    batch = repo / "dist" / "CAL-Y"
    task = batch / "tasks" / "cf-1--base--s7"
    task.mkdir(parents=True)
    cfg = host_config(repo)
    cfg.data["runner"]["python"] = sys.executable
    import os

    fake_out = repo / "logs" / "CAL-Y" / "cf-1--base--s7" / "gates"
    runner = SubprocessGateRunner(cfg, cwd=repo, timeout=30, env={**os.environ, "FAKE_GATE_SPEC": "0", "FAKE_GATE_OUT": str(fake_out)})
    out = await runner.run(task, "check_zero_leak")
    assert out.ok and out.result_path is not None and out.result_path.parent == fake_out
    # 候选目录：work 目录的 .factory/gates、整包的 logs/<name>/gates，以及交付包单题的 logs/<batch>/<task_id>/gates
    assert result_dirs_for(task, cfg.logs_dir) == [task / ".factory" / "gates", cfg.logs_dir / task.name / "gates", fake_out]
    assert packaged_task_gates_dir(task, cfg.logs_dir) == fake_out
    assert packaged_task_gates_dir(batch, cfg.logs_dir) is None  # 批次目录本身走 package_gates_dir
    assert latest_result_path(task, "check_zero_leak", cfg.logs_dir) == out.result_path
    # 不传 logs_dir 时按 <batch>/../logs 推导（与 gates.run 以仓库根为 cwd 的缺省一致）
    assert packaged_task_gates_dir(task) == batch.parent.parent / "logs" / "CAL-Y" / "cf-1--base--s7" / "gates"


@pytest.mark.asyncio
async def test_same_second_rewrite_of_result_file_is_detected(repo: Path):
    """真实门禁的时间戳只有秒级精度：同一秒内重写同名文件（退出码变化）必须被识别为新结果，而不是被当成"未重写"。"""
    task = repo / "task-same-second"
    task.mkdir()
    cfg = host_config(repo)
    cfg.data["runner"]["python"] = sys.executable
    import os

    base = {**os.environ, "FAKE_GATE_FIXED_NAME": "1", "FAKE_GATE_SPEC": "0"}
    runner = SubprocessGateRunner(cfg, cwd=repo, timeout=30, env=base)
    first = await runner.run(task, "check_hygiene")
    assert first.ok and first.result_path is not None and first.result_path.name == "check_hygiene.20260101T000000Z.json"
    second = await runner.run(task, "check_hygiene")  # 同名、同内容 → 视为未重写，沿用最新结果
    assert second.ok and second.result_path == first.result_path
    failing = SubprocessGateRunner(cfg, cwd=repo, timeout=30, env={**base, "FAKE_GATE_SPEC": "1"})
    third = await failing.run(task, "check_hygiene")  # 同一秒内重写为失败结果
    assert third.exit_code == EXIT_FAIL and third.result_path is not None and third.result_path.name == first.result_path.name
    assert "cache_files" in third.summary() and third.owner_hint == "tests/"


def test_gate_timestamp_follows_convention():
    ts = gate_timestamp()
    assert len(ts) == 16 and ts == datetime.now(UTC).strftime(RESULT_TS_FORMAT)
    assert parse_gate_timestamp("20251229T071414Z") == datetime(2025, 12, 29, 7, 14, 14, tzinfo=UTC)
    assert parse_gate_timestamp("20251229T071414123456Z") == datetime(2025, 12, 29, 7, 14, 14, 123456, tzinfo=UTC)
    assert parse_gate_timestamp("garbage") is None and parse_gate_timestamp("") is None


def test_write_result_and_load_result(tmp_path: Path):
    p = write_result(tmp_path, "check_design", 1, owner_hint="instruction.md", detail="缺入口")
    data = load_result(p)
    assert data["exit_code"] == 1 and data["ok"] is False and data["owner_hint"] == "instruction.md"
    assert data["checks"][0]["ok"] is False
    assert load_result(tmp_path / "nope.json") is None


@pytest.mark.asyncio
async def test_fake_gate_runner_script_queue_and_calls(tmp_path: Path):
    runner = FakeGateRunner({"check_design": 1}, owner_hints={"check_design": "instruction.md"})
    runner.fail_next("check_env_ready", times=1, exit_code=EXIT_UNDETERMINED)
    o1 = await runner.run(tmp_path, "check_env_ready")
    assert o1.exit_code == EXIT_UNDETERMINED and o1.undetermined
    o2 = await runner.run(tmp_path, "check_env_ready")
    assert o2.ok and runner.calls_for("check_env_ready") == 2
    o3 = await runner.run(tmp_path, "check_design")
    assert o3.failed and o3.owner_hint == "instruction.md"
    assert o3.result_path.exists()
    o4 = await runner.run(tmp_path, "check_unknown_gate")
    assert o4.ok
    runner.set("check_design", None)
    assert (await runner.run(tmp_path, "check_design")).ok
