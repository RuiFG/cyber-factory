"""SubprocessGateRunner：python -m gates.run 子进程、退出码映射、结果文件选择、超时。"""

from __future__ import annotations

import sys
import textwrap
from pathlib import Path

import pytest

from orchestrator.config import load_config
from orchestrator.gates import (
    EXIT_FAIL,
    EXIT_PASS,
    EXIT_UNDETERMINED,
    FakeGateRunner,
    SubprocessGateRunner,
    load_result,
    package_gates_dir,
    write_result,
)

FAKE_GATES_RUN = textwrap.dedent(
    """
    import argparse, json, os, sys, time
    p = argparse.ArgumentParser()
    p.add_argument("--task", required=True)
    p.add_argument("--gates", required=True)
    a = p.parse_args()
    gate = a.gates.split(",")[0]
    spec = os.environ.get("FAKE_GATE_SPEC", "")  # "exit:sleep"
    exit_code, sleep = (spec.split(":") + ["0"])[:2]
    time.sleep(float(sleep))
    d = os.path.join(a.task, ".factory", "gates")
    os.makedirs(d, exist_ok=True)
    if os.environ.get("FAKE_GATE_NO_RESULT") != "1":
        ts = time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + f"{time.time_ns() % 1_000_000_000:09d}"
        with open(os.path.join(d, f"{gate}.{ts}Z.json"), "w", encoding="utf-8") as fh:
            json.dump({"gate": gate, "stage": "built", "exit_code": int(exit_code), "ok": int(exit_code) == 0,
                       "checks": [{"name": "cache_files", "ok": False, "detail": "发现 tests/__pycache__/"}] if int(exit_code) == 1 else [],
                       "owner_hint": "tests/", "raw_log": None}, fh)
    print("gate output")
    sys.exit(int(exit_code))
    """
)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """临时"仓库"：含假 gates 包。"""
    (tmp_path / "gates").mkdir()
    (tmp_path / "gates" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "gates" / "run.py").write_text(FAKE_GATES_RUN, encoding="utf-8")
    return tmp_path


def make_runner(repo: Path, spec: str, no_result: bool = False, timeout: float = 30.0) -> SubprocessGateRunner:
    cfg = load_config(None, repo_root=repo)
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
    cfg = load_config(None, repo_root=tmp_path)  # 没有 gates 包
    cfg.data["runner"]["python"] = sys.executable
    out = await SubprocessGateRunner(cfg, cwd=tmp_path, timeout=30).run(tmp_path, "check_research")
    assert out.exit_code == EXIT_UNDETERMINED and not out.ok


@pytest.mark.asyncio
async def test_package_ready_results_are_read_from_logs_dir(repo: Path):
    batch = repo / "dist" / "CAL-X"
    (batch / "tasks" / "t").mkdir(parents=True)
    cfg = load_config(None, repo_root=repo)
    cfg.data["runner"]["python"] = sys.executable
    import os

    runner = SubprocessGateRunner(cfg, cwd=repo, timeout=30, env={**os.environ, "FAKE_GATE_SPEC": "0"})
    # 假模块把结果写进 <batch>/.factory/gates；真实门禁写 logs/<batch>/gates。两种位置都应能读到。
    out = await runner.run(batch, "check_package_ready")
    assert out.ok and out.result_path is not None
    assert package_gates_dir(batch, cfg.logs_dir) == cfg.logs_dir / "CAL-X" / "gates"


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
