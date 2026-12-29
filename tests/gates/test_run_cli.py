"""gates.run 统一入口与单门禁 CLI。"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

import fixtures
from gates import run as run_mod
from gates.common import EXIT_FAIL, EXIT_OK, EXIT_UNKNOWN, load_json


def _no_write(argv: list[str]) -> int:
    return run_mod.main([*argv, "--no-write"])


def test_select_gates_static_dynamic() -> None:
    class A:
        gates = None
        static = True
        dynamic = False

    static = run_mod.select_gates(A())
    dynamic = run_mod.select_gates(type("B", (), {"gates": None, "static": False, "dynamic": True})())
    assert "check_design" in static
    assert {"check_zero_leak", "check_evidence_live", "check_env_ready", "check_rung_delta", "check_instruction_solvable"} <= set(static)  # 混合门禁
    assert {"check_exploit_ready", "check_fixed_negative", "check_no_bypass"}.isdisjoint(static)  # 纯动态
    assert "check_env_ready" in dynamic and "check_design" not in dynamic
    assert set(static) | set(dynamic) == set(run_mod.GATE_NAMES)
    assert len(run_mod.GATE_NAMES) == 15


def test_select_gates_explicit_and_unknown() -> None:
    args = type("A", (), {"gates": "check_design, check_generated", "static": False, "dynamic": False})()
    assert run_mod.select_gates(args) == ["check_design", "check_generated"]
    with pytest.raises(SystemExit):
        run_mod.select_gates(type("A", (), {"gates": "check_nope", "static": False, "dynamic": False})())


def test_cli_task_static(work_task: Path, config: dict, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(work_task.parent)
    cfg_path = work_task.parent / "config.yaml"
    cfg_path.write_text(json.dumps(config), encoding="utf-8")
    code = _no_write(["--task", str(work_task), "--static", "--config", str(cfg_path)])
    out = capsys.readouterr().out
    # 静态门禁全部适用且通过；zero_leak / evidence_live 的动态子项在静态模式下记为无法判定 → 聚合退出码 2
    assert code == EXIT_UNKNOWN
    assert "| `check_design` | 1 | 0 | 0 | 0 |" in out and "| `check_research` | 1 | 0 | 0 | 0 |" in out
    assert "无法判定·静态模式" in out


def test_cli_task_writes_results(work_task: Path, config: dict, capsys: pytest.CaptureFixture[str]) -> None:
    cfg_path = work_task.parent / "config.yaml"
    cfg_path.write_text(json.dumps(config), encoding="utf-8")
    code = run_mod.main(["--task", str(work_task), "--gates", "check_design,check_hygiene", "--config", str(cfg_path)])
    assert code == EXIT_OK
    gates_dir = work_task / ".factory" / "gates"
    names = sorted(p.name for p in gates_dir.iterdir())
    assert any(n.startswith("check_design.") and n.endswith(".json") for n in names)
    assert any(n.startswith("check_hygiene.") and n.endswith(".log") for n in names)
    result = next(gates_dir.glob("check_design.*.json"))
    data = load_json(result)
    assert data["mode"] == "work" and data["contract"] == "new" and re.fullmatch(r"\d{8}T\d{6}Z", data["timestamp"])
    assert (gates_dir / data["raw_log"]).exists()


def test_cli_single_gate_main(work_task: Path, config: dict, capsys: pytest.CaptureFixture[str]) -> None:
    from gates import check_instruction_lint

    cfg_path = work_task.parent / "config.yaml"
    cfg_path.write_text(json.dumps(config), encoding="utf-8")
    code = check_instruction_lint.main(["--task", str(work_task), "--config", str(cfg_path), "--no-write"])
    assert code == EXIT_OK
    assert "[0] check_instruction_lint 通过" in capsys.readouterr().out


def test_cli_batch_static_reports_defects(tmp_path: Path, config: dict, capsys: pytest.CaptureFixture[str]) -> None:
    batch = fixtures.make_package_batch(tmp_path, batch_name="legacy-batch", defect="overwritten_manifest")
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(json.dumps(config), encoding="utf-8")
    out_dir = tmp_path / "out"
    code = run_mod.main(["--batch", str(batch), "--static", "--out", str(out_dir), "--config", str(cfg_path)])
    out = capsys.readouterr().out
    assert code == EXIT_FAIL
    assert "check_package_ready" in out and "manifest_tasks_list" in out
    assert (out_dir / "summary.md").exists() and (out_dir / "summary.json").exists()
    summary = load_json(out_dir / "summary.json")
    assert summary["exit_code"] == EXIT_FAIL
    task_id = next((batch / "tasks").iterdir()).name
    assert (out_dir / task_id / "gates").is_dir() and (out_dir / "gates").is_dir()
    # 旧题包：题面缺健康检查 / 凭据 / reset，且引用包外路径
    lint = next((out_dir / task_id / "gates").glob("check_instruction_lint.*.json"))
    data = load_json(lint)
    assert data["exit_code"] == EXIT_FAIL and {"health_check", "credentials", "reset", "no_out_of_package_paths"} <= {c["name"] for c in data["checks"] if c["status"] == "fail"}


def test_cli_batch_gate_exception_is_unknown(tmp_path: Path, config: dict, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    batch = fixtures.make_package_batch(tmp_path, batch_name="boom")
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(json.dumps(config), encoding="utf-8")

    def boom(ctx):
        raise RuntimeError("kaboom")

    monkeypatch.setattr("gates.check_hygiene.run", lambda task_dir, ctx: boom(ctx))
    out_dir = tmp_path / "out"
    code = run_mod.main(["--batch", str(batch), "--gates", "check_hygiene", "--out", str(out_dir), "--config", str(cfg_path), "--skip-package-gate"])
    assert code == EXIT_UNKNOWN
    task_id = next((batch / "tasks").iterdir()).name
    data = load_json(next((out_dir / task_id / "gates").glob("check_hygiene.*.json")))
    assert data["exit_code"] == EXIT_UNKNOWN and data["checks"][0]["name"] == "gate_exception"
    assert "kaboom" in capsys.readouterr().out or "kaboom" in data["skip_reason"]


def test_summarize_counts() -> None:
    from gates.common import Check, GateResult

    a = GateResult("check_x", "done")
    a.add(Check.pass_("p"))
    a.finalize()
    b = GateResult("check_x", "done")
    b.add(Check.unknown("u", "Docker 不可用"))
    b.finalize()
    c = GateResult("check_x", "done").not_applicable("无配对档位")
    table, data = run_mod.summarize([("t1", a), ("t2", b), ("t3", c)])
    assert "| `check_x` | 1 | 0 | 1 | 1 |" in table
    assert data["check_x"]["counts"] == {"通过": 1, "失败": 0, "无法判定": 1, "不适用": 1}


def test_cli_task_pointing_at_batch_dir_runs_package_gate(tmp_path: Path, config: dict, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch) -> None:
    """编排器的调用方式：python -m gates.run --task <dist/batch> --gates check_package_ready（cwd = 仓库根）。"""
    batch = fixtures.make_package_batch(tmp_path, batch_name="dist-batch")
    monkeypatch.chdir(tmp_path)
    cfg_path = tmp_path / "config.yaml"
    cfg_path.write_text(json.dumps(config), encoding="utf-8")
    code = run_mod.main(["--task", str(batch), "--gates", "check_package_ready", "--config", str(cfg_path)])
    assert code == EXIT_OK
    result = next((tmp_path / "logs" / "dist-batch" / "gates").glob("check_package_ready.*.json"))
    data = load_json(result)
    assert data["exit_code"] == 0 and data["task_id"] == "dist-batch"
