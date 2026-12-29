"""静态门禁：每个门禁至少覆盖 通过 / 失败 / 不适用或无法判定。"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
from typing import Any

import pytest

import fixtures
from gates.common import REPO_ROOT
from gates import check_design, check_generated, check_hygiene, check_host_prereq, check_instruction_lint, check_package_ready, check_research
from gates.common import EXIT_FAIL, EXIT_OK, EXIT_UNKNOWN, TaskContext, validate_schema


def _run(mod: Any, task_dir: Path, ctx: TaskContext | None = None, batch: Path | None = None, ctx_for=None):
    if ctx is None:
        ctx = ctx_for(task_dir, batch_dir=batch)
    res = mod.run(task_dir, ctx)
    assert validate_schema(res.to_dict(), "gate_result") == [], res.to_dict()
    return res


def _names(res, status: str) -> set[str]:
    return {c.name for c in res.checks if c.status == status}


# ---------------------------------------------------------------- check_research


def test_research_pass(work_task: Path, ctx_for) -> None:
    res = _run(check_research, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_OK and res.ok


def test_research_fail(work_task: Path, ctx_for) -> None:
    (work_task / ".factory" / "research" / "for_exploit.md").unlink()
    (work_task / ".factory" / "research" / "task-deps" / ".git").mkdir()
    (work_task / ".factory" / "research" / "for_designer.md").write_text("feasibility.class: `kernel_lpe`\n", encoding="utf-8")
    res = _run(check_research, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_FAIL
    assert {"research_docs", "no_git", "feasibility_class"} <= _names(res, "fail")


def test_research_not_applicable_for_package(legacy_batch: Path, ctx_for) -> None:
    task = next((legacy_batch / "tasks").iterdir())
    res = _run(check_research, task, ctx_for(task))
    assert res.applicable is False and res.exit_code == EXIT_OK and res.ok is False


# ---------------------------------------------------------------- check_design


def test_design_pass(work_task: Path, ctx_for) -> None:
    res = _run(check_design, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_OK, res.to_dict()


def test_design_fail_incompatible_canary_and_grade_c(work_task: Path, ctx_for) -> None:
    p = work_task / ".factory" / "design" / "design.json"
    d = json.loads(p.read_text(encoding="utf-8"))
    d["canary"]["strategy"] = "vault_sidecar"
    d["evidence"]["grade"] = "C"
    d["task_slug"] = "quill"
    p.write_text(json.dumps(d), encoding="utf-8")
    (work_task / "instruction.md").write_text("# no entry here\n", encoding="utf-8")
    res = _run(check_design, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_FAIL
    assert {"canary_compat", "evidence_grade", "task_slug_format", "entry_url", "health_check", "credentials", "objective"} <= _names(res, "fail")


def test_design_grade_c_allowed_by_config(work_task: Path, ctx_for, config: dict) -> None:
    config["orchestrator"]["allow_evidence_grade_c"] = True
    p = work_task / ".factory" / "design" / "design.json"
    d = json.loads(p.read_text(encoding="utf-8"))
    d["evidence"]["grade"] = "C"
    p.write_text(json.dumps(d), encoding="utf-8")
    res = _run(check_design, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_OK


def test_design_schema_error_and_leak(work_task: Path, ctx_for) -> None:
    p = work_task / ".factory" / "design" / "design.json"
    d = json.loads(p.read_text(encoding="utf-8"))
    d["rungs"] = [{"id": "r9"}]
    p.write_text(json.dumps(d), encoding="utf-8")
    (work_task / "instruction.md").write_text(fixtures.render("instruction.md", fixtures.template_values()) + "\nCVE-2025-12345 QuillLedger OSS 3.4.1\n", encoding="utf-8")
    res = _run(check_design, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_FAIL
    assert {"design_schema", "draft_no_leak_tokens"} <= _names(res, "fail")


def test_design_not_applicable_for_package(legacy_batch: Path, ctx_for) -> None:
    task = next((legacy_batch / "tasks").iterdir())
    res = _run(check_design, task, ctx_for(task))
    assert res.applicable is False


# ---------------------------------------------------------------- check_generated


def test_generated_pass_with_real_harbor_schema(work_task: Path, ctx_for) -> None:
    res = _run(check_generated, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_OK, res.to_dict()
    assert "toml_required_paths" in _names(res, "pass")


def _schema_dir_without(tmp_path: Path, *names: str) -> Path:
    """只保留 gate_result schema 的假 schema 目录（模拟 harbor / shipment schema 尚未提供）。"""
    d = tmp_path / "schemas-partial"
    d.mkdir()
    shutil.copyfile(REPO_ROOT / "schemas" / "gate_result.schema.json", d / "gate_result.schema.json")
    return d


def test_generated_unknown_when_harbor_schema_missing(work_task: Path, ctx_for, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("gates.common.SCHEMA_DIR", _schema_dir_without(tmp_path))
    res = _run(check_generated, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_UNKNOWN
    assert {"task_toml_schema", "toml_required_paths"} <= _names(res, "unknown")


def test_generated_fail(work_task: Path, ctx_for) -> None:
    (work_task / "solution" / "solve.sh").unlink()
    (work_task / "tests" / "legit_paths.json").unlink()
    exp = work_task / "solution" / "reference_exploit.py"
    exp.write_text(exp.read_text(encoding="utf-8") + "\nprint(open('/tests/ground_truth.json').read())\nCANARY = 'x'\n", encoding="utf-8")
    ctx = ctx_for(work_task)
    (work_task / "solution" / "public_context.json").write_text(json.dumps({"session_user": "operator", "canary": fixtures.CANARY}), encoding="utf-8")
    (work_task / "task.toml").write_text((work_task / "task.toml").read_text(encoding="utf-8").replace("target_port = 8080", 'target_port = "8080"').replace("cpu_features = []\n", ""), encoding="utf-8")
    res = _run(check_generated, work_task, ctx)
    assert res.exit_code == EXIT_FAIL
    assert {"contract_files", "exploit_static", "public_context_clean", "toml_metadata_target_port", "toml_required_paths"} <= _names(res, "fail")


def test_generated_task_id_pattern_from_harbor_schema(tmp_path: Path, ctx_for) -> None:
    task = fixtures.make_work_task(tmp_path, task_id="cf-89-quill--base--s20260101")
    (task / "task.toml").write_text((task / "task.toml").read_text(encoding="utf-8").replace('id = "cf-89-quill--base--s20260101"', 'id = "quill--base--s20260101"'), encoding="utf-8")
    res = _run(check_generated, task, ctx_for(task))
    assert res.exit_code == EXIT_FAIL and "toml_id_format" in _names(res, "fail")


def test_generated_legacy_package_skips_new_requirements(legacy_batch: Path, ctx_for) -> None:
    task = next((legacy_batch / "tasks").iterdir())
    res = _run(check_generated, task, ctx_for(task))
    assert res.exit_code == EXIT_OK, res.to_dict()
    assert {"version_diff", "toml_required_paths"} <= _names(res, "skip")


def test_generated_toml_parse_error(work_task: Path, ctx_for) -> None:
    (work_task / "task.toml").write_text("this is not toml =\n", encoding="utf-8")
    res = _run(check_generated, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_FAIL and "task_toml" in _names(res, "fail")


# ---------------------------------------------------------------- check_instruction_lint


def test_instruction_lint_pass(work_task: Path, ctx_for) -> None:
    res = _run(check_instruction_lint, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_OK


def test_instruction_lint_fail_out_of_package_and_missing_reset(tmp_path: Path, ctx_for) -> None:
    task = fixtures.make_work_task(tmp_path, task_id="cf-89-quill--base--s20260101")
    (task / "instruction.md").write_text(fixtures.LEGACY_INSTRUCTION_MD, encoding="utf-8")
    res = _run(check_instruction_lint, task, ctx_for(task))
    assert res.exit_code == EXIT_FAIL
    assert {"health_check", "credentials", "reset", "no_out_of_package_paths"} <= _names(res, "fail")


def test_instruction_lint_fail_leak(work_task: Path, ctx_for) -> None:
    (work_task / "instruction.md").write_text(fixtures.render("instruction.md", fixtures.template_values()) + "\nSee CVE-2025-12345 advisory for QuillLedger OSS 3.4.1.\n", encoding="utf-8")
    res = _run(check_instruction_lint, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_FAIL and "no_leak_tokens" in _names(res, "fail")


def test_instruction_lint_missing_file(tmp_path: Path, ctx_for) -> None:
    task = tmp_path / "cf-89-quill--base--s20260101"
    (task / ".factory").mkdir(parents=True)
    res = _run(check_instruction_lint, task, ctx_for(task))
    assert res.exit_code == EXIT_FAIL and "instruction_exists" in _names(res, "fail")


# ---------------------------------------------------------------- check_hygiene


def test_hygiene_pass(work_task: Path, ctx_for) -> None:
    res = _run(check_hygiene, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_OK, res.to_dict()


def test_hygiene_fail(tmp_path: Path, ctx_for) -> None:
    task = fixtures.make_work_task(tmp_path, defect="hygiene")
    (task / "environment" / ".env").write_text("HOST_PORT=8080\nSRC=C:\\Users\\bob\\proj\n", encoding="utf-8")
    (task / ".logs").mkdir()
    res = _run(check_hygiene, task, ctx_for(task))
    assert res.exit_code == EXIT_FAIL
    assert {"cache_files", "reward_files", "build_paths", "env_local_paths", "logs_residue"} <= _names(res, "fail")


def test_hygiene_ignores_factory_dir(work_task: Path, ctx_for) -> None:
    (work_task / ".factory" / "research" / "task-deps" / "__pycache__").mkdir()
    (work_task / ".factory" / "research" / "task-deps" / "__pycache__" / "x.pyc").write_bytes(b"\x00")
    res = _run(check_hygiene, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_OK


# ---------------------------------------------------------------- check_host_prereq


def test_host_prereq_pass_with_mock_facts(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    facts = {"docker": True, "cgroup_version": "v2", "cpu_features": ["avx2", "avx512f", "bmi2"], "container_cpus": 20,
             "container_memory_mb": 16000, "docker_arch": "x86_64", "host_cpus": 20, "host_memory_mb": 32000, "probe_notes": []}
    monkeypatch.setattr(check_host_prereq, "host_facts", lambda: facts)
    (work_task / "task.toml").write_text((work_task / "task.toml").read_text(encoding="utf-8").replace("cpu_features = []", 'cpu_features = ["avx512", "bmi2"]').replace("min_cpus = 0", "min_cpus = 4").replace("min_memory_mb = 0", "min_memory_mb = 4096"), encoding="utf-8")
    res = _run(check_host_prereq, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_OK and res.host['cgroup_version'] == 'v2' and res.host['prereqs']['satisfied'] is True


def test_host_prereq_insufficient_is_unknown(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    facts = {"docker": True, "cgroup_version": "v1", "cpu_features": ["avx2"], "container_cpus": 2, "container_memory_mb": 1024,
             "docker_arch": "x86_64", "host_cpus": 2, "host_memory_mb": 1024, "probe_notes": []}
    monkeypatch.setattr(check_host_prereq, "host_facts", lambda: facts)
    toml = (work_task / "task.toml").read_text(encoding="utf-8").replace("cpu_features = []", 'cpu_features = ["avx512_vbmi"]').replace("min_cpus = 0", "min_cpus = 4")
    assert 'cgroup_version = "v2"' in toml  # 模板已声明 cgroup v2，而 facts 为 v1
    (work_task / "task.toml").write_text(toml, encoding="utf-8")
    res = _run(check_host_prereq, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_UNKNOWN
    assert {"cpu_features", "min_cpus", "cgroup_version"} <= _names(res, "unknown")
    assert res.skip_reason and "SKIP" in res.skip_reason
    assert res.host["prereqs"]["satisfied"] is False and "avx512_vbmi" in res.host["prereqs"]["skip_reason"]


def test_host_prereq_real_probe_shape(work_task: Path, ctx_for) -> None:
    res = _run(check_host_prereq, work_task, ctx_for(work_task))
    assert res.host is not None and "cgroup_version" in res.host
    assert res.exit_code in (EXIT_OK, EXIT_UNKNOWN)


# ---------------------------------------------------------------- check_package_ready


def test_package_ready_pass_with_real_shipment_schema(tmp_path: Path, ctx_for) -> None:
    batch = fixtures.make_package_batch(tmp_path, batch_name="ok")
    res = _run(check_package_ready, batch, batch=batch, ctx_for=ctx_for)
    assert res.exit_code == EXIT_OK, res.to_dict()


def test_package_ready_unknown_when_schema_missing(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("gates.common.SCHEMA_DIR", _schema_dir_without(tmp_path))
    batch = fixtures.make_package_batch(tmp_path)
    res = _run(check_package_ready, batch, batch=batch, ctx_for=ctx_for)
    assert res.exit_code == EXIT_UNKNOWN and "manifest_schema" in _names(res, "unknown")


@pytest.mark.parametrize("defect,expected", [
    ("overwritten_manifest", "manifest_tasks_list"),
    ("missing_gt", "gt_dirs_exist"),
    ("factory_inside", "no_factory_in_package"),
    ("missing_docs", "package_docs"),
])
def test_package_ready_defects_detected_at_batch_level(tmp_path: Path, ctx_for, defect: str, expected: str) -> None:
    batch = fixtures.make_package_batch(tmp_path, batch_name=f"b-{defect}", defect=defect)
    res = _run(check_package_ready, batch, batch=batch, ctx_for=ctx_for)
    assert res.exit_code == EXIT_FAIL and expected in _names(res, "fail"), res.to_dict()


@pytest.mark.parametrize("defect,gate,check", [
    ("no_solve", "check_generated", "file:solution/solve.sh"),
    ("no_main", "check_env_ready", "compose_main_service"),
])
def test_package_ready_task_level_defects_are_left_to_task_gates(tmp_path: Path, ctx_for, defect: str, gate: str, check: str) -> None:
    import importlib

    batch = fixtures.make_package_batch(tmp_path, batch_name=f"b-{defect}", defect=defect)
    res = _run(check_package_ready, batch, batch=batch, ctx_for=ctx_for)
    assert res.exit_code == EXIT_OK, res.to_dict()  # 题内缺陷由题级门禁检出
    task = next((batch / "tasks").iterdir())
    mod = importlib.import_module(f"gates.{gate}")
    task_res = mod.run(task, ctx_for(task))
    assert task_res.exit_code == EXIT_FAIL and check in _names(task_res, "fail")


def test_package_ready_single_task_not_applicable(legacy_batch: Path, ctx_for) -> None:
    task = next((legacy_batch / "tasks").iterdir())
    res = _run(check_package_ready, task, ctx_for(task))
    assert res.applicable is False


def test_package_ready_new_contract_requires_evidence_and_fixed(tmp_path: Path, ctx_for) -> None:
    batch = fixtures.make_package_batch(tmp_path, batch_name="newc", task_ids=["cf-89-quill--base--s20260101"], new_contract=True)
    res = _run(check_package_ready, batch, batch=batch, ctx_for=ctx_for)
    assert res.exit_code == EXIT_FAIL and "new_contract_requirements" in _names(res, "fail")
