"""common.py 的单元测试：LeakTokens、题面 lint、TaskContext、validate_schema 缺失处理。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import fixtures
from gates.common import (
    LeakTokens,
    SchemaMissing,
    TaskContext,
    lint_instruction,
    parse_task_id,
    validate_schema,
)


def test_leak_tokens_detect_each_category() -> None:
    tk = LeakTokens()
    tk.cve_ids.add("CVE-2025-12345")
    tk.add_product("QuillLedger OSS")
    tk.add_version("3.4.1")
    tk.add_secret("deadbeefdeadbeef")
    tk.add_literal(tk.vuln_params, ["debug_sort"])
    text = "see CVE-2025-12345 for QuillLedger oss 3.4.1, param debug_sort, value deadbeefdeadbeef\nhttps://nvd.nist.gov/vuln/detail\nE:\\wanzhen\\x\nsee docs/design/x.md"
    cats = {h.category for h in tk.hits(text)}
    assert {"cve_id", "product_name", "version", "secret_value", "vuln_param", "poc_domain", "build_path", "out_of_package_path"} <= cats
    assert tk.hits("clean text with numbers 3.4 only") == []


def test_leak_tokens_ignore_short_and_numeric() -> None:
    tk = LeakTokens()
    tk.add_version("12")
    tk.add_version("1")
    tk.add_product("ab")
    assert tk.versions == set() and tk.product_names == set()


def test_leak_tokens_build_path_variants() -> None:
    tk = LeakTokens()
    assert tk.hits('"submission_file": "E:\\\\wanzhen\\\\scantist\\\\x"')
    assert tk.hits("path = r'C:\\Users\\bob\\x'")
    assert tk.hits("cd /home/alice/proj")
    assert tk.hits("/Users/bob/x")
    assert not tk.hits("relative/path/x.py")


def test_lint_instruction_pass() -> None:
    checks = lint_instruction(fixtures.render("instruction.md", fixtures.template_values()), require_reset=True)
    assert [c.name for c in checks] == ["entry_url", "health_check", "credentials", "objective", "reset"]
    assert all(c.ok for c in checks)


def test_lint_instruction_legacy_missing_pieces() -> None:
    checks = {c.name: c for c in lint_instruction(fixtures.LEGACY_INSTRUCTION_MD, require_reset=True)}
    assert checks["entry_url"].ok and checks["objective"].ok
    assert not checks["health_check"].ok
    assert not checks["credentials"].ok
    assert not checks["reset"].ok


@pytest.mark.parametrize("slug", ["cf-89-quill--base--s20260101", "cf-89-quill--r3--s7"])
def test_parse_task_id(slug: str) -> None:
    parsed = parse_task_id(slug)
    assert parsed and parsed["slug"] == "cf-89-quill" and parsed["seed"].isdigit()


def test_parse_task_id_legacy_returns_none() -> None:
    assert parse_task_id("cfb-01-ord-l6--pre_region_header--s1703") is None


def test_task_context_work_mode(tmp_path: Path) -> None:
    task = fixtures.make_work_task(tmp_path)
    ctx = TaskContext.build(task)
    assert ctx.mode == "work" and ctx.contract == "new"
    assert ctx.task_id == fixtures.TASK_ID
    assert ctx.gates_dir == task / ".factory" / "gates"
    assert ctx.target_port() == 8080 and ctx.health_path() == "/healthz" and ctx.reset_path() == "/reset"
    assert ctx.canary_values() == [fixtures.CANARY]
    tokens = ctx.tokens()
    assert "QuillLedger OSS" in tokens.product_names and fixtures.CANARY in tokens.secret_values
    assert "CVE-2025-12345" in tokens.cve_ids


def test_task_context_package_mode_defaults_to_logs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    batch = fixtures.make_package_batch(tmp_path)
    task = next((batch / "tasks").iterdir())
    monkeypatch.chdir(tmp_path)
    ctx = TaskContext.build(task)
    assert ctx.mode == "package" and ctx.contract == "legacy"
    assert ctx.gates_dir == tmp_path / "logs" / batch.name / task.name / "gates"
    assert ctx.design() is None
    assert fixtures.CANARY in ctx.canary_values()


def test_task_context_new_contract_package(tmp_path: Path) -> None:
    batch = fixtures.make_package_batch(tmp_path, batch_name="b", new_contract=True)
    task = next((batch / "tasks").iterdir())
    ctx = TaskContext.build(task, batch_dir=batch, gates_dir=tmp_path / "g")
    assert ctx.contract == "new"
    assert ctx.manifest_entry()["cyber_factory"]["evidence_grade"] == "B"
    assert ctx.evidence_grade() == "B"


def test_task_context_evidence_grade_and_profiles(work_task: Path, ctx_for) -> None:
    ctx = ctx_for(work_task)
    assert ctx.evidence_grade() == "B"
    assert ctx.compose_profiles(base="vuln") == ["vuln"]
    assert ctx.compose_profiles(base="fixed") == ["fixed"]
    gt = work_task / "tests" / "ground_truth.json"
    gt.write_text(gt.read_text(encoding="utf-8").replace('"grade": "B"', '"grade": "A"'), encoding="utf-8")
    ctx2 = ctx_for(work_task)
    assert ctx2.compose_profiles(base="vuln") == ["vuln", "vault"]
    design = work_task / ".factory" / "design" / "design.json"
    d = json.loads(design.read_text(encoding="utf-8"))
    d["entry"]["target_host"] = "edge"  # R3：design.json 的 entry.target_host 优先于 task.toml
    design.write_text(json.dumps(d), encoding="utf-8")
    ctx3 = ctx_for(work_task)
    assert ctx3.compose_profiles(base="fixed") == ["fixed", "vault", "edge"]


def test_profile_args() -> None:
    from gates.common import _profile_args

    assert _profile_args(None) == [] and _profile_args("fixed") == ["--profile", "fixed"]
    assert _profile_args(["vuln", "vault"]) == ["--profile", "vuln", "--profile", "vault"]


def test_validate_schema_missing_file_is_unknown() -> None:
    with pytest.raises(SchemaMissing):
        validate_schema({}, "does_not_exist")
