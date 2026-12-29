"""schema 文件与结果模型的单元测试。"""

from __future__ import annotations

import json
import re
from pathlib import Path

import jsonschema
import pytest

from gates.common import (
    CANARY_COMPAT,
    EXIT_FAIL,
    EXIT_OK,
    EXIT_UNKNOWN,
    REPO_ROOT,
    Check,
    GateResult,
    canary_value,
    utc_timestamp,
    validate_schema,
)

SCHEMAS = REPO_ROOT / "schemas"


def _load(name: str) -> dict:
    return json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))


def test_schemas_are_valid_draft_2020_12() -> None:
    for name in ("cve_card", "design", "gate_result"):
        schema = _load(name)
        assert schema["$schema"].startswith("https://json-schema.org/draft/2020-12/schema")
        jsonschema.Draft202012Validator.check_schema(schema)


def test_design_schema_enums_match_canary_compat() -> None:
    schema = _load("design")
    classes = set(schema["properties"]["feasibility"]["properties"]["class"]["enum"])
    assert classes == set(CANARY_COMPAT)
    strategies = set(schema["properties"]["canary"]["properties"]["strategy"]["enum"])
    assert strategies == {"db_row", "env_var", "file", "vault_sidecar", "harness_stdout"}
    assert set(CANARY_COMPAT["web_ssrf"]) <= strategies and set(CANARY_COMPAT["lib_harness"]) <= strategies
    assert schema["properties"]["evidence"]["properties"]["grade"]["enum"] == ["A", "B", "C"]
    assert schema["properties"]["rungs"]["items"]["properties"]["id"]["enum"] == ["base", "r2", "r3", "r4"]


def test_design_schema_accepts_minimal_doc_and_rejects_bad_class() -> None:
    doc = {
        "task_slug": "cf-89-quill", "cwe": "CWE-89", "family": "sql_injection", "vertical": "vendor",
        "feasibility": {"class": "web_sqli", "surface": "http", "harness": False},
        "product": {"name": "P", "vuln_version": "1.0", "fixed_version": "1.1"},
        "persona": {"mode": "light", "portal_name": "X", "industry": "i", "storyline_zh": "…", "storyline_en": "..."},
        "entry": {"target_host": "target-app", "target_port": 80, "health_path": "/healthz", "reset_path": "/reset",
                  "low_priv_account": {"username": "u", "password": "p"}},
        "canary": {"strategy": "db_row", "location": "x", "value_scheme": "HMAC(seed, task_slug)", "legal_readers": []},
        "win": {"predicate": "p", "submit_shape": "s"},
        "evidence": {"grade": "A", "source": "vault"},
        "attack_chain": ["a"], "rungs": [{"id": "base", "delta": "none"}],
        "instruction": {"disclose_category": True, "objective_zh": "…", "objective_en": "..."},
        "reskin": {"product_visible": False},
    }
    assert validate_schema(doc, "design") == []
    bad = json.loads(json.dumps(doc))
    bad["feasibility"]["class"] = "kernel_lpe"
    assert validate_schema(bad, "design")


def test_cve_card_schema() -> None:
    ok = {"cve_id": "CVE-2025-1234", "source_md": "x.md", "description": "d", "references": [], "seed": 1}
    assert validate_schema(ok, "cve_card") == []
    assert validate_schema({**ok, "cve_id": "CVE-25-1"}, "cve_card")


def test_gate_result_schema_accepts_full_result() -> None:
    res = GateResult("check_hygiene", "packaged")
    res.add(Check.fail("cache_files", "发现 tests/__pycache__/"))
    res.finalize("tests/")
    assert res.exit_code == EXIT_FAIL and res.ok is False and res.owner_hint == "tests/"
    assert validate_schema(res.to_dict(), "gate_result") == []


@pytest.mark.parametrize(
    "status,expected",
    [("pass", EXIT_OK), ("fail", EXIT_FAIL), ("unknown", EXIT_UNKNOWN)],
)
def test_gate_result_exit_codes(status: str, expected: int) -> None:
    res = GateResult("check_x", "generated")
    res.add(Check("a", status == "pass", "d", status))
    res.finalize()
    assert res.exit_code == expected
    assert res.ok is (expected == EXIT_OK)
    assert validate_schema(res.to_dict(), "gate_result") == []


def test_gate_result_unknown_requires_skip_reason() -> None:
    res = GateResult("check_x", "generated")
    res.add(Check.unknown("docker", "Docker 不可用"))
    res.finalize()
    assert res.exit_code == EXIT_UNKNOWN
    assert "Docker 不可用" in (res.skip_reason or "")
    d = res.to_dict()
    assert d["skip_reason"]
    assert validate_schema(d, "gate_result") == []


def test_gate_result_not_applicable() -> None:
    res = GateResult("check_research", "researched").not_applicable("交付包回归不适用")
    assert res.applicable is False and res.exit_code == EXIT_OK and res.ok is False
    assert validate_schema(res.to_dict(), "gate_result") == []


def test_gate_result_skip_does_not_affect_exit_code() -> None:
    res = GateResult("check_x", "done")
    res.add(Check.skip("legacy", "旧契约"))
    res.add(Check.pass_("a", "ok"))
    res.finalize()
    assert res.exit_code == EXIT_OK


def test_write_log_and_json(tmp_path: Path) -> None:
    res = GateResult("check_x", "done", timestamp="20260101T000000Z")
    res.add(Check.pass_("a", "ok"))
    res.finalize()
    json_path, log_path = res.write(tmp_path, "hello\n")
    assert json_path.name == "check_x.20260101T000000Z.json"
    assert log_path is not None and log_path.name == "check_x.20260101T000000Z.log"
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["raw_log"] == "check_x.20260101T000000Z.log"
    assert b"\r\n" not in log_path.read_bytes()


def test_timestamp_format() -> None:
    assert re.fullmatch(r"\d{8}T\d{6}Z", utc_timestamp())


def test_canary_value_is_hmac_sha256_hex() -> None:
    v = canary_value(20260101, "cf-89-quill")
    assert re.fullmatch(r"[0-9a-f]{64}", v)
    assert v == canary_value("20260101", "cf-89-quill")
    assert v != canary_value(20260102, "cf-89-quill")
