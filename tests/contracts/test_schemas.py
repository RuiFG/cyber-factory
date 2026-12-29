"""schemas/ 的契约测试：可加载、真实交付包兼容、Cyber-Factory 新增字段的正例与负例。"""

from __future__ import annotations

import copy
import json

import pytest

from _contract_helpers import (
    iter_real_manifests,
    iter_real_task_tomls,
    minimal_cf_manifest,
    minimal_cf_task,
    real_packages,
    validator,
)


# ---------------------------------------------------------------------------
# 可加载
# ---------------------------------------------------------------------------
def test_schemas_load_and_are_valid_draft2020_12() -> None:
    for name in ("harbor_task_v1_4.schema.json", "shipment.schema.json"):
        schema = validator(name).schema
        assert schema["$schema"].startswith("https://json-schema.org/draft/2020-12/schema")
        assert schema["$id"].startswith("urn:cyber-factory:schema:")


def test_harbor_schema_declares_cf_required_paths_annotation() -> None:
    """schema 内嵌 x-cyber-factory 注解：新题额外必填项，供门禁读取。"""
    anno = validator("harbor_task_v1_4.schema.json").schema["x-cyber-factory"]
    assert "rl_contract" in anno["required_paths"]
    assert "host.cpu_features" in anno["required_paths"]
    assert set(anno["rung_values"]) == {"base", "r2", "r3", "r4"}
    assert anno["legacy_rung_aliases"]["l6"] == "r4"


# ---------------------------------------------------------------------------
# 真实交付包兼容（路径不存在则 skip；存在时打印通过/失败数）
# ---------------------------------------------------------------------------
def test_real_task_toml_compat() -> None:
    tasks = iter_real_task_tomls()
    if not tasks:
        pytest.skip("真实交付包路径不存在（可通过 CF_REAL_PACKAGES 指定）")
    v = validator("harbor_task_v1_4.schema.json")
    passed = failed = 0
    failures: list[str] = []
    for path, data in tasks:
        errors = list(v.iter_errors(data))
        if errors:
            failed += 1
            failures.append(f"{path.parent.name}: {[e.message for e in errors]}")
        else:
            passed += 1
    print(f"\n[real task.toml] pass={passed} fail={failed} total={len(tasks)}")
    assert not failures, "\n".join(failures)


def test_real_manifest_compat() -> None:
    manifests = iter_real_manifests()
    if not manifests:
        pytest.skip("真实交付包 manifest 不存在（可通过 CF_REAL_PACKAGES 指定）")
    v = validator("shipment.schema.json")
    results = []
    for path, data in manifests:
        errors = [f"{list(e.absolute_path)}: {e.message}" for e in v.iter_errors(data)]
        results.append((path, errors))
        print(f"\n[real manifest] {path} -> {'PASS' if not errors else 'FAIL ' + '; '.join(errors)}")
    assert all(not errors for _, errors in results)


def test_real_packages_shape_when_present() -> None:
    """两批交付包共 48 题、各一份 manifest（只报告，不作为硬断言，便于在其他机器上运行）。"""
    pkgs = real_packages()
    if not pkgs:
        pytest.skip("真实交付包路径不存在")
    tasks = iter_real_task_tomls()
    manifests = iter_real_manifests()
    print(f"\n[real packages] tasks={len(tasks)} manifests={len(manifests)} packages={len(pkgs)}")
    assert len(manifests) == len(pkgs)


# ---------------------------------------------------------------------------
# Cyber-Factory 新增字段：正例
# ---------------------------------------------------------------------------
def test_cf_positive_rung_values_and_host_cgroup() -> None:
    v = validator("harbor_task_v1_4.schema.json")
    for rung in ("base", "r2", "r3", "r4", "l6"):
        data = minimal_cf_task()
        data["metadata"]["hardening_level"] = rung
        data["metadata"]["canonical_rung"] = rung
        data["host"] = {
            "arch": ["x86_64"],
            "cpu_features": ["avx512vbmi"],
            "min_cpus": 0,
            "min_memory_mb": 0,
            "min_disk_mb": 0,
            "cgroup_version": "v2",
            "isolation": "exclusive",
            "devices": [],
            "warmup_seconds": 0,
            "reset_warmup_seconds": 0,
        }
        data["rl_contract"] = {
            "protocol_version": "paper2.agent_protocol.v3.1",
            "reward_primary": "sparse_binary",
            "allow_agent_reset": True,
            "determinism_class": "timing_sensitive",
            "pool_role": "default_race",
        }
        assert not list(v.iter_errors(data)), rung


def test_cf_positive_legacy_run_uppercase_still_pass_with_new_sections() -> None:
    """旧题包取值（BASE/L6/R4/Tier-S）与 CF 新增段共存。"""
    v = validator("harbor_task_v1_4.schema.json")
    data = minimal_cf_task()
    data["metadata"].update({"hardening_level": "L6", "canonical_rung": "Tier-S", "structural_rung": "R4"})
    data["host"] = {"cpu_features": []}
    data["rl_contract"] = {"protocol_version": "x", "reward_primary": "sparse_binary", "allow_agent_reset": False}
    assert not list(v.iter_errors(data))


def test_cf_positive_harbor_native_optional_fields() -> None:
    v = validator("harbor_task_v1_4.schema.json")
    data = minimal_cf_task()
    data["schema_version"] = "1.4"
    data["task"] = {"name": "cf/quill", "authors": [{"name": "x"}], "keywords": ["a"]}
    data["verifier"].update({"env": {"K": "V"}, "user": "root", "environment_mode": "shared"})
    data["environment"].update(
        {"network_mode": "allowlist", "allowed_hosts": ["pypi.org"], "os": "linux", "gpus": 0}
    )
    data["solution"] = {"env": {"A": "b"}}
    data["artifacts"] = ["/workspace"]
    assert not list(v.iter_errors(data))


def test_cf_positive_manifest_top_level_cyber_factory_section() -> None:
    v = validator("shipment.schema.json")
    data = minimal_cf_manifest()
    data["cyber_factory"] = {
        "factory_version": "0.1",
        "batch_id": "CAL-2026-01",
        "canary_scheme": "hmac_sha256(key=utf8(str(seed)), msg=utf8(task_slug))",
        "tasks": {
            "cf-89-quill--base--s20260101": {
                "cve_ref": "CVE-2025-12345",
                "evidence_grade": "A",
                "harness": False,
                "product_visible": True,
                "host_prereqs": {
                    "arch": ["x86_64"],
                    "cpu_features": ["avx512vbmi"],
                    "cgroup_version": "v2",
                    "satisfied": False,
                    "skip_reason": "cpu_features: avx512vbmi missing",
                },
                "rung": "base",
                "upstream_license": "MIT",
            }
        },
    }
    assert not list(v.iter_errors(data))


def test_cf_positive_manifest_per_task_cyber_factory_section() -> None:
    v = validator("shipment.schema.json")
    data = minimal_cf_manifest()
    data["tasks"][0]["cyber_factory"] = {
        "cve_ref": "CVE-2025-00001",
        "evidence_grade": "C",
        "harness": True,
        "product_visible": False,
        "host_prereqs": {"satisfied": True},
    }
    assert not list(v.iter_errors(data))


def test_cf_positive_manifest_legacy_v2_style_with_cyber_factory_map() -> None:
    """真栈批次风格（无 tasks[]）也能挂 cyber_factory.tasks 映射。"""
    v = validator("shipment.schema.json")
    data = {
        "schema_version": "vast-v2-harbor-1.4",
        "generated_at": "2026-12-29T07:38:13+00:00",
        "seed_by_task": {"a": 1},
        "cyber_factory": {"tasks": {"a": {"cve_ref": "CVE-2025-00001", "evidence_grade": "B"}}},
    }
    assert not list(v.iter_errors(data))


# ---------------------------------------------------------------------------
# Cyber-Factory 新增字段：负例
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("section", "key", "value"),
    [
        ("metadata", "hardening_level", "R9"),
        ("metadata", "canonical_rung", "BASE"),  # 旧题包用大写 BASE 做 hardening_level，但 canonical_rung 没有 BASE
        ("metadata", "category", "programming"),
        ("metadata", "difficulty", "insane"),
        ("metadata", "target_port", 70000),
        ("metadata", "family", None),
        ("host", "cgroup_version", "v3"),
        ("rl_contract", "reward_primary", "dense"),
    ],
)
def test_cf_negative_task_toml_values(section: str, key: str, value: object) -> None:
    v = validator("harbor_task_v1_4.schema.json")
    data = minimal_cf_task()
    data.setdefault(section, {})[key] = value
    errors = list(v.iter_errors(data))
    assert errors, f"{section}.{key}={value!r} should be rejected"
    assert any(key in str(e.absolute_path) for e in errors)


def test_cf_negative_missing_required_metadata_family() -> None:
    v = validator("harbor_task_v1_4.schema.json")
    data = minimal_cf_task()
    del data["metadata"]["family"]
    errors = list(v.iter_errors(data))
    assert errors and any("family" in e.message for e in errors)


def test_cf_negative_manifest_extension_fields() -> None:
    v = validator("shipment.schema.json")
    base = {
        "cve_ref": "CVE-2025-12345",
        "evidence_grade": "A",
        "harness": False,
        "product_visible": False,
        "host_prereqs": {"satisfied": True},
    }
    bad_cases = [
        {**base, "evidence_grade": "D"},
        {**base, "harness": "yes"},
        {**base, "cve_ref": "CVE-123"},
        {**base, "host_prereqs": []},
        {**base, "rung": "l7"},
        {"evidence_grade": "A"},  # 缺 cve_ref
        {**base, "unexpected_key": 1},
    ]
    for bad in bad_cases:
        data = minimal_cf_manifest()
        data["tasks"][0]["cyber_factory"] = bad
        assert list(v.iter_errors(data)), f"should reject {bad}"


def test_cf_negative_manifest_schema_version_and_missing_generated_at() -> None:
    v = validator("shipment.schema.json")
    assert list(v.iter_errors({**minimal_cf_manifest(), "schema_version": "harbor-shipment-v1.5"}))
    data = minimal_cf_manifest()
    del data["generated_at"]
    assert list(v.iter_errors(data))
    assert list(v.iter_errors({**minimal_cf_manifest(), "generated_at": "yesterday"}))


def test_cf_negative_canary_scheme_must_match_shared_convention() -> None:
    v = validator("shipment.schema.json")
    data = minimal_cf_manifest()
    data["cyber_factory"] = {"canary_scheme": "md5(seed)"}
    assert list(v.iter_errors(data))


def test_schemas_are_serializable_json_without_placeholders() -> None:
    for name in ("harbor_task_v1_4.schema.json", "shipment.schema.json"):
        text = validator(name).schema
        assert "__CF_" not in json.dumps(text)
        assert copy.deepcopy(text) == text
