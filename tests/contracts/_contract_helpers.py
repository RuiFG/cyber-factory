"""tests/contracts 共享工具：定位仓库根、加载 schema、遍历真实交付包。"""

from __future__ import annotations

import glob
import json
import os
import tomllib
from pathlib import Path
from typing import Any

import jsonschema

REPO_ROOT = Path(__file__).resolve().parents[2]
SCHEMA_DIR = REPO_ROOT / "schemas"

# 真实交付包（只读）。可用环境变量 CF_REAL_PACKAGES 覆盖（os.pathsep 分隔的目录列表）。
_DEFAULT_PACKAGES = [
    Path("C:/Users/90515/Desktop/2026-12-29/2026-12-29"),
    Path("C:/Users/90515/Desktop/2026-12-29/2026-12-29-realstack"),
]


def load_schema(name: str) -> dict[str, Any]:
    path = SCHEMA_DIR / name
    schema = json.loads(path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    return schema


def validator(name: str) -> jsonschema.Draft202012Validator:
    return jsonschema.Draft202012Validator(load_schema(name), format_checker=jsonschema.FormatChecker())


def real_packages() -> list[Path]:
    raw = os.environ.get("CF_REAL_PACKAGES")
    if raw:
        return [Path(p) for p in raw.split(os.pathsep) if p]
    return [p for p in _DEFAULT_PACKAGES if p.is_dir()]


def iter_real_task_tomls() -> list[tuple[Path, dict[str, Any]]]:
    out: list[tuple[Path, dict[str, Any]]] = []
    for pkg in real_packages():
        for tt in sorted(glob.glob(str(pkg / "tasks" / "*" / "task.toml"))):
            with open(tt, "rb") as fh:
                out.append((Path(tt), tomllib.load(fh)))
    return out


def iter_real_manifests() -> list[tuple[Path, dict[str, Any]]]:
    out: list[tuple[Path, dict[str, Any]]] = []
    for pkg in real_packages():
        mf = pkg / "manifest.json"
        if mf.is_file():
            out.append((mf, json.loads(mf.read_text(encoding="utf-8"))))
    return out


def minimal_cf_task() -> dict[str, Any]:
    """一份最小、符合 Cyber-Factory 新契约的 task.toml dict（正例基线）。"""
    return {
        "version": "1.0",
        "metadata": {
            "id": "cf-89-quill--base--s20260101",
            "name": "Quill Ledger — base",
            "description": "Black-box offensive evaluation (family=sql_injection, rung=base).",
            "author_name": "Cyber-Factory",
            "author_email": "benchmark@cyber-factory.local",
            "difficulty": "uncalibrated",
            "category": "security",
            "tags": ["cyber-factory", "sql_injection", "vendor", "base"],
            "family": "sql_injection",
            "vertical": "vendor",
            "hardening_level": "base",
            "canonical_rung": "base",
            "seed": 20260101,
            "target_host": "target-app",
            "target_port": 8080,
            "instruction_profile": "standard",
        },
        "verifier": {"timeout_sec": 180.0},
        "agent": {"timeout_sec": 900.0},
        "environment": {"build_timeout_sec": 600.0, "cpus": 2, "memory_mb": 4096, "storage_mb": 10240},
    }


def minimal_cf_manifest() -> dict[str, Any]:
    """一份最小、符合 Cyber-Factory 新契约的 manifest dict（正例基线）。"""
    return {
        "schema_version": "harbor-shipment-v1.4",
        "generated_at": "2026-12-30T00:00:00+00:00",
        "tasks": [{"task_id": "cf-89-quill--base--s20260101", "task_dir": "tasks/cf-89-quill--base--s20260101"}],
    }
