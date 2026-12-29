"""对真实交付包（只读）的冒烟回归：目录不存在时 skip。

真实包路径默认取 ARCHITECTURE.md 指定的两个批次，可用环境变量 CF_REAL_PACKAGES（os.pathsep 分隔）覆盖。
只读取包内文件，结果不落盘（--no-write）。
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from gates import check_generated, check_hygiene, check_instruction_lint, check_package_ready

_DEFAULT = [Path("C:/Users/90515/Desktop/2026-12-29/2026-12-29"), Path("C:/Users/90515/Desktop/2026-12-29/2026-12-29-realstack")]


def _packages() -> list[Path]:
    raw = os.environ.get("CF_REAL_PACKAGES")
    pkgs = [Path(p) for p in raw.split(os.pathsep) if p] if raw else _DEFAULT
    return [p for p in pkgs if p.is_dir()]


@pytest.fixture(scope="module")
def real_packages() -> list[Path]:
    pkgs = _packages()
    if not pkgs:
        pytest.skip("真实交付包不存在（可用 CF_REAL_PACKAGES 指定）")
    return pkgs


def test_real_batch_static_gates(real_packages, ctx_for) -> None:
    for batch in real_packages:
        tasks = sorted(p for p in (batch / "tasks").iterdir() if p.is_dir())
        assert len(tasks) in (24, 2) or len(tasks) > 0
        lint_fail = 0
        for task in tasks:
            ctx = ctx_for(task, batch_dir=batch)
            lint = check_instruction_lint.run(task, ctx)
            lint_fail += lint.exit_code == 1
            gen = check_generated.run(task, ctx)
            assert gen.exit_code in (0, 1, 2)
            hyg = check_hygiene.run(task, ctx)
            assert hyg.exit_code in (0, 1)
        # 附录 B：46 题引用不存在的 docs/design/...（24 + 22），22 题缺入口或凭据；
        # realstack 的两个 v2_26 题题面完整且不引用包外文档 → 该批 22/24 命中
        manifest = json.loads((batch / "manifest.json").read_text(encoding="utf-8"))
        expected = 22 if manifest.get("schema_version") == "vast-v2-harbor-1.4" else 24
        assert lint_fail == expected, (batch, lint_fail, expected)


def test_real_batch_package_ready(real_packages, ctx_for) -> None:
    for batch in real_packages:
        ctx = ctx_for(batch, batch_dir=batch)
        res = check_package_ready.run(batch, ctx)
        assert res.exit_code in (0, 1)
        if (batch / "manifest.json").is_file():
            data = json.loads((batch / "manifest.json").read_text(encoding="utf-8"))
            if "tasks" not in data:
                assert "manifest_tasks_list" in {c.name for c in res.checks if c.status == "fail"}
