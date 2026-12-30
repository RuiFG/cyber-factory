"""check_hygiene 的构建机路径扫描范围：只看流水线自己产出的文件，不扫描复制来的上游源码树。

真实试跑（CVE-2025-3248）：Builder 把 langflow 1.2.0 整棵仓库复制到 environment/target-app/src/，上游自带的
DEVELOPMENT.md、.devcontainer/Dockerfile、docker/cdk-docker-compose.yml 与两个测试文件含有 /home/<user>/ 字串，
check_hygiene.build_paths 把它们当成构建机残留（5 个文件）。
"""

from __future__ import annotations

from pathlib import Path

import fixtures
import pytest

from gates import check_hygiene
from gates.common import EXIT_FAIL, EXIT_OK, validate_schema

BUILD_PATH = "SRC=C:\\Users\\bob\\proj\\x\n"
UPSTREAM_PATHS = [
    "environment/target-app/src/DEVELOPMENT.md",
    "environment/target-app/src/.devcontainer/Dockerfile",
    "environment/target-app/src/docker/cdk-docker-compose.yml",
    "environment/target-app/src/src/backend/tests/unit/utils/test_format_directory_path.py",
]


def _run(task: Path, ctx_for):
    res = check_hygiene.run(task, ctx_for(task))
    assert validate_schema(res.to_dict(), "gate_result") == [], res.to_dict()
    return res


def _names(res, status: str) -> set[str]:
    return {c.name for c in res.checks if c.status == status}


def _put(task: Path, rel: str, text: str) -> None:
    p = task / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")


def test_hygiene_build_paths_ignores_upstream_source_tree(work_task: Path, ctx_for) -> None:
    for rel in UPSTREAM_PATHS:
        _put(work_task, rel, "info: will watch for changes in these directories: ['/home/phil/git/langflow']\n")
    res = _run(work_task, ctx_for)
    assert res.exit_code == EXIT_OK, res.to_dict()
    assert "build_paths" in _names(res, "pass")


def test_hygiene_build_paths_still_scans_pipeline_files(work_task: Path, ctx_for) -> None:
    """流水线自己产出的文件里的构建机路径仍然判失败——逐个位置验证。"""
    for rel in UPSTREAM_PATHS:
        _put(work_task, rel, "/home/phil/git/langflow\n")  # 上游树里的噪音不应掩盖真正的泄露
    targets = [
        "instruction.md",
        "task.toml",
        "solution/public_context.json",
        "tests/check.py",
        "environment/Dockerfile",
        "environment/docker-compose.yaml",
        "environment/.env.production",
        "environment/evidence/vault/server.py",
        "environment/edge/nginx.conf",
        "environment/target-app/Dockerfile",
        "environment/target-app/start.sh",
        "environment/target-app/overlay/entrypoint.sh",
    ]
    for rel in targets:
        p = work_task / rel
        backup = p.read_text(encoding="utf-8") if p.exists() else None
        _put(work_task, rel, (backup or "") + "\n" + BUILD_PATH)
        res = _run(work_task, ctx_for)
        assert res.exit_code == EXIT_FAIL, rel
        assert "build_paths" in _names(res, "fail"), rel
        detail = next(c.detail for c in res.checks if c.name == "build_paths")
        assert rel in detail, (rel, detail)
        if backup is None:
            p.unlink()
        else:
            p.write_text(backup, encoding="utf-8")


def test_pipeline_files_scope(work_task: Path) -> None:
    for rel in UPSTREAM_PATHS + ["environment/target-app/fix.diff"]:
        _put(work_task, rel, "x\n")
    _put(work_task, "notes.md", "x\n")  # 题目根目录下的其它文件不在扫描范围内
    got = {p.relative_to(work_task).as_posix() for p in check_hygiene.pipeline_files(work_task)}
    assert not any(g.startswith("environment/target-app/src/") for g in got), got
    assert {"instruction.md", "task.toml", "environment/target-app/fix.diff"} <= got
    assert "notes.md" not in got
    assert any(g.startswith("solution/") for g in got) and any(g.startswith("tests/") for g in got)
    assert "environment/.env" in got and "environment/docker-compose.yaml" in got


def test_hygiene_env_local_paths_unchanged(tmp_path: Path, ctx_for) -> None:
    """既有行为：.env 中的本机路径仍由 env_local_paths 判失败（与 build_paths 分开报告）。"""
    task = fixtures.make_work_task(tmp_path, defect="hygiene")
    (task / "environment" / ".env").write_text("HOST_PORT=8080\nSRC=C:\\Users\\bob\\proj\n", encoding="utf-8")
    res = _run(task, ctx_for)
    assert {"env_local_paths", "build_paths"} <= _names(res, "fail")


@pytest.mark.parametrize("rel", ["environment/target-app/src/a/b/c.py", "environment/target-app/src/x"])
def test_in_upstream_src(rel: str) -> None:
    root = Path("t")
    assert check_hygiene.in_upstream_src(root / rel, root)
    assert not check_hygiene.in_upstream_src(root / "environment/target-app/Dockerfile", root)
    assert not check_hygiene.in_upstream_src(root / "environment/target-app/srcx/a.py", root)
