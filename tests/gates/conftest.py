"""tests/gates 公共 fixture。

- 把仓库根目录加入 sys.path，使 `import gates` 在 `pytest` 与 `python -m pytest` 下都可用；
- 注册 ``docker`` 标记：Docker 守护进程不可用时自动 skip；
- ``docker_image``：确保测试镜像 python:3.11-slim 可用（本地没有则尝试拉取，失败则 skip）；
- 新契约 fixture 直接渲染 contracts 工作包的 templates/harbor_task 与 templates/noop.sh。
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterator

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from gates import common  # noqa: E402
from gates.common import TaskContext, docker_available  # noqa: E402

import fixtures  # noqa: E402


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "docker: 需要 Docker 守护进程；不可用时 skip")
    config.addinivalue_line("markers", "slow: 较慢的用例")


@pytest.fixture(scope="session")
def docker_ok() -> bool:
    return docker_available(refresh=True)


@pytest.fixture(scope="session")
def docker_image(docker_ok: bool) -> str:
    """测试用的基础镜像；本地没有则拉取一次，失败则 skip。"""
    image = "python:3.11-slim"
    res = common.run_cmd([common.DOCKER_BIN, "image", "inspect", image, "--format", "{{.Id}}"], timeout=30)
    if not res.ok:
        pull = common.run_cmd([common.DOCKER_BIN, "pull", image], timeout=300)
        if not pull.ok:
            pytest.skip(f"无法获取测试镜像 {image}：{pull.stderr[-200:]}")
    return image


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    if item.get_closest_marker("docker") is not None:
        if not docker_available(refresh=True):
            pytest.skip("Docker 守护进程不可用")


@pytest.fixture
def templates_dir() -> Path:
    """contracts 工作包的 templates/（noop.sh）。"""
    return fixtures.templates_dir()


@pytest.fixture
def config(templates_dir: Path) -> dict[str, Any]:
    return {
        "gates": {"oracle_repeat": 2, "noop_timeout_sec": 60, "templates_dir": str(templates_dir), "health_timeout_sec": 90},
        "docker": {"compose_project_prefix": "cft-", "build_timeout_sec": 300},
        "orchestrator": {"allow_evidence_grade_c": False},
    }


@pytest.fixture
def work_task(tmp_path: Path, config: dict[str, Any]) -> Path:
    return fixtures.make_work_task(tmp_path)


@pytest.fixture
def work_ctx(work_task: Path, config: dict[str, Any]) -> TaskContext:
    return TaskContext.build(work_task, config=config, gates_dir=tmp_path_of(work_task) / "gates-out")


def tmp_path_of(task_dir: Path) -> Path:
    return task_dir.parent


@pytest.fixture
def ctx_for(config: dict[str, Any]) -> Any:
    """工厂：ctx_for(task_dir) → TaskContext（结果写入临时目录，不污染题目目录）。"""

    def _make(task_dir: Path, **kw: Any) -> TaskContext:
        return TaskContext.build(task_dir, config=config, gates_dir=task_dir.parent / "gates-out" / task_dir.name, **kw)

    return _make


@pytest.fixture
def legacy_batch(tmp_path: Path) -> Path:
    return fixtures.make_package_batch(tmp_path)


@pytest.fixture
def new_batch(tmp_path: Path) -> Path:
    return fixtures.make_package_batch(tmp_path, batch_name="batch-new", task_ids=[fixtures.TASK_ID], new_contract=True)


@pytest.fixture(autouse=True)
def _reset_docker_cache() -> Iterator[None]:
    common._docker_cache.clear()
    yield
    common._docker_cache.clear()


@pytest.fixture
def no_docker(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(common, "docker_available", lambda refresh=False: False)
    monkeypatch.setattr("gates.runtime.docker_available", lambda refresh=False: False)
    for name in ("check_env_ready", "check_exploit_ready", "check_fixed_negative", "check_no_bypass", "check_rung_delta",
                 "check_instruction_solvable", "check_zero_leak", "check_evidence_live"):
        mod = __import__(f"gates.{name}", fromlist=["docker_available"])
        if hasattr(mod, "docker_available"):
            monkeypatch.setattr(mod, "docker_available", lambda refresh=False: False)
