"""tests/templates 公共 fixture：注册 docker 标记，Docker 守护进程不可用时自动 skip（与 tests/gates/conftest.py 一致）。"""

from __future__ import annotations

import subprocess

import pytest


def _docker_available() -> bool:
    try:
        res = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return res.returncode == 0 and bool(res.stdout.strip())


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "docker: 需要 Docker 守护进程；不可用时 skip")
    config.addinivalue_line("markers", "slow: 较慢的用例")


@pytest.fixture(scope="session")
def docker_ok() -> bool:
    return _docker_available()


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    if item.get_closest_marker("docker") is not None and not _docker_available():
        pytest.skip("Docker 守护进程不可用")
