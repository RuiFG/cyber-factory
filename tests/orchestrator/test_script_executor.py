"""ScriptExecutor（编排器侧）：compose 命令行委托 gates、清理命令带 --profile "*" 与 -v、项目名与门禁同源。

compose 的启动 / profile 推导 / oracle 与 noop 原语归 gates 包所有（见 tests/gates/test_common.py 与 test_dynamic_gates.py）；
这里只验证编排器的清理路径确实复用了那套实现。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from gates.common import docker_project_name, teardown_command
from orchestrator.config import load_config
from orchestrator.script_executor import ScriptExecutor


class FakeRunner:
    """记录命令；``fail_on`` 中的命令前缀返回非零退出码。"""

    def __init__(self, fail_on: tuple[str, ...] = ()):
        self.commands: list[list[str]] = []
        self.fail_on = fail_on

    async def run(self, cmd: list[str], cwd: Path | None = None, timeout: float | None = None, env: dict[str, str] | None = None, label: str = "") -> dict[str, Any]:
        self.commands.append(cmd)
        ok = not any(" ".join(cmd).startswith(prefix) for prefix in self.fail_on)
        return {"success": ok, "returncode": 0 if ok else 1, "stdout": "", "stderr": "" if ok else "boom", "command": cmd}

def host_config(root: Path):
    """宿主形态的配置（docker.mode=host）：本文件验证宿主侧的清理命令；混合形态的清理见 test_dind.py。"""
    cfg = load_config(None, repo_root=root)
    cfg.data["docker"]["mode"] = "host"
    return cfg


def _task(tmp_path: Path, name: str = "cf-1--base--s1") -> Path:
    task = tmp_path / name
    (task / "environment").mkdir(parents=True)
    (task / "environment" / "docker-compose.yaml").write_text("services: {}\n", encoding="utf-8")
    return task


def test_project_name_is_shared_with_gates_and_sanitized(tmp_path: Path):
    cfg = host_config(tmp_path)
    ex = ScriptExecutor(cfg, runner=FakeRunner())
    assert ex.project_name("cf-1--base--s1") == "cf-cf-1--base--s1" == docker_project_name("cf-", "cf-1--base--s1")
    # Stage 2 之前 task_id 为 CVE 编号（含大写）：compose 项目名必须只含 [a-z0-9_-]，与门禁的 TaskContext.project 一致
    assert ex.project_name("CVE-2025-3248") == "cf-cve-2025-3248"
    assert cfg.compose_project("CVE-2025-3248") == ex.project_name("CVE-2025-3248")
    cfg.data["docker"]["compose_project_prefix"] = "cft-"
    assert ex.project_name("cf-1--base--s1") == "cft-cf-1--base--s1"


def test_compose_file_lookup_is_delegated_to_gates(tmp_path: Path):
    task = _task(tmp_path)
    assert ScriptExecutor.compose_file(task) == task / "environment" / "docker-compose.yaml"
    assert ScriptExecutor.compose_file(tmp_path / "nope") is None
    # 旧题包：顶层 docker-compose.yml
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    (legacy / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    assert ScriptExecutor.compose_file(legacy) == legacy / "docker-compose.yml"


@pytest.mark.asyncio
async def test_compose_down_uses_all_profiles_and_volumes(tmp_path: Path):
    """清理必须是 ``--profile "*" down --remove-orphans -v``（共享约定 7 / docs/GATES.md §5），命令行与门禁同源。"""
    cfg = host_config(tmp_path)
    runner = FakeRunner()
    ex = ScriptExecutor(cfg, runner=runner)
    task = _task(tmp_path)
    result = await ex.compose_down(task, "cf-1--base--s1")
    assert result["success"]
    (cmd,) = runner.commands
    assert cmd == teardown_command("cf-cf-1--base--s1", task / "environment" / "docker-compose.yaml")
    assert cmd[:5] == ["docker", "compose", "-p", "cf-cf-1--base--s1", "-f"]
    assert cmd[5].endswith("docker-compose.yaml")
    assert cmd[6:8] == ["--profile", "*"]  # 全部 profile：fixed 变体的容器才会被移除
    assert cmd[8:] == ["down", "--remove-orphans", "-v", "--timeout", "5"]
    # 可选：同时删除本地镜像 / 保留卷
    await ex.compose_down(task, "cf-1--base--s1", remove_images=True, remove_volumes=False)
    assert runner.commands[-1][8:] == ["down", "--remove-orphans", "--timeout", "5", "--rmi", "local"]


@pytest.mark.asyncio
async def test_cleanup_task_reports_failure_and_tolerates_missing_compose(tmp_path: Path):
    cfg = host_config(tmp_path)
    task = _task(tmp_path)
    failing = ScriptExecutor(cfg, runner=FakeRunner(fail_on=("docker compose",)))
    result = await failing.cleanup_task(task, "cf-1--base--s1")
    assert result["success"] is False and result["command"][2:4] == ["-p", "cf-cf-1--base--s1"]
    ok = await ScriptExecutor(cfg, runner=FakeRunner()).cleanup_task(tmp_path / "no-compose", "x")
    assert ok["success"] and ok["details"].get("message") == "no compose file"


@pytest.mark.asyncio
async def test_run_command_injects_proxy_env_and_decodes_utf8(tmp_path: Path, caplog):
    cfg = host_config(tmp_path)
    cfg.data["docker"]["proxy"] = "http://127.0.0.1:7890"

    class _R:
        env: dict[str, str] | None = None

        async def run(self, cmd, cwd=None, timeout=None, env=None, label=""):
            _R.env = env
            return {"success": True, "stdout": "中文输出"}

    ex = ScriptExecutor(cfg, runner=_R())
    out = await ex.run_command(["echo", "hi"])
    assert out["stdout"] == "中文输出" and _R.env["HTTPS_PROXY"] == "http://127.0.0.1:7890"
    cfg.data["docker"]["proxy"] = "..."
    await ScriptExecutor(cfg, runner=_R()).run_command(["echo", "hi"])
    assert _R.env.get("HTTPS_PROXY") != "http://127.0.0.1:7890"  # "..." 占位符视为未配置
