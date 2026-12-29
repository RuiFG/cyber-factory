"""Docker 子进程执行器（改造自上游 ``reference/cve-factory/orchestrator/script_executor.py``，MIT）。

**compose 控制的唯一归属是 ``gates`` 包**（``gates/common.py`` 生成命令行，``gates/runtime.py`` 拉起 / 清理 /
执行 oracle 与 noop）。本模块不再维护第二套 compose 实现，只负责编排器自己需要的两件事：

- 异步执行宿主命令（带超时与 ``docker.proxy`` 代理环境）：供宿主事实采集（``host_facts.collect_host_facts``）等使用；
- 题目结束后的环境清理：命令行委托 ``gates.common.teardown_command`` 生成——
  ``docker compose -p <project> -f <file> --profile "*" down --remove-orphans -v``，
  项目名与门禁同源（``Config.compose_project`` → ``gates.common.docker_project_name``）。
  必须带 ``--profile "*"``：否则 fixed 变体等非激活 profile 的容器不会被移除，会与后续环境抢占同一网络别名。

上游的 Stage 5 原语（oracle / noop / reward 读取）已由门禁脚本接管并删除，避免两处实现漂移。
"""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from typing import Any, Protocol

from gates.common import find_compose_file, teardown_command

from .config import Config

logger = logging.getLogger(__name__)


class ScriptExecutor:
    """编排器侧的 Docker 宿主命令执行与环境清理。"""

    def __init__(self, config: Config, *, runner: CommandRunner | None = None):
        self.config = config
        self.runner = runner or SubprocessCommandRunner()
        # config.yaml 中的 "..." 为占位符，视为未配置
        self.proxy = str(config.get("docker.proxy", "") or "")
        if self.proxy == "...":
            self.proxy = ""
        self.build_timeout_sec = config.build_timeout_sec

    # ------------------------------------------------------------------ 项目与文件
    def project_name(self, task_id: str) -> str:
        """compose 项目名（与门禁同源：``docker.compose_project_prefix`` + task_id，经 ``gates.common.docker_project_name`` 规范化）。"""
        return self.config.compose_project(task_id)

    @staticmethod
    def compose_file(task_dir: Path) -> Path | None:
        """题目目录的 compose 文件（查找规则归 gates：``environment/`` 优先，兼容旧题包顶层文件）。"""
        return find_compose_file(Path(task_dir))

    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self.proxy:
            for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
                env[key] = self.proxy
        return env

    # ------------------------------------------------------------------ 基础命令
    async def run_command(self, cmd: list[str], cwd: Path | None = None, timeout: float | None = None, label: str = "") -> dict[str, Any]:
        return await self.runner.run(cmd, cwd=cwd, timeout=timeout, env=self._env(), label=label)

    async def docker_available(self) -> bool:
        result = await self.run_command(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=30, label="docker-info")
        return bool(result.get("success"))

    # ------------------------------------------------------------------ 清理
    def down_command(self, task_dir: Path, task_id: str, *, remove_images: bool = False, remove_volumes: bool = True) -> list[str] | None:
        """清理命令行（委托 ``gates.common.teardown_command``）；没有 compose 文件时返回 ``None``。"""
        compose_file = self.compose_file(task_dir)
        if compose_file is None:
            return None
        return teardown_command(self.project_name(task_id), compose_file, remove_images=remove_images, remove_volumes=remove_volumes)

    async def compose_down(self, task_dir: Path, task_id: str, *, remove_images: bool = False, remove_volumes: bool = True) -> dict[str, Any]:
        """``docker compose -p <proj> --profile '*' down --remove-orphans -v``：清理所有 profile 下的容器与卷。"""
        cmd = self.down_command(task_dir, task_id, remove_images=remove_images, remove_volumes=remove_volumes)
        if cmd is None:
            return {"success": True, "message": "no compose file"}
        return await self.run_command(cmd, cwd=task_dir, timeout=180, label="compose-down")

    async def cleanup_task(self, task_dir: Path, task_id: str, *, remove_images: bool = False) -> dict[str, Any]:
        result = await self.compose_down(task_dir, task_id, remove_images=remove_images)
        return {"success": bool(result.get("success")), "details": result, "command": result.get("command")}

    async def get_running_container_count(self) -> int:
        result = await self.run_command(["docker", "ps", "-q"], timeout=30, label="docker-ps")
        if not result.get("success"):
            return 0
        return len([c for c in result.get("stdout", "").splitlines() if c.strip()])


class CommandRunner(Protocol):
    async def run(self, cmd: list[str], cwd: Path | None, timeout: float | None, env: dict[str, str] | None, label: str) -> dict[str, Any]: ...


class SubprocessCommandRunner:
    """真实子进程执行（带超时与代理环境）。"""

    async def run(self, cmd: list[str], cwd: Path | None = None, timeout: float | None = None, env: dict[str, str] | None = None, label: str = "") -> dict[str, Any]:
        logger.debug("[%s] $ %s", label, " ".join(cmd))
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=str(cwd) if cwd else None,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            return {
                "success": proc.returncode == 0,
                "returncode": proc.returncode,
                "stdout": stdout.decode("utf-8", errors="replace"),
                "stderr": stderr.decode("utf-8", errors="replace"),
                "command": cmd,
            }
        except TimeoutError:
            if proc and proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.communicate()
            return {"success": False, "returncode": -1, "error": f"timeout after {timeout}s", "stdout": "", "stderr": "", "command": cmd}
        except (OSError, ValueError) as exc:
            return {"success": False, "returncode": -1, "error": str(exc), "stdout": "", "stderr": "", "command": cmd}


__all__ = ["CommandRunner", "ScriptExecutor", "SubprocessCommandRunner"]
