"""Docker 子进程执行器（改造自上游 ``reference/cve-factory/orchestrator/script_executor.py``，MIT）。

**compose 控制的唯一归属是 ``gates`` 包**（``gates/common.py`` 生成命令行，``gates/runtime.py`` 拉起 / 清理 /
执行 oracle 与 noop）。本模块不再维护第二套 compose 实现，只负责编排器自己需要的三件事：

- 异步执行宿主命令（带超时与 ``docker.proxy`` 代理环境）：供宿主事实采集（``host_facts.collect_host_facts``）等使用；
- 题目结束后的环境清理：命令行委托 ``gates.common.teardown_command`` 生成——
  ``docker compose -p <project> -f <file> --profile "*" down --remove-orphans -v``，
  项目名与门禁同源（``Config.compose_project`` → ``gates.common.docker_project_name``）。
  必须带 ``--profile "*"``：否则 fixed 变体等非激活 profile 的容器不会被移除，会与后续环境抢占同一网络别名。
- 题目进入终止态后的镜像清理（``cleanup_images``）：按 compose 项目标签
  ``com.docker.compose.project=<项目名>`` 逐个项目精确列出本题镜像（基名项目 + 门禁另起的 ``-nocanary`` / ``-<rung>``
  变体项目，项目名同样经 ``gates.common.docker_project_name``），再 ``docker rmi -f``；不按镜像名前缀匹配。

``docker.mode: hybrid-dind``（§11）时题目环境的容器都在 dev-env 的 ``factory-dind`` 容器内的引擎里，宿主引擎上没有它们，
因此清理命令（compose down 与镜像清理）都改为经 ``DevEnv.wrap`` 在容器内执行（compose 文件路径映射为容器内路径）。

上游的 Stage 5 原语（oracle / noop / reward 读取）已由门禁脚本接管并删除，避免两处实现漂移。
"""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from typing import Any, Protocol

from gates.common import (
    find_compose_file,
    image_list_command,
    image_remove_command,
    task_project_names,
    teardown_command,
)

from .config import Config
from .dind import DIND_LOCATION, HOST_LOCATION, DevEnv

logger = logging.getLogger(__name__)

_UNSET = object()

#: 镜像清理各步的命令标签（日志 / 测试用）
LABEL_IMAGE_LS = "image-ls"
LABEL_IMAGE_RM = "image-rm"


class ScriptExecutor:
    """编排器侧的 Docker 宿主命令执行与环境清理。

    ``dev_env`` 非 None（``docker.mode: hybrid-dind``）时，题目环境的清理与 Docker 可用性检查都在 dev-env 容器内执行；
    宿主事实采集（``run_command``）仍在宿主执行。
    """

    def __init__(self, config: Config, *, runner: CommandRunner | None = None, dev_env: DevEnv | None | object = _UNSET):
        """``dev_env`` 缺省时按 ``docker.mode`` 推导；显式传 ``None`` 表示始终在宿主执行（演示 / 测试）。"""
        self.config = config
        self.runner = runner or SubprocessCommandRunner()
        if dev_env is _UNSET:
            dev_env = DevEnv(config) if config.hybrid else None
        self.dev_env = dev_env if isinstance(dev_env, DevEnv) else None
        self.exec_location = DIND_LOCATION if self.dev_env is not None else HOST_LOCATION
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
        if self.dev_env is not None:
            try:
                result = await self.dev_env.docker_info()
            except Exception as exc:  # noqa: BLE001 - 探测失败不阻塞
                logger.debug("容器内 Docker 探测失败: %s", exc)
                return False
            return bool(result.get("success"))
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
        """``docker compose -p <proj> --profile '*' down --remove-orphans -v``：清理所有 profile 下的容器、网络与（可选）卷。

        ``remove_images`` 只保留给兼容调用方（``compose down --rmi local``）；编排器的镜像清理走 :meth:`cleanup_images`
        （按 compose 项目标签列出后删除，覆盖门禁另起的 ``-nocanary`` / ``-<rung>`` 变体项目）。
        """
        cmd = self.down_command(task_dir, task_id, remove_images=remove_images, remove_volumes=remove_volumes)
        if cmd is None:
            return {"success": True, "message": "no compose file"}
        return await self._docker_command(cmd, task_dir, timeout=180, label="compose-down")

    async def _docker_command(self, cmd: list[str], task_dir: Path | None, *, timeout: float | None = None, label: str = "") -> dict[str, Any]:
        """执行一条 Docker 命令：混合形态下在 dev-env 容器内执行（题目镜像都在容器内的引擎里），否则在宿主执行。"""
        if self.dev_env is not None:
            return await self.devenv_command(cmd, task_dir, timeout=timeout, label=label)
        return await self.run_command(cmd, cwd=task_dir, timeout=timeout, label=label)

    async def devenv_command(self, cmd: list[str], task_dir: Path | None = None, *, timeout: float | None = None, label: str = "") -> dict[str, Any]:
        """在 dev-env 容器内执行一条 compose 命令（``-f <file>`` 的宿主路径映射为容器内路径；其余参数原样保留）。

        只有 ``docker compose`` / ``docker-compose`` 命令才做 ``-f`` / ``--file=`` 的路径映射：``docker rmi -f <id>`` 的 ``-f`` 是
        force 标志，后随的是镜像 ID 而不是文件，映射成 ``/factory/<id>`` 会让删除指向不存在的镜像。
        """
        assert self.dev_env is not None
        await self.dev_env.ensure_ready()
        inner: list[str] = []
        args = list(cmd)
        maps_compose_file = cmd[:2] == ["docker", "compose"] or cmd[:1] == ["docker-compose"]
        while args:
            arg = args.pop(0)
            if maps_compose_file and arg == "-f" and args:
                inner += ["-f", self.dev_env.to_container(args.pop(0))]
            elif maps_compose_file and arg.startswith("--file="):
                inner += ["--file=" + self.dev_env.to_container(arg.split("=", 1)[1])]
            else:
                inner.append(arg)
        host_cmd = self.dev_env.wrap(inner, exec_id=DevEnv.new_exec_id(), pidfile=False, workdir=self.dev_env.to_container(task_dir) if task_dir else None)
        return await self.runner.run(host_cmd, cwd=self.dev_env.cwd, timeout=timeout, env=self.dev_env.host_env(), label=label)

    def task_projects(self, task_id: str) -> list[str]:
        """本题会用到的全部 compose 项目名（基名 + 门禁变体），项目名的唯一实现是 ``gates.common.docker_project_name``。"""
        return task_project_names(self.compose_project_prefix, task_id, self.rungs)

    @property
    def compose_project_prefix(self) -> str:
        return str(self.config.get("docker.compose_project_prefix", "cf-") or "cf-")

    @property
    def rungs(self) -> list[str]:
        rungs = self.config.get("orchestrator.rungs") or ["base"]
        return [str(r).strip().lower() for r in rungs if str(r).strip()]

    async def list_images(self, project: str) -> dict[str, Any]:
        """按 compose 项目标签列出某个项目的全部镜像 ID（``docker images --filter label=com.docker.compose.project=<project>``）。"""
        res = await self._docker_command(image_list_command(project), None, timeout=60, label=LABEL_IMAGE_LS)
        if not res.get("success"):
            return {"success": False, "project": project, "ids": [], "error": str(res.get("stderr") or res.get("error") or "")[-400:], "command": res.get("command")}
        ids = list(dict.fromkeys(ln.strip() for ln in str(res.get("stdout") or "").splitlines() if ln.strip()))
        return {"success": True, "project": project, "ids": ids, "command": res.get("command")}

    async def cleanup_images(self, task_id: str) -> dict[str, Any]:
        """删除本题的镜像：以 compose 项目标签为依据精确列出后 ``docker rmi -f``。

        范围 = 本题的全部 compose 项目名（基名 + ``-nocanary`` / ``-<rung>`` 变体，见
        :func:`gates.common.task_project_names`），逐个项目按 ``com.docker.compose.project=<项目名>`` 标签过滤，
        不按镜像名前缀匹配，因此不会碰到其它题目或 dev-env 的镜像。没有镜像时不执行删除命令。
        返回 ``{"success", "removed", "projects", "error"?}``；任何一步失败都只反映在 ``success=False`` 与 ``error`` 里，
        由调用方决定如何记录，不影响题目状态。
        """
        projects = self.task_projects(task_id)
        ids: list[str] = []
        for project in projects:
            res = await self.list_images(project)
            if not res["success"]:
                return {"success": False, "removed": [], "projects": projects, "error": f"{project}: {res['error']}", "command": res.get("command")}
            ids.extend(res["ids"])
        ids = list(dict.fromkeys(ids))
        cmd = image_remove_command(ids)
        if cmd is None:
            return {"success": True, "removed": [], "projects": projects}
        res = await self._docker_command(cmd, None, timeout=300, label=LABEL_IMAGE_RM)
        if not res.get("success"):
            return {"success": False, "removed": [], "projects": projects, "error": str(res.get("stderr") or res.get("error") or "")[-400:], "command": cmd}
        return {"success": True, "removed": ids, "projects": projects, "output": str(res.get("stdout") or "")[-2000:]}

    async def cleanup_task(self, task_dir: Path, task_id: str, *, remove_images: bool = False) -> dict[str, Any]:
        """题目结束后的清理：``compose down``（容器 / 网络 / 卷），``remove_images`` 时再按项目标签删除本题镜像。

        编排器只在题目进入终止态后传 ``remove_images=True``（续跑还要用的镜像不能删）；
        ``docker.cleanup_images=false`` 时即使传了也不删除。
        """
        result = await self.compose_down(task_dir, task_id, remove_volumes=self.config.cleanup_volumes)
        out = {"success": bool(result.get("success")), "details": result, "command": result.get("command")}
        if remove_images and self.config.cleanup_images:
            out["images"] = await self.cleanup_images(task_id)
        return out

    async def get_running_container_count(self) -> int:
        result = await self.run_command(["docker", "ps", "-q"], timeout=30, label="docker-ps")
        if not result.get("success"):
            return 0
        return len([c for c in result.get("stdout", "").splitlines() if c.strip()])


class CommandRunner(Protocol):
    async def run(self, cmd: list[str], cwd: Path | None, timeout: float | None, env: dict[str, str] | None, label: str) -> dict[str, Any]: ...


class SubprocessCommandRunner:
    """真实子进程执行（带超时与代理环境）。"""

    async def run(self, cmd: list[str], cwd: Path | None = None, timeout: float | None = None, env: dict[str, str] | None = None, label: str = "", *, stdin: bytes | str | None = None) -> dict[str, Any]:
        """执行命令；``stdin`` 非空时写入子进程标准输入（例如向容器内 ``cat > file`` 传入内容）。"""
        logger.debug("[%s] $ %s", label, " ".join(cmd))
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=str(cwd) if cwd else None,
                stdin=asyncio.subprocess.PIPE if stdin is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            data = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
            stdout, stderr = await asyncio.wait_for(proc.communicate(data), timeout=timeout)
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
