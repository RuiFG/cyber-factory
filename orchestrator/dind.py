"""方案 C（混合 DinD）的封装层：宿主编排 + 容器内 Stage 4–6（ARCHITECTURE.md §11）。

``docker.mode`` 的三种取值：

- ``host``：现有行为，worker 与门禁都是宿主子进程，直接调用宿主 Docker；
- ``hybrid-dind``：编排器、Intake、Packager 以及 analyzer / designer / generator / judger 的 worker 在宿主；
  builder / validator / hardener 的 worker 与依赖 Docker 的门禁在 ``dev-env`` 的 ``factory-dind`` 特权容器内执行；
- ``dind``：整条流水线在容器内运行——宿主侧的 ``python -m orchestrator.run`` 检测到该取值后，通过
  ``docker compose ... exec`` 在容器内重新启动自身并转发参数与退出码（:func:`forward_argv` / ``orchestrator/run.py``）。

本模块只做三件事（具体如何启动 worker / 门禁仍由 ``pi_runner.py`` / ``gates.py`` 负责）：

1. **命令封装**：把宿主命令改写为
   ``docker compose -p <项目名> -f dev-env/docker-compose.yaml [-f dev-env/docker-compose.pi.yaml] exec -T [-w dir] [-e K=V ...] factory-dind <容器内命令>``。
   ``exec -T`` 下 stdin / stdout 原样透传，worker 的 JSON-lines 协议不受影响；stderr 单独回到宿主 stderr，不会混进协议流。
   长驻进程（worker、门禁）由 ``sh -c 'echo $$ > <pid 文件>; exec "$@"'`` 启动：``docker compose exec`` 的每个进程都是
   自己的会话 / 进程组组长，因此 :meth:`DevEnv.kill` 用 ``kill -TERM -- -<pid>`` 就能结束容器内的整棵进程树，
   而不只是宿主侧的 ``docker compose exec`` 客户端。
2. **路径映射**：宿主的 ``paths.work_dir`` / ``dist_dir`` / ``logs_dir``、仓库根、runner 目录在容器内有不同的挂载路径
   （以 ``dev-env/docker-compose.yaml`` 为准）：:meth:`DevEnv.to_container` / :meth:`DevEnv.to_host`。
   门禁结果写在挂载的工作目录里，宿主侧的编排器按原有方式读取。
3. **容器生命周期**：:meth:`DevEnv.ensure_ready` 在进入 Stage 4 之前确保 ``factory-dind`` 已启动并 healthy
   （``docker compose ... up -d``，等待健康检查；已在运行的实例直接复用）；:meth:`DevEnv.ensure_runner` 把只读挂载的
   runner 源码同步到 ``/opt/runner``（依赖卷为空时执行一次 ``npm ci``）；:meth:`DevEnv.down` 在全部题目结束后按需关闭。

凭据：容器内的 worker 需要 ``CYBER_FACTORY_API_KEY``。本模块用 ``docker compose exec -e CYBER_FACTORY_API_KEY``
（不带 ``=值``）把它从编排器子进程的环境变量透传给容器内的进程——不出现在任何命令行、文件、工作目录或交付包中；
:meth:`DevEnv.host_env` 负责把编排器持有的凭据放进 ``docker compose`` 客户端的环境。门禁不需要凭据。

安全边界（§11）：宿主侧进程只通过 ``docker compose ... exec`` 进入 ``factory-dind``；宿主的 ``docker.sock`` 不挂入容器，
容器内运行自己的 ``dockerd``；仓库只读挂载，只有 ``work/``、``dist/``、``logs/`` 可写；agent 的 cwd 是自己的 task dir。
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time
import uuid
from pathlib import Path
from typing import Any, Protocol

import yaml

from .config import DEV_ENV_ENV, DIND_FORWARD_ENV, EXEC_LOCATION_ENV, Config

logger = logging.getLogger(__name__)

#: 容器内进程组 pid 文件的目录（容器自身可写层）
PID_DIR = "/tmp/cf-dind"
#: 容器内 exec 进程的 argv[0] 标记（``sh -c 'echo $$ > pid; exec "$@"' cf-dind-exec <cmd...>``）
EXEC_ARG0 = "cf-dind-exec"
#: 宿主执行位置
HOST_LOCATION = "host"
#: 容器内执行位置
DIND_LOCATION = "dind"


class DevEnvError(RuntimeError):
    """dev-env 不可用（Docker 缺失、容器启动失败 / 不健康、命令无法执行）。"""


class PathMappingError(ValueError):
    """宿主路径不在任何挂载目录之下，无法映射到容器内。"""


class CommandRunner(Protocol):
    async def run(self, cmd: list[str], cwd: Path | None, timeout: float | None, env: dict[str, str] | None, label: str, **kw: Any) -> dict[str, Any]: ...


def _norm(path: str | Path) -> str:
    return os.path.normcase(os.path.normpath(str(path)))


def _is_within(child: str, parent: str) -> bool:
    child = _norm(child)
    parent = _norm(parent)
    return child == parent or child.startswith(parent.rstrip(os.sep) + os.sep)


class PathMap:
    """宿主目录 → 容器目录的映射表（最长前缀优先；Windows 下前缀比较不区分大小写，容器路径保留原始大小写）。"""

    def __init__(self, entries: list[tuple[Path, str]] | None = None):
        self._entries: list[tuple[Path, str]] = list(entries or [])
        self._sorted: list[tuple[Path, str]] = sorted(self._entries, key=lambda e: len(str(e[0])), reverse=True)

    def add(self, host_dir: Path, container_dir: str) -> None:
        self._entries.append((Path(host_dir), container_dir.rstrip("/") or "/"))
        self._sorted = sorted(self._entries, key=lambda e: len(str(e[0])), reverse=True)

    @property
    def entries(self) -> list[tuple[Path, str]]:
        return list(self._entries)

    def to_container(self, host_path: str | Path, *, base: Path | None = None) -> str:
        """宿主路径 → 容器路径。相对路径先相对 ``base``（缺省仓库根）解析。不在任何挂载目录之下时抛 :class:`PathMappingError`。"""
        p = Path(host_path)
        if not p.is_absolute() and base is not None:
            p = Path(base) / p
        text = str(p)
        for host_dir, container_dir in self._sorted:
            if not _is_within(text, host_dir):
                continue
            rel = os.path.relpath(text, str(host_dir))
            if rel == ".":
                return container_dir
            return container_dir.rstrip("/") + "/" + rel.replace(os.sep, "/")
        raise PathMappingError(f"宿主路径 {host_path} 不在 dev-env 的任何挂载目录之下（{', '.join(str(h) for h, _ in self._entries)}），无法映射到容器内")

    def to_host(self, container_path: str | Path) -> Path | None:
        """容器路径 → 宿主路径；不在任何挂载目录之下时返回 ``None``（调用方保留原值）。"""
        text = str(container_path).replace("\\", "/")
        for host_dir, container_dir in sorted(self._entries, key=lambda e: len(e[1]), reverse=True):
            c = container_dir.rstrip("/")
            if text == c or text.startswith(c + "/"):
                rel = text[len(c):].lstrip("/")
                return Path(host_dir) / rel if rel else Path(host_dir)
        return None

    def mappable(self, host_path: str | Path, *, base: Path | None = None) -> bool:
        try:
            self.to_container(host_path, base=base)
        except PathMappingError:
            return False
        return True


class DevEnv:
    """``dev-env`` 的 ``factory-dind`` 容器：命令封装、路径映射、生命周期。"""

    def __init__(self, config: Config, *, runner: CommandRunner | None = None):
        self.config = config
        if runner is None:
            from .script_executor import SubprocessCommandRunner

            runner = SubprocessCommandRunner()
        self.runner: CommandRunner = runner
        opts = dict(config.get("docker.dind", {}) or {})
        compose_file = Path(str(opts.get("compose_file") or "dev-env/docker-compose.yaml"))
        if not compose_file.is_absolute():
            compose_file = config.repo_root / compose_file
        self.compose_file: Path = compose_file.resolve()
        self.pi_overlay_file: Path = self.compose_file.with_name("docker-compose.pi.yaml")
        self.project: str = str(opts.get("project") or "") or self._project_from_compose() or "cyber-factory-dev-env"
        self.service: str = str(opts.get("service") or "factory-dind")
        self.container_root: str = str(opts.get("container_root") or "/factory").rstrip("/") or "/factory"
        self.runner_dir: str = str(opts.get("runner_dir") or "/opt/runner").rstrip("/") or "/opt/runner"
        self.python: str = str(opts.get("python") or "python3")
        self.compose_bin: str = str(opts.get("compose_bin") or "docker")
        self.build: bool = bool(opts.get("build", False))
        self.start_timeout_sec: float = float(opts.get("start_timeout_sec", 900))
        self.health_poll_sec: float = float(opts.get("health_poll_sec", 2))
        self.pi_overlay: str = str(opts.get("pi_overlay") or "off").lower()
        self.npm_ci: bool = bool(opts.get("npm_ci", True))
        self.runner_sync_timeout_sec: float = float(opts.get("runner_sync_timeout_sec", 900))
        # 容器内 worker 的 pi agent 目录：编排器把宿主 models.json 去掉 apiKey、改写本地回环地址后写到这里（见 ensure_runner）
        self.pi_agent_dir: str = str(opts.get("pi_agent_dir") or "/opt/cf-pi").rstrip("/") or "/opt/cf-pi"
        self.extra_env: dict[str, str] = {str(k): str(v) for k, v in dict(opts.get("env") or {}).items()}
        self.location: str = DIND_LOCATION
        self.path_map = self._build_path_map()
        self.status: dict[str, Any] = {}
        self._ready = False
        self._runner_ready = False
        self._ready_lock = asyncio.Lock()
        self._runner_lock = asyncio.Lock()

    # ------------------------------------------------------------------ 配置
    def _project_from_compose(self) -> str:
        try:
            data = yaml.safe_load(self.compose_file.read_text(encoding="utf-8")) or {}
            name = data.get("name") if isinstance(data, dict) else None
            return str(name) if name else ""
        except (OSError, yaml.YAMLError):
            return ""

    def _build_path_map(self) -> PathMap:
        cfg = self.config
        root = self.container_root
        pm = PathMap()
        # runner 源码在容器内位于 runner_dir（依赖卷挂在其 node_modules 下），优先级高于仓库根
        pm.add(cfg.repo_root / "runner", self.runner_dir)
        pm.add(cfg.logs_dir, f"{root}/logs")
        pm.add(cfg.dist_dir, f"{root}/dist")
        pm.add(cfg.work_dir, f"{root}/work")
        pm.add(cfg.repo_root, root)
        return pm

    @property
    def cwd(self) -> Path:
        """宿主侧执行 compose 命令的工作目录（compose 文件所在目录：``.env`` 与相对挂载路径按手动用法解析）。"""
        return self.compose_file.parent

    @property
    def compose_files(self) -> list[Path]:
        files = [self.compose_file]
        if self.pi_overlay == "on" or (self.pi_overlay == "auto" and self.pi_overlay_file.is_file() and _models_json_path().is_file()):
            files.append(self.pi_overlay_file)
        return files

    # ------------------------------------------------------------------ 路径
    def to_container(self, host_path: str | Path) -> str:
        return self.path_map.to_container(host_path, base=self.config.repo_root)

    def to_host(self, container_path: str | Path) -> Path | None:
        return self.path_map.to_host(container_path)

    def runner_script(self, host_script: str | Path) -> str:
        """worker 脚本的容器内路径：``<repo>/runner/agent_worker.ts`` → ``/opt/runner/agent_worker.ts``。"""
        return self.to_container(host_script)

    # ------------------------------------------------------------------ 命令封装
    def base_env(self) -> dict[str, str]:
        """容器内进程的基础环境变量（非机密）：执行位置标记 + Python UTF-8 / 不写字节码（仓库只读）。"""
        env = {
            EXEC_LOCATION_ENV: DIND_LOCATION,
            DEV_ENV_ENV: "1",
            "PYTHONDONTWRITEBYTECODE": "1",
            "PYTHONUNBUFFERED": "1",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONUTF8": "1",
            # worker 从这里读取 provider 注册表（ensure_runner 写入的不含 apiKey 的副本），而不是宿主的 ~/.pi/agent/models.json
            "PI_CODING_AGENT_DIR": self.pi_agent_dir,
        }
        env.update(self.extra_env)
        return env

    def compose_args(self, *files: Path) -> list[str]:
        args = [self.compose_bin, "compose", "-p", self.project]
        for f in files or self.compose_files:
            args += ["-f", str(f)]
        return args

    def exec_args(
        self,
        *,
        env: dict[str, str] | None = None,
        pass_env: list[str] | tuple[str, ...] = (),
        workdir: str | None = None,
    ) -> list[str]:
        """``docker compose -p <项目> -f <文件>... exec -T [-w dir] [-e K=V ...] [-e KEY ...]``（不含服务名与命令）。

        ``env`` 以 ``-e K=V`` 显式传入；``pass_env`` 中的键只写 ``-e KEY``，取值由 ``docker compose`` 客户端从自己的环境变量透传
        （用于 ``CYBER_FACTORY_API_KEY`` 这类不能出现在命令行上的机密，见 :meth:`host_env`）。
        """
        args = self.compose_args() + ["exec", "-T", "-w", workdir or self.container_root]
        merged = self.base_env()
        merged.update({str(k): str(v) for k, v in (env or {}).items()})
        for key, value in merged.items():
            args += ["-e", f"{key}={value}"]
        for key in pass_env:
            args += ["-e", str(key)]
        return args

    def wrap(
        self,
        cmd: list[str],
        *,
        exec_id: str,
        env: dict[str, str] | None = None,
        pass_env: list[str] | tuple[str, ...] = (),
        workdir: str | None = None,
        pidfile: bool = True,
    ) -> list[str]:
        """把容器内命令 ``cmd`` 封装为宿主命令行。

        ``pidfile=True`` 时通过 ``sh -c 'echo $$ > <pid>; exec "$@"' cf-dind-exec <cmd...>`` 启动：容器内进程是会话 / 进程组组长，
        :meth:`kill` 据此结束整棵进程树；``exec`` 保证 pid 文件里的进程就是 ``cmd`` 本身。
        """
        args = self.exec_args(env=env, pass_env=pass_env, workdir=workdir) + [self.service]
        if not pidfile:
            return args + list(cmd)
        pid_file = self.pid_file(exec_id)
        args += ["sh", "-c", f'mkdir -p {PID_DIR} && echo $$ > {pid_file} && exec "$@"', EXEC_ARG0, *cmd]
        return args

    @staticmethod
    def pid_file(exec_id: str) -> str:
        return f"{PID_DIR}/{exec_id}.pid"

    @staticmethod
    def new_exec_id() -> str:
        return uuid.uuid4().hex[:12]

    def host_env(self, secrets: dict[str, str] | None = None) -> dict[str, str]:
        """宿主侧 ``docker compose`` 客户端的环境：宿主环境 + 机密（供 ``-e KEY`` 透传，不进入命令行）。"""
        env = dict(os.environ)
        env.update({str(k): str(v) for k, v in (secrets or {}).items() if v})
        return env

    # ------------------------------------------------------------------ 生命周期
    async def _compose(self, args: list[str], *, timeout: float | None = 120, label: str, env: dict[str, str] | None = None, files: list[Path] | None = None) -> dict[str, Any]:
        cmd = self.compose_args(*(files or self.compose_files)) + list(args)
        return await self.runner.run(cmd, cwd=self.cwd, timeout=timeout, env=env or dict(os.environ), label=label)

    async def ps(self) -> dict[str, Any]:
        """``docker compose ps --format json``：返回服务容器的状态字典（没有容器时为空字典）。"""
        res = await self._compose(["ps", "--format", "json"], timeout=60, label="dind-ps")
        if not res.get("success"):
            raise DevEnvError(f"无法查询 dev-env 容器状态（{self.project}）：{_tail(res)}")
        return _first_container(str(res.get("stdout") or ""))

    def _compose_env(self) -> dict[str, str]:
        """``up -d`` 时传给 compose 的环境变量：``paths.*`` 不是仓库根下的缺省位置时，显式指定挂载来源（宿主路径）。"""
        env = dict(os.environ)
        cfg = self.config
        pairs = (("CF_REPO_ROOT", cfg.repo_root, cfg.repo_root), ("CF_WORK_DIR", cfg.work_dir, cfg.repo_root / "work"),
                 ("CF_DIST_DIR", cfg.dist_dir, cfg.repo_root / "dist"), ("CF_LOGS_DIR", cfg.logs_dir, cfg.repo_root / "logs"))
        for key, actual, default in pairs:
            if _norm(actual) != _norm(default) and key not in env:
                env[key] = Path(actual).as_posix()
        return env

    def _healthy(self, st: dict[str, Any]) -> bool:
        return str(st.get("State") or "") == "running" and str(st.get("Health") or "healthy") == "healthy"

    async def ensure_ready(self) -> dict[str, Any]:
        """确保 ``factory-dind`` 已启动并 healthy，并与 compose 定义（含 pi 叠加文件）一致；返回状态字典。

        每次编排器运行执行一次 ``up -d``：compose 会比对期望配置与运行中容器的标签，一致时什么都不做（复用，~1 秒），
        不一致时（compose 文件 / 叠加文件 / 环境变量 / 镜像变了）才重建容器，保证运行中的实例与编排器使用的定义一致。
        注意：重建会结束容器内正在运行的进程（``docker_data`` / ``runner_node_modules`` 卷保留），
        所以只在进入 Stage 4 之前调用，不要在题目运行中途改变 dev-env 配置。
        """
        async with self._ready_lock:
            if self._ready:
                return self.status
            started = time.monotonic()
            try:
                before = await self.ps()
            except DevEnvError as exc:
                raise DevEnvError(f"Docker 不可用或 dev-env compose 文件无法解析：{exc}") from exc
            reused = self._healthy(before)
            if before and not reused:
                logger.info("dev-env %s 状态为 %s/%s，重新执行 up -d", self.service, before.get("State"), before.get("Health"))
            args = ["up", "-d", "--remove-orphans"] + (["--build"] if self.build else [])
            res = await self._compose(args, timeout=None, label="dind-up", env=self._compose_env())
            if not res.get("success"):
                raise DevEnvError(f"dev-env 启动失败（{self.compose_file}）：{_tail(res)}")
            st = await self.ps()
            recreated = bool(before.get("ID")) and before.get("ID") != st.get("ID")
            if not self._healthy(st):
                st = await self._wait_healthy()
            self._ready = True
            self.status = {
                "project": self.project,
                "service": self.service,
                "container": st.get("ID", "")[:12] if st.get("ID") else "",
                "state": st.get("State"),
                "health": st.get("Health"),
                "reused": reused and not recreated,
                "recreated": recreated,
                "elapsed_sec": round(time.monotonic() - started, 1),
            }
            how = "复用已运行实例" if self.status["reused"] else ("配置变化，已重建" if recreated else "已启动并等待 healthy")
            logger.info("dev-env %s 就绪（%s，%.1fs）", self.service, how, self.status["elapsed_sec"])
            return self.status

    async def _wait_healthy(self) -> dict[str, Any]:
        deadline = time.monotonic() + self.start_timeout_sec
        last: dict[str, Any] = {}
        while True:
            last = await self.ps()
            if self._healthy(last):
                return last
            if time.monotonic() > deadline:
                logs = await self._compose(["logs", "--no-color", "--tail", "40", self.service], timeout=60, label="dind-logs")
                raise DevEnvError(
                    f"dev-env {self.service} 在 {self.start_timeout_sec:.0f}s 内未达到 healthy（state={last.get('State')} health={last.get('Health')}）：\n{_tail(logs, 2000)}"
                )
            await asyncio.sleep(self.health_poll_sec)

    async def ensure_runner(self) -> None:
        """让容器内的真实 worker 可用（每次编排器运行只做一次）：

        1. 把只读挂载的 runner 源码同步到 ``runner_dir``；依赖卷为空时执行一次 ``npm ci``（需要网络）。
           镜像内带有 ``dev-env-sync-runner.sh`` 时直接调用，否则用等价的内联命令；
        2. 写入容器内的 provider 注册表 ``<pi_agent_dir>/models.json``：由宿主的 ``models.json``（``PI_MODELS_JSON``，缺省
           ``~/.pi/agent/models.json``）生成，**去掉全部 ``apiKey`` 字段**（凭据只经环境变量传入），并把 ``baseUrl`` 里的
           ``127.0.0.1`` / ``localhost`` 改写为 ``host.docker.internal``（宿主本地模型代理在容器内只能经 host-gateway 访问）。
        """
        async with self._runner_lock:
            if self._runner_ready:
                return
            await self.ensure_ready()
            script = (
                f"if [ -x /usr/local/bin/dev-env-sync-runner.sh ]; then exec /usr/local/bin/dev-env-sync-runner.sh; fi; "
                f"mkdir -p {self.runner_dir} && (cd {self.container_root}/runner && tar --exclude=./node_modules --exclude=./.git -cf - .) | (cd {self.runner_dir} && tar -xf -) && "
                f'if [ ! -d {self.runner_dir}/node_modules/@earendil-works ]; then {"npm ci --prefix " + self.runner_dir + " --no-audit --no-fund" if self.npm_ci else "true"}; fi'
            )
            cmd = self.wrap(["sh", "-c", script], exec_id=self.new_exec_id(), pidfile=False)
            res = await self.runner.run(cmd, cwd=self.cwd, timeout=self.runner_sync_timeout_sec if self.npm_ci else 120, env=self.host_env(), label="dind-runner-sync")
            if not res.get("success"):
                raise DevEnvError(f"runner 源码同步 / npm ci 失败（{self.runner_dir}）：{_tail(res)}")
            await self._write_models_json()
            self._runner_ready = True
            logger.info("容器内 runner 已就绪：%s（provider 注册表 %s）", self.runner_dir, f"{self.pi_agent_dir}/models.json")

    def container_models_json(self) -> str | None:
        """宿主 ``models.json`` → 容器内副本（去掉 ``apiKey``，本地回环地址改为 ``host.docker.internal``）；宿主没有该文件时返回 ``None``。"""
        src = _models_json_path()
        if not src.is_file():
            return None
        try:
            data = json.loads(src.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("读取 %s 失败，容器内 worker 将找不到自定义 provider：%s", src, exc)
            return None
        providers = data.get("providers") if isinstance(data, dict) else None
        if isinstance(providers, dict):
            for spec in providers.values():
                if isinstance(spec, dict):
                    spec.pop("apiKey", None)
                    if isinstance(spec.get("baseUrl"), str):
                        spec["baseUrl"] = _loopback_for_container(spec["baseUrl"])
        return json.dumps(data, ensure_ascii=False, indent=2) + "\n"

    def stored_api_key(self, provider: str) -> str:
        """宿主 ``models.json`` 中某 provider 的 ``apiKey``（与宿主形态下 worker 使用的"已存储凭据"相同，只经环境变量透传）。"""
        src = _models_json_path()
        if not src.is_file() or not provider:
            return ""
        try:
            data = json.loads(src.read_text(encoding="utf-8"))
            spec = (data.get("providers") or {}).get(provider)
            return str(spec.get("apiKey") or "") if isinstance(spec, dict) else ""
        except (OSError, json.JSONDecodeError, AttributeError):
            return ""

    async def _write_models_json(self) -> None:
        content = self.container_models_json()
        if content is None:
            return
        cmd = self.exec_args() + [self.service, "sh", "-c", f"mkdir -p {self.pi_agent_dir} && cat > {self.pi_agent_dir}/models.json"]
        res = await self.runner.run(cmd, cwd=self.cwd, timeout=60, env=self.host_env(), label="dind-models-json", stdin=content.encode("utf-8"))
        if not res.get("success"):
            raise DevEnvError(f"写入容器内 provider 注册表失败（{self.pi_agent_dir}/models.json）：{_tail(res)}")

    async def kill(self, exec_id: str) -> dict[str, Any]:
        """结束容器内由 :meth:`wrap`（``pidfile=True``）启动的整棵进程树：TERM → 等 1 秒 → KILL（按进程组）。"""
        pid_file = self.pid_file(exec_id)
        script = (
            f'p=$(cat {pid_file} 2>/dev/null); rm -f {pid_file}; [ -n "$p" ] || exit 0; '
            f'/usr/bin/kill -TERM -- "-$p" 2>/dev/null; sleep 1; /usr/bin/kill -KILL -- "-$p" 2>/dev/null; exit 0'
        )
        cmd = self.exec_args() + [self.service, "sh", "-c", script]
        res = await self.runner.run(cmd, cwd=self.cwd, timeout=60, env=self.host_env(), label="dind-kill")
        logger.debug("容器内进程 %s 已结束（rc=%s）", exec_id, res.get("returncode"))
        return res

    async def docker_info(self) -> dict[str, Any]:
        """容器内 Docker 引擎的版本信息（供 ``ScriptExecutor.docker_available`` 等使用）。"""
        cmd = self.exec_args() + [self.service, "docker", "info", "--format", "{{.ServerVersion}}"]
        return await self.runner.run(cmd, cwd=self.cwd, timeout=60, env=self.host_env(), label="dind-docker-info")

    async def down(self, *, volumes: bool = False) -> dict[str, Any]:
        """关闭 dev-env（``docker compose down [--remove-orphans] [-v]``）。"""
        args = ["down", "--remove-orphans"] + (["-v"] if volumes else [])
        res = await self._compose(args, timeout=300, label="dind-down")
        self._ready = False
        self._runner_ready = False
        return res

    # ------------------------------------------------------------------ dind 模式：自身转发
    def forward_command(self, argv: list[str], *, secrets: dict[str, str] | None = None) -> list[str]:
        """``dind`` 模式：在容器内重新启动编排器的宿主命令行（参数中的绝对路径映射为容器路径，退出码原样返回）。"""
        inner = [self.python, "-m", "orchestrator.run", *forward_argv(argv, self)]
        return self.wrap(inner, exec_id=self.new_exec_id(), env={DIND_FORWARD_ENV: "1"}, pass_env=list(secrets or {}), pidfile=False)


def forward_argv(argv: list[str], dev_env: DevEnv) -> list[str]:
    """把命令行参数中位于挂载目录下的绝对路径映射为容器路径；其余参数原样保留。"""
    out: list[str] = []
    for arg in argv:
        mapped = arg
        p = Path(arg)
        if p.is_absolute() and len(arg) > 2 and not arg.startswith("-") and "\n" not in arg and dev_env.path_map.mappable(arg):
            mapped = dev_env.to_container(arg)
        out.append(mapped)
    return out


def _first_container(stdout: str) -> dict[str, Any]:
    text = stdout.strip()
    if not text:
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict):
        return data
    if isinstance(data, list):
        return dict(data[0]) if data and isinstance(data[0], dict) else {}
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(item, dict):
            return item
    return {}


def _tail(res: dict[str, Any], limit: int = 1200) -> str:
    text = str(res.get("stderr") or res.get("error") or res.get("stdout") or "").strip()
    return text[-limit:]


def _models_json_path() -> Path:
    """宿主的 pi provider 注册表（环境变量 PI_MODELS_JSON，缺省 ~/.pi/agent/models.json）。"""
    raw = os.environ.get("PI_MODELS_JSON") or "~/.pi/agent/models.json"
    return Path(raw).expanduser()


def _loopback_for_container(url: str) -> str:
    """宿主本地回环地址（127.0.0.1 / localhost）在容器内改为 host.docker.internal（dev-env 已加 host-gateway 映射）。"""
    return re.sub(r"(://)(127\.0\.0\.1|localhost)([:/]|$)", r"\1host.docker.internal\3", url)


__all__ = [
    "DIND_LOCATION",
    "DIND_FORWARD_ENV",
    "DEV_ENV_ENV",
    "EXEC_LOCATION_ENV",
    "EXEC_ARG0",
    "HOST_LOCATION",
    "PID_DIR",
    "CommandRunner",
    "DevEnv",
    "DevEnvError",
    "PathMap",
    "PathMappingError",
    "forward_argv",
]
