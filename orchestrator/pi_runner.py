"""pi worker 子进程管理（替代上游 ``agent_runner.py``，ARCHITECTURE.md §9）。

- :class:`Worker` 协议 + :class:`PiWorker`（真实，``node runner/agent_worker.ts``）+ :class:`FakeWorker`（测试）。
- JSON-lines 协议（§9.2，字段以 ``runner/protocol.ts`` 与 ``docs/RUNNER.md`` 为准）::

      Python ──▶ {"type":"prompt","text":"..."}      # 可多次发送，同一会话
      Worker ──▶ {"type":"ready","agent":..., "pid":..., "model":..., "tools":[...]}
      Worker ──▶ {"type":"event","kind":"tool_call"|"tool_result"|"text_delta"|"agent_settled"|"usage"
                                        |"guard_block"|"guard_terminate", ...}
      Worker ──▶ {"type":"log","level":"info|warn|error","message":"..."}
      Worker ──▶ {"type":"settled","status":"continue|pause|error|stalled","res_xml":"<path>","last_text":"...",
                  |            "usage":{...}, "turn_usage":{...}, "turn":N, "aborted":bool, "target_file":"(pause)",
                  |            "error":"no progress for N s（status=stalled 时）"}
      Python ──▶ {"type":"abort"} / {"type":"shutdown"}

- 超时：``abort`` → runner 中止本轮并照常输出 ``settled``（``aborted=true``）→ 等待 ``abort_grace_sec``
  （默认 10 秒）→ 仍无 ``settled`` 则 ``kill``；记为一次失败（由编排器计重试）。
- 会话常驻：一个 ``PiWorker`` 对应一个会话进程，直到该题结束（``shutdown``）。
- 成本统计：优先累计每轮 ``settled.turn_usage``（``{input, output, cacheRead, cacheWrite, total, cost}``）。
- ``guard_terminate``（危险命令触发 terminate）：runner 仍输出本轮 ``settled``，编排器按"终止本轮并计入一次失败"处理。
- Judger 的 ``plan.json`` / ``review.md`` 由 runner 落盘，本模块不生成。
- 启动配置 ``--config``：``{provider, model, thinking, prompts_dir(绝对路径), proxy?, web_search_url?, task_id,
  allowed_outside_paths: [仓库 templates/ 绝对路径]}``,
  只含非机密字段；模型凭据**不写入**工作目录（§11），而是通过子进程环境变量 ``CYBER_FACTORY_API_KEY`` 传递。
- 混合形态（``docker.mode: hybrid-dind``，§11）：builder / validator / hardener 的 worker 在 dev-env 的 ``factory-dind`` 容器内
  运行。``PiWorker`` 用 ``orchestrator/dind.py`` 把启动命令改写为 ``docker compose ... exec -T factory-dind node /opt/runner/agent_worker.ts ...``：
  ``--task-dir`` / ``--config`` 映射为容器内路径，另写一份容器路径的 ``worker-config.dind.json``；JSON-lines 协议经 ``exec -T``
  的 stdin / stdout 透传；worker 报告的 ``res_xml`` 是容器内绝对路径，映射回宿主路径后再交给编排器；凭据经
  ``exec -e CYBER_FACTORY_API_KEY``（不带值）从编排器子进程的环境透传，不出现在命令行；超时后的 kill 先结束容器内的整棵
  进程树（``DevEnv.kill``），再结束宿主侧的 ``docker compose exec`` 客户端。analyzer / designer / generator / judger 不需要 Docker，
  始终在宿主运行。

危险命令拦截、路径边界与盲建由 ``runner/factory_guard.ts`` 在 worker 内强制（§9.3），本模块不重复实现。
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import subprocess
import time
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from .config import Config
from .dind import DIND_LOCATION, HOST_LOCATION, DevEnv
from .feedback_processor import FeedbackProcessor
from .models import DOCKER_AGENTS, AgentType, Settled, TaskStateData, Usage

logger = logging.getLogger(__name__)

SettledLike = Settled | dict[str, Any] | str | None
PromptHandler = Callable[["FakeWorker", str], SettledLike | Awaitable[SettledLike]]


@runtime_checkable
class Worker(Protocol):
    """编排器与一个 agent 会话交互所需的最小接口。"""

    agent: AgentType
    task_dir: Path

    async def start(self) -> None: ...

    async def prompt(self, text: str, timeout: float | None = None) -> Settled: ...

    async def abort(self) -> None: ...

    async def shutdown(self) -> None: ...

    @property
    def model(self) -> dict[str, Any]: ...

    @property
    def usage(self) -> Usage: ...

    @property
    def alive(self) -> bool: ...


class WorkerFactory(Protocol):
    """按 (agent, task_dir) 创建 worker。"""

    def create(self, agent: AgentType, task_dir: Path, state: TaskStateData | None = None) -> Worker: ...


def normalize_settled(agent: AgentType, raw: SettledLike, task_dir: Path, started: float) -> Settled:
    """把各种形态的返回值统一为 :class:`Settled`。"""
    if isinstance(raw, Settled):
        settled = raw
    elif isinstance(raw, dict):
        data = dict(raw)
        status = str(data.pop("status", data.pop("type", "continue")))
        res_xml = data.pop("res_xml", None)
        session_usage = data.pop("usage", None)
        turn_usage = data.pop("turn_usage", None)
        settled = Settled(
            status=status,
            agent=agent.value,
            res_xml=_resolve_path(res_xml, task_dir),
            last_text=str(data.pop("last_text", "") or ""),
            usage=dict(turn_usage or session_usage or {}),  # 成本统计优先用本轮用量
            session_usage=dict(session_usage) if isinstance(session_usage, dict) else None,
            timed_out=bool(data.pop("timed_out", False)),
            error=data.pop("error", None),
            target_file=data.pop("target_file", None),
            reason=data.pop("reason", None),
            turn=int(data.pop("turn", 0) or 0),
            aborted=bool(data.pop("aborted", False)),
            guard_terminated=bool(data.pop("guard_terminated", False)),
            protocol_error=data.pop("protocol_error", None),
            status_source=str(data.pop("status_source", "literal") or "literal"),
        )
    elif isinstance(raw, str):
        settled = Settled(status=raw, agent=agent.value)
    elif raw is None:
        settled = Settled(status="continue", agent=agent.value)
    else:
        settled = Settled(status=str(raw), agent=agent.value)
    settled.duration_sec = time.monotonic() - started
    return settled


def _resolve_path(value: Any, task_dir: Path) -> Path | None:
    if not value:
        return None
    p = Path(str(value))
    return p if p.is_absolute() else task_dir / p


# =============================================================================
# 真实 worker
# =============================================================================


class PiWorker:
    """一个 ``node runner/agent_worker.ts`` 子进程 = 一个 pi 会话。"""


    @property
    def log_tag(self) -> str:
        """日志前缀 ``<task_id>/<agent>``：批次模式下同时有多个会话在跑，只写 ``[builder]`` 无法分辨是哪道题。

        task_id 在 Stage 2 之前就是 CVE 编号（工作目录名），之后是 ``cf-<slug>--base--s<seed>``。
        """
        return f"{self.task_id}/{self.agent.value}"

    def __init__(
        self,
        config: Config,
        agent: AgentType,
        task_dir: Path,
        *,
        command: list[str] | None = None,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
        task_id: str = "",
        dev_env: DevEnv | None = None,
    ):
        self.config = config
        self.agent = agent
        self.task_dir = Path(task_dir)
        self.cwd = Path(cwd) if cwd else config.repo_root
        self.env = env
        self.on_event = on_event
        self.proc: asyncio.subprocess.Process | None = None
        self.task_id = str(task_id) if task_id else Path(task_dir).name  # 与 runner 默认一致
        self._pending: asyncio.Future | None = None
        self._reader_task: asyncio.Task | None = None
        self._stderr_task: asyncio.Task | None = None
        self._closed = False
        self._broken = False
        self._stdout_closed = False
        self._ready_event: asyncio.Event | None = None
        self._usage = Usage()
        self._events = 0
        self._last_stderr: list[str] = []
        self.ready = False
        self.ready_info: dict[str, Any] = {}
        self.guard_terminated = False  # 本轮是否收到 guard_terminate（每轮开始时重置）
        self.guard_blocks = 0  # 累计被 guard 拦截的工具调用数
        self.model_cfg = config.agent_model(agent.value)
        self.session_dir = self.task_dir / ".factory" / "agents" / agent.value
        # 混合形态：只有需要 Docker 的会话（builder / validator / hardener）进入 dev-env 容器；其余 agent 忽略 dev_env
        self.dev_env = dev_env if (dev_env is not None and agent in DOCKER_AGENTS) else None
        self.exec_location = DIND_LOCATION if self.dev_env is not None else HOST_LOCATION
        # 容器内 worker 读的是容器路径的配置副本（prompts_dir / allowed_outside_paths 已映射）
        self.worker_config_path = self.session_dir / ("worker-config.dind.json" if self.dev_env is not None else "worker-config.json")
        self._exec_id = DevEnv.new_exec_id()
        # worker-config.json 路径就位后再渲染启动命令（命令模板引用该路径）；混合形态下 command 是**容器内**命令，宿主命令见 start()
        self.command = list(command) if command else self._render_command()
        self.host_command: list[str] = list(self.command)

    # ------------------------------------------------------------------ 配置
    def _script_path(self) -> Path:
        script = self.config.runner_script()
        if not script.is_absolute():
            script = self.config.repo_root / script
        return script

    def _render_command(self) -> list[str]:
        template = list(self.config.get("runner.command", []) or [])
        script = self._script_path()
        self.worker_config_path.parent.mkdir(parents=True, exist_ok=True)
        in_dind = self.dev_env is not None
        node = "node" if in_dind else (shutil.which("node") or "node")
        values = {
            # 容器内：runner 源码位于 /opt/runner（依赖卷挂在其 node_modules 下），task dir / 配置文件按挂载关系映射
            "script": self.dev_env.runner_script(script) if in_dind else str(script),
            "agent": self.agent.value,
            "task_dir": self.dev_env.to_container(self.task_dir) if in_dind else str(self.task_dir),
            "config": self.dev_env.to_container(self.worker_config_path) if in_dind else str(self.worker_config_path),
            "node": node,
            # 容器内 Node ≥ 22.18（镜像以 node:22 为基底），不需要 --import tsx（依赖卷里也没有 tsx）
            "node_flags": "" if in_dind else " ".join(self.node_flags(node)),
        }
        cmd = []
        flags = [] if in_dind else self.node_flags(node)
        for part in template:
            if "{node_flags}" in part:
                # {node_flags} 可能是多个 argv 元素（["--import", "tsx"]）或空：不能塞进同一个参数里
                before, _, after = part.partition("{node_flags}")
                for key, val in values.items():
                    if key != "node_flags":
                        before = before.replace("{" + key + "}", val)
                        after = after.replace("{" + key + "}", val)
                cmd.extend(p for p in (before, *flags, after) if p != "")
                continue
            rendered = part
            for key, val in values.items():
                rendered = rendered.replace("{" + key + "}", val)
            if rendered == "":
                continue  # 空占位符不产生空参数
            cmd.append(rendered)
        if not cmd:
            cmd = [node, *self.node_flags(node), str(script), "--agent", self.agent.value, "--task-dir", str(self.task_dir), "--config", str(self.worker_config_path)]
        if not any("{node_flags}" in part for part in template) and template:
            # 模板没有 {node_flags} 占位符（用户自定义模板）：为旧版 Node 补上 --import tsx，放在脚本路径之前
            if flags:
                script_index = next((i for i, part in enumerate(cmd) if part == str(script)), None)
                if script_index is not None:
                    cmd[script_index:script_index] = flags
        return cmd

    _NODE_FLAGS_CACHE: dict[str, list[str]] = {}

    def node_flags(self, node: str) -> list[str]:
        """Node ≥ 22.18 可直接运行 ``.ts``；更旧的版本需要 ``--import tsx``（docs/RUNNER.md §2）。"""
        cached = self._NODE_FLAGS_CACHE.get(node)
        if cached is not None:
            return cached
        flags: list[str] = []
        try:
            out = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=20).stdout.strip()
            m = re.search(r"v(\d+)\.(\d+)\.(\d+)", out)
            if m and (int(m.group(1)), int(m.group(2))) < (22, 18):
                flags = ["--import", "tsx"]
        except (OSError, subprocess.SubprocessError, ValueError):
            flags = []
        self._NODE_FLAGS_CACHE[node] = flags
        return flags

    API_KEY_ENV = "CYBER_FACTORY_API_KEY"

    def api_key(self) -> str:
        """模型凭据：``models.api_key`` 或环境变量 ``CYBER_FACTORY_API_KEY`` / ``CF_API_KEY``；只经子进程 env 传递。

        混合形态下容器内的 worker 读不到宿主的 ``auth.json`` / ``models.json`` 凭据，最后一道回落是宿主 ``models.json`` 中
        该 provider 的 ``apiKey``（与宿主形态下 worker 使用的"已存储凭据"相同，仍只经 ``exec -e`` 透传）。
        """
        key = str(self.config.get("models.api_key") or os.environ.get(self.API_KEY_ENV) or os.environ.get("CF_API_KEY") or "")
        if not key and self.dev_env is not None:
            key = self.dev_env.stored_api_key(str(self.model_cfg.get("provider", "")))
        return key

    def worker_env(self) -> dict[str, str]:
        """子进程环境：宿主环境 + 调用方覆盖 + 凭据（``CYBER_FACTORY_API_KEY``）。"""
        env = self._base_env()
        if self.env:
            env.update(self.env)
        key = self.api_key()
        if key:
            env[self.API_KEY_ENV] = key
        return env

    def write_worker_config(self) -> Path:
        """写 worker 启动配置（``--config``），内容为该会话的模型与路径。

        只写非机密字段：工作目录会挂载给 agent 容器（§11），任何落在 ``task_dir`` 下的文件都必须视为可被 agent 读到。
        混合形态下写的是容器路径的副本（``prompts_dir`` / ``allowed_outside_paths`` 映射到容器内挂载路径）。
        """
        in_dind = self.dev_env is not None
        map_path = (lambda p: self.dev_env.to_container(p)) if in_dind else (lambda p: str(p))
        # 字段与 runner/agent_worker.ts loadConfig() 一致；prompts_dir 必须是绝对路径（容器内进程看到的是容器路径）
        # compose_project 与提示词里的 `compose 项目名：` 同源（Config.compose_project），agent 读不到本文件，guard 用它做严格校验
        payload: dict[str, Any] = {
            "provider": self.model_cfg.get("provider", ""),
            "model": self.model_cfg.get("model", ""),
            "thinking": self.model_cfg.get("thinking", "medium"),
            "prompts_dir": map_path(self.config.agents_dir.resolve()),
            "task_id": self.task_id,
            # 编排器算好的 compose 项目名（与门禁 / 清理同源）：guard 对 builder / validator / hardener 要求 -p 与它完全相等
            "compose_project": self.config.compose_project(self.task_id),
        }
        proxy = str(self.config.get("docker.proxy", "") or "")
        if proxy and proxy != "...":
            payload["proxy"] = _proxy_for_container(proxy) if in_dind else proxy
        web_search_url = self.config.get("runner.web_search_url")
        if web_search_url:
            payload["web_search_url"] = str(web_search_url)
        # bash 工具的缺省超时（秒）：未配置时不写，runner 用自己的缺省值（factory_guard.DEFAULT_BASH_TIMEOUT_SEC）
        bash_timeout = self.config.get("runner.bash_default_timeout_sec")
        if isinstance(bash_timeout, (int, float)) and not isinstance(bash_timeout, bool) and bash_timeout > 0:
            payload["bash_default_timeout_sec"] = float(bash_timeout)
        # 无进展超时（秒）：缺省 300，总是写入（含 <= 0 关闭值），runner 不再依赖自身的隐式缺省
        payload["stall_timeout_sec"] = float(self.config.stall_timeout_sec)
        # 宿主模式下的只读补充：bash 路径规则 3 额外放行仓库 templates/（DinD 内不可达时 agent 用 .factory/templates/）
        templates_dir = self.config.templates_dir
        payload["allowed_outside_paths"] = [map_path(templates_dir.resolve())] if templates_dir.is_dir() else []
        self.worker_config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.worker_config_path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        return self.worker_config_path

    def _host_path(self, value: Any) -> Path | None:
        """worker 报告的路径 → 宿主路径：容器内绝对路径按挂载关系映射回宿主；相对路径相对 task dir。

        必须先对**字符串**做映射：Windows 上 ``Path('/factory/...')`` 不是绝对路径，会被当成当前盘符下的路径。
        """
        if not value:
            return None
        if self.dev_env is not None:
            mapped = self.dev_env.to_host(str(value))
            if mapped is not None:
                return mapped
        return _resolve_path(value, self.task_dir)

    # ------------------------------------------------------------------ 属性
    @property
    def model(self) -> dict[str, Any]:
        return dict(self.model_cfg)

    @property
    def usage(self) -> Usage:
        return self._usage

    @property
    def alive(self) -> bool:
        return self.proc is not None and self.proc.returncode is None

    @property
    def pid(self) -> int | None:
        return self.proc.pid if self.proc else None

    @property
    def transcript_path(self) -> Path:
        return self.session_dir / "transcript.jsonl"

    @property
    def default_timeout(self) -> float:
        return self.config.agent_timeout(self.agent.value)

    # ------------------------------------------------------------------ 生命周期
    def _pipe_broken(self) -> bool:
        """进程已退出、stdout 已 EOF、ready 未收到或 stdin 正在关闭（比 self.alive 可靠）。"""
        if self.proc is None or self.proc.returncode is not None or self._broken or self._stdout_closed or self._closed or not self.ready:
            return True
        stdin = self.proc.stdin
        if stdin is None:
            return True
        is_closing = getattr(stdin, "is_closing", None)
        return bool(is_closing()) if callable(is_closing) else False

    async def start(self) -> None:
        if self.alive and self.ready and not self._closed and not self._broken and not self._stdout_closed:
            return
        # 旧进程若还在或遗留了 reader/stderr 任务，先完整 shutdown 再覆盖 self.proc，防止旧任务回调污染新进程
        if self.proc is not None:
            await self.shutdown()
        self._closed = False
        self._broken = False
        self._stdout_closed = False
        self.ready = False
        self._last_stderr.clear()
        self.write_worker_config()
        env = self.worker_env()
        self._exec_id = DevEnv.new_exec_id()
        if self.dev_env is not None:
            # 混合形态：确保容器内 runner 就绪（首次会同步源码 / npm ci），再把容器内命令封装为 docker compose exec
            await self.dev_env.ensure_runner()
            pass_env = [self.API_KEY_ENV] if env.get(self.API_KEY_ENV) else []
            self.host_command = self.dev_env.wrap(self.command, exec_id=self._exec_id, pass_env=pass_env, pidfile=True)
            cwd = str(self.dev_env.cwd)
        else:
            self.host_command = list(self.command)
            cwd = str(self.cwd)
        logger.info("[%s] 启动 worker（%s）: %s", self.log_tag, self.exec_location, " ".join(self.host_command))
        loop = asyncio.get_running_loop()
        self._ready_event = asyncio.Event()
        self._pending = None
        self.proc = await asyncio.create_subprocess_exec(
            *self.host_command,
            cwd=cwd,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            limit=64 * 1024 * 1024,
        )
        proc = self.proc
        self._reader_task = loop.create_task(self._read_stdout(proc), name=f"{self.agent.value}-stdout")
        self._stderr_task = loop.create_task(self._read_stderr(proc), name=f"{self.agent.value}-stderr")
        # 先给子进程 0.5s 暴露"启动后立即退出"的明显错误，再等 ready
        try:
            await asyncio.wait_for(asyncio.shield(proc.wait()), timeout=0.5)
        except TimeoutError:
            pass
        if proc.returncode is not None or self._stdout_closed:
            await self.shutdown()
            tail = "\n".join(self._last_stderr[-5:])
            raise RuntimeError(f"worker 进程启动后立即退出（code={proc.returncode}）: {' '.join(self.host_command)}\n{tail}")
        # 确认收到 ready 之后才允许发送 prompt（真实 agent_worker.ts 在监听 stdin 前发出 ready）
        ready_timeout = float(self.config.get("runner.ready_timeout_sec", 60) or 60)
        try:
            await asyncio.wait_for(asyncio.shield(self._ready_event.wait()), timeout=ready_timeout)
        except TimeoutError:
            await self.shutdown()
            raise RuntimeError(f"worker 启动后 {ready_timeout:g}s 内未收到 ready: {' '.join(self.host_command)}") from None
        if not self.ready or proc.returncode is not None or self._stdout_closed:
            await self.shutdown()
            tail = "\n".join(self._last_stderr[-5:])
            raise RuntimeError(f"worker 收到 ready 前已退出或关闭 stdout（code={proc.returncode}）: {tail}")

    def _base_env(self) -> dict[str, str]:
        import os

        return dict(os.environ)

    async def _read_stdout(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stdout
        try:
            async for raw in proc.stdout:
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    logger.debug("[%s] 非 JSON 行: %s", self.agent.value, line[:200])
                    continue
                if self.proc is proc:  # 只处理当前代进程的协议消息，忽略已重建旧进程的迟到数据
                    self._dispatch(msg)
        except Exception as exc:  # pragma: no cover - 进程被杀时的读异常
            logger.debug("[%s] stdout 读取结束: %s", self.agent.value, exc)
        finally:
            if self.proc is proc:
                self._stdout_closed = True
                self._broken = True
                if self._ready_event is not None:
                    self._ready_event.set()  # 唤醒可能在等 ready 的 start()，让它立刻失败而不是白等超时
                self._finish_pending(Settled(status="crashed", agent=self.agent.value, error="worker stdout closed"))

    async def _read_stderr(self, proc: asyncio.subprocess.Process) -> None:
        assert proc.stderr
        try:
            async for raw in proc.stderr:
                line = raw.decode("utf-8", errors="replace").rstrip()
                if not line:
                    continue
                if self.proc is proc:
                    self._last_stderr.append(line)
                    del self._last_stderr[:-50]
                logger.warning("[%s] worker stderr: %s", self.log_tag, line[:500])
        except Exception as exc:  # pragma: no cover
            logger.debug("[%s] stderr 读取结束: %s", self.agent.value, exc)

    def _dispatch(self, msg: dict[str, Any]) -> None:
        kind = msg.get("type")
        if kind == "event":
            self._events += 1
            event_kind = msg.get("kind")
            if event_kind == "guard_block":
                self.guard_blocks += 1
                logger.info("[%s] guard_block: %s (%s)", self.log_tag, msg.get("reason", ""), msg.get("tool", ""))
            elif event_kind == "guard_terminate":
                self.guard_terminated = True
                logger.warning("[%s] guard_terminate: %s (%s)", self.log_tag, msg.get("reason", ""), msg.get("tool", ""))
            # usage 事件只用于观察：成本以 settled.turn_usage 为准，避免重复累计
            if self.on_event:
                try:
                    self.on_event(msg)
                except Exception as exc:  # 回调异常不影响协议
                    logger.warning("on_event 回调异常: %s", exc)
            return
        if kind == "ready":
            self.ready = True
            self._broken = False
            self._stdout_closed = False
            if self._ready_event is not None:
                self._ready_event.set()
            self.ready_info = {k: msg.get(k) for k in ("pid", "model", "tools")}
            logger.info("[%s] worker ready: %s", self.log_tag, msg.get("model", ""))
            return
        if kind == "log":
            level = str(msg.get("level", "info")).lower()
            log_fn = logger.error if level == "error" else logger.warning if level == "warn" else logger.debug
            log_fn("[%s] worker: %s", self.agent.value, msg.get("message", ""))
            return
        if kind == "settled":
            self._usage.add(msg.get("turn_usage") or msg.get("usage"))
            self._finish_pending(
                Settled(
                    status=str(msg.get("status", "continue")),
                    agent=self.agent.value,
                    res_xml=self._host_path(msg.get("res_xml")),
                    last_text=str(msg.get("last_text", "") or ""),
                    usage=dict(msg.get("turn_usage") or msg.get("usage") or {}),
                    session_usage=dict(msg["usage"]) if isinstance(msg.get("usage"), dict) else None,
                    error=msg.get("error"),
                    target_file=msg.get("target_file"),
                    reason=msg.get("reason"),
                    turn=int(msg.get("turn", 0) or 0),
                    aborted=bool(msg.get("aborted", False)),
                    guard_terminated=self.guard_terminated,
                    protocol_error=msg.get("protocol_error"),
                    status_source=str(msg.get("status_source") or "literal"),
                )
            )
            return
        logger.debug("[%s] 未知消息: %s", self.agent.value, str(msg)[:200])

    def _finish_pending(self, settled: Settled) -> None:
        if self._pending and not self._pending.done():
            self._pending.set_result(settled)
        self._pending = None

    async def _send(self, payload: dict[str, Any]) -> None:
        if not self.alive or not self.proc or not self.proc.stdin:
            raise ConnectionError("worker 未运行")
        data = json.dumps(payload, ensure_ascii=False) + "\n"
        self.proc.stdin.write(data.encode("utf-8"))
        await self.proc.stdin.drain()

    # ------------------------------------------------------------------ 交互
    async def prompt(self, text: str, timeout: float | None = None) -> Settled:
        """发送一轮 prompt 并等待 ``settled``；超时执行 abort → 等待 → kill。

        入口处不依赖可能滞后的 ``self.alive``：发现进程退出、stdout EOF、未 ready 或 stdin 关闭时，
        先完整 ``shutdown()`` 旧实例（清理任务与 pending future），再 ``start()`` 新进程并等到 ready 才发送。
        """
        if self.proc is None:
            await self.start()
        elif self._pipe_broken():
            logger.warning(
                "[%s] 检测到 worker 已退出或管道断开（returncode=%s, stdout_closed=%s, broken=%s），shutdown 后重建",
                self.log_tag, self.proc.returncode, self._stdout_closed, self._broken,
            )
            await self.start()  # start() 在替换 self.proc 前会先完整 shutdown 旧实例并清理任务 / pending
        assert self.proc
        loop = asyncio.get_running_loop()
        pending: asyncio.Future = loop.create_future()
        self._pending = pending
        self.guard_terminated = False  # 每轮重置
        started = time.monotonic()
        try:
            try:
                await self._send({"type": "prompt", "text": text})
            except OSError as exc:  # 包含 ConnectionResetError / BrokenPipeError / ConnectionError
                self._broken = True
                if self.proc is not None and self.proc.stdin is not None:
                    try:
                        self.proc.stdin.close()
                    except Exception:  # pragma: no cover - 关闭已断管道时的防御性兜底
                        pass
                return Settled(status="crashed", agent=self.agent.value, error=f"发送 prompt 失败: {exc}")
            limit = timeout if timeout is not None else self.default_timeout
            try:
                settled = await asyncio.wait_for(asyncio.shield(pending), timeout=limit)
            except TimeoutError:
                elapsed = time.monotonic() - started
                logger.warning("[%s] 会话超时（%.0fs），发送 abort", self.log_tag, elapsed)
                settled = await self._abort_and_wait()
                settled.status = "timeout"
                settled.timed_out = True
                settled.duration_sec = time.monotonic() - started
                settled.error = settled.error or f"timeout after {limit}s"
                return settled
            settled.duration_sec = time.monotonic() - started
            return settled
        finally:
            if self._pending is pending:
                self._pending = None

    async def _abort_and_wait(self) -> Settled:
        """abort → 等待 grace 秒 → kill。返回最后的 settled（可能为 timeout 占位）。"""
        grace = self.config.abort_grace_sec
        loop = asyncio.get_running_loop()
        pending = self._pending or loop.create_future()
        self._pending = pending
        try:
            await self._send({"type": "abort"})
        except (ConnectionError, BrokenPipeError) as exc:
            logger.warning("[%s] abort 发送失败: %s", self.log_tag, exc)
        try:
            settled = await asyncio.wait_for(asyncio.shield(pending), timeout=grace)
            logger.info("[%s] worker 在 abort 后 %.0fs 内结束", self.log_tag, grace)
            return settled
        except TimeoutError:
            logger.warning("[%s] abort 后 %.0fs 仍未结束，执行 kill", self.log_tag, grace)
            await self.kill()
            return Settled(status="timeout", agent=self.agent.value, timed_out=True)

    async def abort(self) -> None:
        if self.alive:
            try:
                await self._send({"type": "abort"})
            except (ConnectionError, BrokenPipeError) as exc:
                logger.debug("[%s] abort 失败: %s", self.agent.value, exc)

    async def kill(self) -> None:
        if self.proc and self.proc.returncode is None:
            if self.dev_env is not None:
                # 先结束容器内的整棵进程树（worker 的 bash 工具可能还挂着 docker compose 等子进程），再结束宿主侧客户端
                try:
                    await self.dev_env.kill(self._exec_id)
                except Exception as exc:  # noqa: BLE001 - 结束失败也要继续结束宿主进程
                    logger.warning("[%s] 结束容器内的 worker 失败: %s", self.log_tag, exc)
            try:
                self.proc.kill()
            except ProcessLookupError:
                pass
            await self.proc.wait()
        self._finish_pending(Settled(status="timeout", agent=self.agent.value, timed_out=True, error="killed"))

    async def shutdown(self) -> None:
        """结束会话并完整清理：发送 shutdown，等待 5 秒，否则 kill；无论进程是否已退出都清理任务与 pending future。"""
        self._closed = True
        try:
            if self.proc is not None and self.proc.returncode is None:
                try:
                    await self._send({"type": "shutdown"})
                except OSError:
                    pass
                try:
                    await asyncio.wait_for(asyncio.shield(self.proc.wait()), timeout=5)
                except TimeoutError:
                    await self.kill()
            if self.proc is not None and self.proc.stdin is not None:
                try:
                    self.proc.stdin.close()
                except Exception:  # pragma: no cover
                    pass
        finally:
            # 先唤醒可能遗留的 pending future，再收尾 reader / stderr 任务（孙进程握着管道未 EOF 时主动取消并等待取消完成）
            self._finish_pending(Settled(status="crashed", agent=self.agent.value, error="worker shutdown"))
            self._pending = None
            await self._drain_tasks()
            # 进程被外部强杀（stdout EOF 但 transport 未走正常 close）时显式关闭子进程 transport，避免底层管道泄漏告警
            transport = getattr(self.proc, "_transport", None) if self.proc is not None else None
            if transport is not None:
                try:
                    transport.close()
                except Exception:  # pragma: no cover
                    pass
            self.ready = False

    async def _drain_tasks(self) -> None:
        tasks = [t for t in (self._reader_task, self._stderr_task) if t is not None]
        if tasks:
            _done, pending = await asyncio.wait(tasks, timeout=2)
            for t in pending:
                t.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        self._reader_task = self._stderr_task = None

    async def close(self) -> None:
        await self.shutdown()

    def __repr__(self) -> str:  # pragma: no cover
        return f"PiWorker(agent={self.agent.value}, pid={self.pid}, alive={self.alive})"


class PiWorkerFactory:
    """为每个 (agent, task_dir) 创建 :class:`PiWorker`。

    ``docker.mode: hybrid-dind`` 时持有共享的 :class:`DevEnv`，builder / validator / hardener 的 worker 在容器内运行，
    其余 agent 的 worker 在宿主运行（与 ``PiWorker(dev_env=None)`` 相同）。
    """

    def __init__(self, config: Config, **worker_kwargs: Any):
        self.config = config
        self.worker_kwargs = worker_kwargs
        self.dev_env: DevEnv | None = None
        if config.hybrid:
            self.dev_env = worker_kwargs.pop("dev_env", None) or DevEnv(config)
        elif "dev_env" in worker_kwargs:
            self.dev_env = worker_kwargs.pop("dev_env")

    def create(self, agent: AgentType, task_dir: Path, state: TaskStateData | None = None) -> Worker:
        task_id = (state.task_id if state is not None and state.task_id else "") or task_dir.name
        return PiWorker(self.config, agent, task_dir, task_id=task_id, dev_env=self.dev_env, **self.worker_kwargs)


def _proxy_for_container(proxy: str) -> str:
    """宿主本地代理地址（``127.0.0.1`` / ``localhost``）在容器内应改为 ``host.docker.internal``（dev-env 已加 host-gateway 映射）。"""
    return re.sub(r"(://)(127\.0\.0\.1|localhost)([:/])", r"\1host.docker.internal\3", proxy)


# =============================================================================
# 测试 / 演示用 worker
# =============================================================================


class FakeWorker:
    """可脚本化的假 worker。

    ``script`` 为每轮 prompt 的返回：列表按轮次取（最后一项重复），``callable(self, text)``
    按轮计算，``str`` / ``dict`` / :class:`Settled` 直接返回。``latency`` 模拟耗时（配合超时测试）。
    ``pause`` 结果会写出到 ``<agent>-res.xml``，以便编排器的 XML 解析路径被真实覆盖。
    """

    def __init__(
        self,
        agent: AgentType,
        task_dir: Path,
        script: list[SettledLike] | SettledLike | PromptHandler | None = None,
        *,
        latency: float = 0.0,
        usage: dict[str, Any] | None = None,
        write_xml: bool = True,
        on_prompt: Callable[[FakeWorker, str], None] | None = None,
    ):
        self.agent = agent
        self.task_dir = Path(task_dir)
        self.script = script
        self.latency = latency
        self.default_usage = usage
        self.write_xml = write_xml
        self.extra_on_prompt = on_prompt
        self.prompts: list[str] = []
        self.turn = 0
        self._usage = Usage()
        self.model_cfg: dict[str, Any] = {"provider": "fake", "model": "fake-model", "thinking": "none"}
        self.started = False
        self.aborted = 0
        self.killed = False
        self.closed = False
        self.lifecycle: list[tuple[str, float, str]] = []  # (start / shutdown / prompt, monotonic_ts, 文本或空串)，测试断言恢复顺序用
        self.session_dir = self.task_dir / ".factory" / "agents" / agent.value
        # 并发统计（用于测试每类 agent 的并发上限）；active 变化时回调 on_active
        self.active = 0
        self.on_active: Callable[[FakeWorker], None] | None = None

    @property
    def model(self) -> dict[str, Any]:
        return dict(self.model_cfg)

    @property
    def usage(self) -> Usage:
        return self._usage

    @property
    def alive(self) -> bool:
        return self.started and not self.closed

    @property
    def transcript_path(self) -> Path:
        return self.session_dir / "transcript.jsonl"

    async def start(self) -> None:
        self.started = True
        self.closed = False
        self.lifecycle.append(("start", time.monotonic(), ""))
        self.session_dir.mkdir(parents=True, exist_ok=True)

    async def prompt(self, text: str, timeout: float | None = None) -> Settled:
        if not self.alive:
            await self.start()
        self.prompts.append(text)
        self.lifecycle.append(("prompt", time.monotonic(), text))
        started = time.monotonic()
        self.active += 1
        if self.on_active:
            self.on_active(self)
        try:
            if self.latency:
                await asyncio.sleep(self.latency)
            raw = self._next(text)
            if asyncio.iscoroutine(raw):
                raw = await raw
            settled = normalize_settled(self.agent, raw, self.task_dir, started)
            self.turn += 1
            usage = settled.usage or (dict(self.default_usage) if self.default_usage else {"input_tokens": 100, "output_tokens": 20})
            self._usage.add(usage)
            settled.usage = usage
            if self.write_xml:
                self._write_xml(settled)
                self._write_judger_artifacts(settled)
            self._append_transcript(text, settled)
            return settled
        finally:
            self.active -= 1

    def _write_judger_artifacts(self, settled: Settled) -> None:
        """模拟 runner 的 judger 落盘：``review.md`` = <message>，``plan.json`` = <plan>。

        与 ``runner/agent_worker.ts`` 的 ``writeJudgerArtifacts`` 一致：JSON 非法 / 缺 steps 时写 ``steps=[] + _error``；
        结构不合约法 A 的 ``<plan>`` 契约（``gates.plan_contract``：contains 必须逐字引用题面且带 source、``<...>`` 占位符、
        ``{{name}}`` 必须有更早步骤的 extract 等）同样写 ``_error``，编排器据此重跑 Judger。
        """
        if self.agent is not AgentType.JUDGER:
            return
        from gates.plan_contract import apply_validation, public_texts, validate_plan

        agent_dir = self.session_dir
        agent_dir.mkdir(parents=True, exist_ok=True)
        (agent_dir / "review.md").write_text(((settled.last_text or "").strip() + "\n"), encoding="utf-8")
        plan = settled.reason or ""
        doc: dict[str, Any]
        if not plan.strip():
            doc = {"steps": [], "_error": "<result> 缺少 <plan>"}
        else:
            try:
                parsed = json.loads(plan)
            except json.JSONDecodeError:
                doc = {"steps": [], "_error": "<plan> 不是合法 JSON", "_raw": plan}
            else:
                if not isinstance(parsed, dict) or not isinstance(parsed.get("steps"), list):
                    doc = {"steps": [], "_error": "<plan> 缺少 steps 数组"}
                else:
                    doc = apply_validation(parsed, validate_plan(parsed, public_texts=public_texts(self.task_dir)))
        (agent_dir / "plan.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    def _append_transcript(self, text: str, settled: Settled) -> None:
        """模拟 runner 的 transcript.jsonl 落盘（§9.2），便于测试导出。"""
        try:
            self.transcript_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.transcript_path, "a", encoding="utf-8", newline="\n") as fh:
                fh.write(json.dumps({"role": "user", "text": text[:2000]}, ensure_ascii=False) + "\n")
                fh.write(json.dumps({"role": "assistant", "status": settled.status, "text": settled.last_text[:2000]}, ensure_ascii=False) + "\n")
        except OSError:
            pass

    def _next(self, text: str) -> SettledLike:
        if self.extra_on_prompt:
            self.extra_on_prompt(self, text)
        script = self.script
        if callable(script):
            return script(self, text)
        if isinstance(script, list):
            if not script:
                return None
            idx = min(self.turn, len(script) - 1)
            item = script[idx]
            if callable(item):
                return item(self, text)
            return item
        return script

    def _write_xml(self, settled: Settled) -> None:
        status = settled.status if settled.status in ("continue", "pause", "error") else "error"
        processor = FeedbackProcessor(self.task_dir)
        target = settled.target_file if status == "pause" else None
        reason = settled.reason if status == "pause" else None
        processor.create_sample_result_xml(
            self.agent,
            status=status,
            message=settled.last_text or None,
            target_file=target or ("instruction.md" if status == "pause" else None),
            reason=reason or ("需要上游修复" if status == "pause" else None),
        )
        settled.res_xml = processor.result_path(self.agent)

    async def abort(self) -> None:
        self.aborted += 1

    async def shutdown(self) -> None:
        self.closed = True
        self.lifecycle.append(("shutdown", time.monotonic(), ""))

    async def kill(self) -> None:
        self.killed = True
        self.closed = True


class FakeWorkerFactory:
    """按 agent 分配脚本的 :class:`WorkerFactory`。

    ``scripts[agent]`` 可以是列表 / 字符串 / callable，与 :class:`FakeWorker.script` 相同；
    未配置的 agent 默认返回 ``continue``。
    ``latencies[agent]`` 指定模拟耗时。
    """

    def __init__(
        self,
        scripts: dict[str, list[SettledLike] | SettledLike | PromptHandler] | None = None,
        *,
        latencies: dict[str, float] | None = None,
        usage: dict[str, dict[str, Any]] | None = None,
        write_xml: bool = True,
    ):
        self.scripts = dict(scripts or {})
        self.latencies = dict(latencies or {})
        self.usage = dict(usage or {})
        self.write_xml = write_xml
        self.created: list[FakeWorker] = []
        self.on_create: Callable[[FakeWorker], None] | None = None
        # 全局并发统计（按 agent）
        self.concurrent: dict[str, int] = {}
        self.peak: dict[str, int] = {}

    def create(self, agent: AgentType, task_dir: Path, state: TaskStateData | None = None) -> Worker:
        worker = FakeWorker(
            agent,
            task_dir,
            self.scripts.get(agent.value),
            latency=self.latencies.get(agent.value, 0.0),
            usage=self.usage.get(agent.value),
            write_xml=self.write_xml,
        )
        worker.on_active = self._track
        self.created.append(worker)
        if self.on_create:
            self.on_create(worker)
        return worker

    def _track(self, worker: FakeWorker) -> None:
        name = worker.agent.value
        total = sum(w.active for w in self.created if w.agent.value == name)
        self.concurrent[name] = total
        if total > self.peak.get(name, 0):
            self.peak[name] = total

    def reset(self) -> None:
        self.created.clear()
        self.concurrent.clear()
        self.peak.clear()


__all__ = [
    "FakeWorker",
    "FakeWorkerFactory",
    "PiWorker",
    "PiWorkerFactory",
    "Settled",
    "SettledLike",
    "Worker",
    "WorkerFactory",
    "normalize_settled",
]
