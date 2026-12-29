"""pi worker 子进程管理（替代上游 ``agent_runner.py``，ARCHITECTURE.md §9）。

- :class:`Worker` 协议 + :class:`PiWorker`（真实，``node runner/agent_worker.ts``）+ :class:`FakeWorker`（测试）。
- JSON-lines 协议（§9.2）::

      Python ──▶ {"type":"prompt","text":"..."}      # 可多次发送，同一会话
      Worker ──▶ {"type":"event","kind":"tool_call"|"text_delta"|"agent_settled"|"usage", ...}
      Worker ──▶ {"type":"settled","status":"continue|pause|error","res_xml":"<path>","last_text":"...","usage":{...}}
      Python ──▶ {"type":"abort"} / {"type":"shutdown"}

- 超时：``abort`` → 等待 ``abort_grace_sec``（默认 10 秒）→ ``kill``；记为一次失败（由编排器计重试）。
- 会话常驻：一个 ``PiWorker`` 对应一个会话进程，直到该题结束（``shutdown``）。
- 成本统计：累计 ``usage`` 事件与 ``settled.usage``。

危险命令拦截、路径边界与盲建由 ``runner/factory_guard.ts`` 在 worker 内强制（§9.3），本模块不重复实现。
"""

from __future__ import annotations

import asyncio
import json
import logging
import shutil
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional, Protocol, Union, runtime_checkable

from .config import Config
from .feedback_processor import FeedbackProcessor
from .models import DOCKER_AGENTS, AgentType, Settled, TaskStateData, Usage

logger = logging.getLogger(__name__)

SettledLike = Union[Settled, dict[str, Any], str, None]
PromptHandler = Callable[["FakeWorker", str], Union[SettledLike, Awaitable[SettledLike]]]


@runtime_checkable
class Worker(Protocol):
    """编排器与一个 agent 会话交互所需的最小接口。"""

    agent: AgentType
    task_dir: Path

    async def start(self) -> None: ...

    async def prompt(self, text: str, timeout: Optional[float] = None) -> Settled: ...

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

    def create(self, agent: AgentType, task_dir: Path, state: Optional[TaskStateData] = None) -> Worker: ...


def normalize_settled(agent: AgentType, raw: SettledLike, task_dir: Path, started: float) -> Settled:
    """把各种形态的返回值统一为 :class:`Settled`。"""
    if isinstance(raw, Settled):
        settled = raw
    elif isinstance(raw, dict):
        data = dict(raw)
        status = str(data.pop("status", data.pop("type", "continue")))
        res_xml = data.pop("res_xml", None)
        settled = Settled(
            status=status,
            agent=agent.value,
            res_xml=_resolve_path(res_xml, task_dir),
            last_text=str(data.pop("last_text", "") or ""),
            usage=dict(data.pop("usage", {}) or {}),
            timed_out=bool(data.pop("timed_out", False)),
            error=data.pop("error", None),
            target_file=data.pop("target_file", None),
            reason=data.pop("reason", None),
        )
    elif isinstance(raw, str):
        settled = Settled(status=raw, agent=agent.value)
    elif raw is None:
        settled = Settled(status="continue", agent=agent.value)
    else:
        settled = Settled(status=str(raw), agent=agent.value)
    settled.duration_sec = time.monotonic() - started
    return settled


def _resolve_path(value: Any, task_dir: Path) -> Optional[Path]:
    if not value:
        return None
    p = Path(str(value))
    return p if p.is_absolute() else task_dir / p


# =============================================================================
# 真实 worker
# =============================================================================


class PiWorker:
    """一个 ``node runner/agent_worker.ts`` 子进程 = 一个 pi 会话。"""

    READY_TIMEOUT_DEFAULT = 120.0

    def __init__(
        self,
        config: Config,
        agent: AgentType,
        task_dir: Path,
        *,
        command: Optional[list[str]] = None,
        cwd: Optional[Path] = None,
        env: Optional[dict[str, str]] = None,
        on_event: Optional[Callable[[dict[str, Any]], None]] = None,
        startup_timeout: Optional[float] = None,
    ):
        self.config = config
        self.agent = agent
        self.task_dir = Path(task_dir)
        self.command = list(command) if command else self._render_command()
        self.cwd = Path(cwd) if cwd else config.repo_root
        self.env = env
        self.on_event = on_event
        self.startup_timeout = startup_timeout if startup_timeout is not None else float(
            config.get("orchestrator.worker_startup_timeout_sec", self.READY_TIMEOUT_DEFAULT)
        )
        self.proc: Optional[asyncio.subprocess.Process] = None
        self._pending: Optional[asyncio.Future] = None
        self._reader_task: Optional[asyncio.Task] = None
        self._stderr_task: Optional[asyncio.Task] = None
        self._closed = False
        self._usage = Usage()
        self._events = 0
        self._last_stderr: list[str] = []
        self.model_cfg = config.agent_model(agent.value)
        self.session_dir = self.task_dir / ".factory" / "agents" / agent.value
        self.worker_config_path = self.session_dir / "worker-config.json"

    # ------------------------------------------------------------------ 配置
    def _render_command(self) -> list[str]:
        template = list(self.config.get("runner.command", []) or [])
        script = Path(str(self.config.get("runner.script", "runner/agent_worker.ts")))
        if not script.is_absolute():
            script = self.config.repo_root / script
        self.worker_config_path.parent.mkdir(parents=True, exist_ok=True)
        values = {
            "script": str(script),
            "agent": self.agent.value,
            "task_dir": str(self.task_dir),
            "config": str(self.worker_config_path),
            "node": shutil.which("node") or "node",
        }
        cmd = []
        for i, part in enumerate(template):
            rendered = part
            for key, val in values.items():
                rendered = rendered.replace("{" + key + "}", val)
            cmd.append(rendered)
        if not cmd:
            cmd = [values["node"], values["script"], "--agent", values["agent"], "--task-dir", values["task_dir"], "--config", values["config"]]
        return cmd

    def write_worker_config(self) -> Path:
        """写 worker 启动配置（``--config``），内容为该会话的模型与路径。"""
        payload = {
            "agent": self.agent.value,
            "task_dir": str(self.task_dir),
            "provider": self.model_cfg.get("provider", ""),
            "model": self.model_cfg.get("model", ""),
            "thinking": self.model_cfg.get("thinking", "medium"),
            "prompt_file": str(self.config.agents_dir / self.config.agent_prompt_file(self.agent.value)),
            "repo_root": str(self.config.repo_root),
            "docker": self.agent in DOCKER_AGENTS,
        }
        self.worker_config_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.worker_config_path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
        return self.worker_config_path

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
    def pid(self) -> Optional[int]:
        return self.proc.pid if self.proc else None

    @property
    def transcript_path(self) -> Path:
        return self.session_dir / "transcript.jsonl"

    @property
    def default_timeout(self) -> float:
        return self.config.agent_timeout(self.agent.value)

    # ------------------------------------------------------------------ 生命周期
    async def start(self) -> None:
        if self.alive:
            return
        self._closed = False
        self.write_worker_config()
        env = None
        if self.env:
            env = dict(**{k: v for k, v in self._base_env().items()}, **self.env)
        logger.info("[%s] 启动 worker: %s", self.agent.value, " ".join(self.command))
        self.proc = await asyncio.create_subprocess_exec(
            *self.command,
            cwd=str(self.cwd),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            limit=64 * 1024 * 1024,
        )
        loop = asyncio.get_running_loop()
        self._pending = None
        self._reader_task = loop.create_task(self._read_stdout(), name=f"{self.agent.value}-stdout")
        self._stderr_task = loop.create_task(self._read_stderr(), name=f"{self.agent.value}-stderr")
        # 若进程立刻退出（命令错误等），给出明确错误（最多等待 0.5 秒，不影响正常启动）
        try:
            await asyncio.wait_for(asyncio.shield(self.proc.wait()), timeout=0.5)
        except asyncio.TimeoutError:
            pass
        if self.proc.returncode is not None:
            await self._drain_tasks()
            tail = "\n".join(self._last_stderr[-5:])
            raise RuntimeError(f"worker 进程启动后立即退出（code={self.proc.returncode}）: {' '.join(self.command)}\n{tail}")

    def _base_env(self) -> dict[str, str]:
        import os

        return dict(os.environ)

    async def _read_stdout(self) -> None:
        assert self.proc and self.proc.stdout
        try:
            async for raw in self.proc.stdout:
                line = raw.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    msg = json.loads(line)
                except json.JSONDecodeError:
                    logger.debug("[%s] 非 JSON 行: %s", self.agent.value, line[:200])
                    continue
                self._dispatch(msg)
        except Exception as exc:  # pragma: no cover - 进程被杀时的读异常
            logger.debug("[%s] stdout 读取结束: %s", self.agent.value, exc)
        finally:
            self._finish_pending(Settled(status="crashed", agent=self.agent.value, error="worker stdout closed"))

    async def _read_stderr(self) -> None:
        assert self.proc and self.proc.stderr
        try:
            async for raw in self.proc.stderr:
                line = raw.decode("utf-8", errors="replace").rstrip()
                if not line:
                    continue
                self._last_stderr.append(line)
                del self._last_stderr[:-50]
                logger.warning("[%s] worker stderr: %s", self.agent.value, line[:500])
        except Exception as exc:  # pragma: no cover
            logger.debug("[%s] stderr 读取结束: %s", self.agent.value, exc)

    def _dispatch(self, msg: dict[str, Any]) -> None:
        kind = msg.get("type")
        if kind == "event":
            self._events += 1
            if msg.get("kind") == "usage":
                self._usage.add(msg.get("usage"))
            if self.on_event:
                try:
                    self.on_event(msg)
                except Exception as exc:  # 回调异常不影响协议
                    logger.warning("on_event 回调异常: %s", exc)
            return
        if kind == "ready":
            logger.info("[%s] worker ready: %s", self.agent.value, msg.get("model", ""))
            return
        if kind == "settled":
            self._usage.add(msg.get("usage"))
            self._finish_pending(
                Settled(
                    status=str(msg.get("status", "continue")),
                    agent=self.agent.value,
                    res_xml=_resolve_path(msg.get("res_xml"), self.task_dir),
                    last_text=str(msg.get("last_text", "") or ""),
                    usage=dict(msg.get("usage") or {}),
                    error=msg.get("error"),
                    target_file=msg.get("target_file"),
                    reason=msg.get("reason"),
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
    async def prompt(self, text: str, timeout: Optional[float] = None) -> Settled:
        """发送一轮 prompt 并等待 ``settled``；超时执行 abort → 等待 → kill。"""
        if not self.alive:
            await self.start()
        assert self.proc
        loop = asyncio.get_running_loop()
        self._pending = loop.create_future()
        started = time.monotonic()
        try:
            await self._send({"type": "prompt", "text": text})
        except (ConnectionError, BrokenPipeError) as exc:
            self._pending = None
            return Settled(status="crashed", agent=self.agent.value, error=f"发送 prompt 失败: {exc}")
        limit = timeout if timeout is not None else self.default_timeout
        try:
            settled = await asyncio.wait_for(asyncio.shield(self._pending), timeout=limit)
        except asyncio.TimeoutError:
            elapsed = time.monotonic() - started
            logger.warning("[%s] 会话超时（%.0fs），发送 abort", self.agent.value, elapsed)
            settled = await self._abort_and_wait()
            settled.status = "timeout"
            settled.timed_out = True
            settled.duration_sec = time.monotonic() - started
            settled.error = settled.error or f"timeout after {limit}s"
            return settled
        settled.duration_sec = time.monotonic() - started
        return settled

    async def _abort_and_wait(self) -> Settled:
        """abort → 等待 grace 秒 → kill。返回最后的 settled（可能为 timeout 占位）。"""
        grace = self.config.abort_grace_sec
        loop = asyncio.get_running_loop()
        pending = self._pending or loop.create_future()
        self._pending = pending
        try:
            await self._send({"type": "abort"})
        except (ConnectionError, BrokenPipeError) as exc:
            logger.warning("[%s] abort 发送失败: %s", self.agent.value, exc)
        try:
            settled = await asyncio.wait_for(asyncio.shield(pending), timeout=grace)
            logger.info("[%s] worker 在 abort 后 %.0fs 内结束", self.agent.value, grace)
            return settled
        except asyncio.TimeoutError:
            logger.warning("[%s] abort 后 %.0fs 仍未结束，执行 kill", self.agent.value, grace)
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
            try:
                self.proc.kill()
            except ProcessLookupError:
                pass
            await self.proc.wait()
        self._finish_pending(Settled(status="timeout", agent=self.agent.value, timed_out=True, error="killed"))

    async def shutdown(self) -> None:
        """结束会话：发送 shutdown，等待 5 秒，否则 kill。"""
        self._closed = True
        if not self.alive:
            return
        try:
            await self._send({"type": "shutdown"})
        except (ConnectionError, BrokenPipeError):
            pass
        try:
            await asyncio.wait_for(self.proc.wait(), timeout=5)  # type: ignore[union-attr]
        except asyncio.TimeoutError:
            await self.kill()
        await self._drain_tasks()

    async def _drain_tasks(self) -> None:
        for task in (self._reader_task, self._stderr_task):
            if task and not task.done():
                try:
                    await asyncio.wait_for(asyncio.shield(task), timeout=2)
                except (asyncio.TimeoutError, Exception):  # pragma: no cover
                    task.cancel()
        self._reader_task = self._stderr_task = None

    async def close(self) -> None:
        await self.shutdown()

    def __repr__(self) -> str:  # pragma: no cover
        return f"PiWorker(agent={self.agent.value}, pid={self.pid}, alive={self.alive})"


class PiWorkerFactory:
    """为每个 (agent, task_dir) 创建 :class:`PiWorker`。"""

    def __init__(self, config: Config, **worker_kwargs: Any):
        self.config = config
        self.worker_kwargs = worker_kwargs

    def create(self, agent: AgentType, task_dir: Path, state: Optional[TaskStateData] = None) -> Worker:
        return PiWorker(self.config, agent, task_dir, **self.worker_kwargs)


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
        script: Optional[Union[list[SettledLike], SettledLike, PromptHandler]] = None,
        *,
        latency: float = 0.0,
        usage: Optional[dict[str, Any]] = None,
        write_xml: bool = True,
        on_prompt: Optional[Callable[["FakeWorker", str], None]] = None,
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
        self.session_dir = self.task_dir / ".factory" / "agents" / agent.value
        # 并发统计（用于测试每类 agent 的并发上限）；active 变化时回调 on_active
        self.active = 0
        self.on_active: Optional[Callable[["FakeWorker"], None]] = None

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
        self.session_dir.mkdir(parents=True, exist_ok=True)

    async def prompt(self, text: str, timeout: Optional[float] = None) -> Settled:
        if not self.started:
            await self.start()
        self.prompts.append(text)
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
            self._append_transcript(text, settled)
            return settled
        finally:
            self.active -= 1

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
        scripts: Optional[dict[str, Union[list[SettledLike], SettledLike, PromptHandler]]] = None,
        *,
        latencies: Optional[dict[str, float]] = None,
        usage: Optional[dict[str, dict[str, Any]]] = None,
        write_xml: bool = True,
    ):
        self.scripts = dict(scripts or {})
        self.latencies = dict(latencies or {})
        self.usage = dict(usage or {})
        self.write_xml = write_xml
        self.created: list[FakeWorker] = []
        self.on_create: Optional[Callable[[FakeWorker], None]] = None
        # 全局并发统计（按 agent）
        self.concurrent: dict[str, int] = {}
        self.peak: dict[str, int] = {}

    def create(self, agent: AgentType, task_dir: Path, state: Optional[TaskStateData] = None) -> Worker:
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
