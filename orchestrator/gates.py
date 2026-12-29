"""门禁运行器（``GateRunner`` 协议）。

门禁是阶段推进的唯一依据（ARCHITECTURE.md §6.4 / §8 / §10）。编排器只通过本协议调用门禁：

- ``run(task_dir, gate) -> GateOutcome``；
- 默认实现 :class:`SubprocessGateRunner` 执行 ``python -m gates.run --task <dir> --gates <gate>``
  （带超时），随后读取最新的 ``<dir>/.factory/gates/<gate>.<ts>.json``；
- 退出码 ``0 / 1 / 2`` 分别映射为 通过 / 失败 / 无法判定；无法判定不算通过，重试计入。
- 结果 JSON 的 ``owner_hint`` 与 ``ownership.json`` 共同决定反馈去向（由编排器处理）。

测试用 :class:`FakeGateRunner` 可脚本化返回退出码，并同样落盘结果 JSON。
"""

from __future__ import annotations

import asyncio
import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional, Protocol, Union, runtime_checkable

from .config import Config
from .models import GATE_STAGE, GateOutcome

logger = logging.getLogger(__name__)

GATES_DIR = ".factory/gates"
EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_UNDETERMINED = 2


def gates_dir(task_dir: Path) -> Path:
    return Path(task_dir) / GATES_DIR


def gate_timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")


def package_gates_dir(batch_dir: Path, logs_dir: Optional[Path] = None) -> Path:
    """整包检查（``check_package_ready``）的结果目录：``logs/<batch>/gates/``（§6.4，不写进交付包）。"""
    base = Path(logs_dir) if logs_dir else Path(batch_dir).parent.parent / "logs"
    return base / Path(batch_dir).name / "gates"


def result_dirs_for(task_dir: Path, logs_dir: Optional[Path] = None) -> list[Path]:
    """某目录对应的门禁结果目录候选：``<dir>/.factory/gates``，其次 ``logs/<dir.name>/gates``。"""
    return [gates_dir(task_dir), package_gates_dir(task_dir, logs_dir)]


def latest_result_path(task_dir: Path, gate: str, logs_dir: Optional[Path] = None) -> Optional[Path]:
    """某门禁最新的结果 JSON（文件名 ``<gate>.<ts>.json``），在候选结果目录中取最新。"""
    candidates: list[Path] = []
    for gdir in result_dirs_for(task_dir, logs_dir):
        if gdir.exists():
            candidates.extend(p for p in gdir.glob(f"{gate}.*.json") if p.stem != gate)
    return sorted(candidates)[-1] if candidates else None


def load_result(path: Optional[Path]) -> Optional[dict[str, Any]]:
    if not path or not Path(path).exists():
        return None
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("读取门禁结果失败 %s: %s", path, exc)
        return None


def write_result(
    task_dir: Path,
    gate: str,
    exit_code: int,
    *,
    checks: Optional[list[dict[str, Any]]] = None,
    owner_hint: Optional[str] = None,
    detail: str = "",
    raw_log: Optional[str] = None,
    result_dir: Optional[Path] = None,
) -> Path:
    """按 §6.4 格式写一份结果 JSON（``FakeGateRunner`` 与演示使用）。"""
    ts = gate_timestamp()
    gdir = Path(result_dir) if result_dir else gates_dir(task_dir)
    gdir.mkdir(parents=True, exist_ok=True)
    log_name = f"{gate}.{ts}.log"
    if raw_log is not None:
        with open(gdir / log_name, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(raw_log)
    payload = {
        "gate": gate,
        "stage": GATE_STAGE.get(gate, ""),
        "exit_code": exit_code,
        "ok": exit_code == EXIT_PASS,
        "checks": checks if checks is not None else ([{"name": gate, "ok": exit_code == EXIT_PASS, "detail": detail}] if exit_code != EXIT_PASS else []),
        "owner_hint": owner_hint,
        "raw_log": log_name if raw_log is not None else None,
        "written_by": "orchestrator.fake",
    }
    path = gdir / f"{gate}.{ts}.json"
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
        fh.write("\n")
    return path


@runtime_checkable
class GateRunner(Protocol):
    async def run(self, task_dir: Path, gate: str) -> GateOutcome: ...


class SubprocessGateRunner:
    """真实实现：``python -m gates.run --task <dir> --gates <gate>``。"""

    def __init__(
        self,
        config: Optional[Config] = None,
        *,
        python_exe: Optional[str] = None,
        cwd: Optional[Path] = None,
        timeout: Optional[float] = None,
        env: Optional[dict[str, str]] = None,
        module: str = "gates.run",
    ):
        self.config = config
        self.python_exe = python_exe or (config.get("runner.python") if config else None) or sys.executable
        self.cwd = Path(cwd) if cwd else (config.repo_root if config else Path.cwd())
        self.timeout = timeout if timeout is not None else (config.gate_timeout_sec if config else 1800.0)
        self.env = env
        self.module = module
        self.calls: list[tuple[Path, str]] = []

    def command(self, task_dir: Path, gate: str) -> list[str]:
        return [self.python_exe, "-m", self.module, "--task", str(task_dir), "--gates", gate]

    async def run(self, task_dir: Path, gate: str) -> GateOutcome:
        task_dir = Path(task_dir)
        logs_dir = self.config.logs_dir if self.config else None
        before = latest_result_path(task_dir, gate, logs_dir)
        cmd = self.command(task_dir, gate)
        self.calls.append((task_dir, gate))
        logger.info("[%s] 运行门禁 %s", task_dir.name, gate)
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=str(self.cwd),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=self.env,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=self.timeout)
            exit_code: int = proc.returncode if proc.returncode is not None else -1
            out = stdout.decode("utf-8", errors="replace")
            err = stderr.decode("utf-8", errors="replace")
        except asyncio.TimeoutError:
            if proc and proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.communicate()
            exit_code, out, err = -1, "", f"gate timed out after {self.timeout}s"
        except (OSError, ValueError) as exc:
            exit_code, out, err = -1, "", f"failed to start gate: {exc}"

        after = latest_result_path(task_dir, gate, logs_dir)
        result_path: Optional[Path] = None
        if after and after != before:
            result_path = after
        elif after and exit_code == 0:
            result_path = after  # 门禁幂等未重写：沿用最新结果
        result = load_result(result_path)
        if result is None and exit_code == 0:
            # 进程成功但没有结果文件：视为无法判定，避免误判通过
            logger.warning("[%s] 门禁 %s 退出码 0 但未写出结果 JSON，按无法判定处理", task_dir.name, gate)
            exit_code = EXIT_UNDETERMINED
        elif result is None and exit_code not in (EXIT_FAIL,) and ("Traceback" in err or "No module named" in err):
            # 门禁脚本本身未能运行（模块缺失 / 崩溃）：无法判定而非"发现缺陷"
            exit_code = EXIT_UNDETERMINED
        elif result is None and exit_code == EXIT_FAIL and ("Traceback" in err or "No module named" in err):
            exit_code = EXIT_UNDETERMINED
        if exit_code == -1:
            logger.error("[%s] 门禁 %s 执行失败: %s", task_dir.name, gate, err[-500:])
        outcome = GateOutcome(gate=gate, exit_code=exit_code, result_path=result_path, result=result, stdout=out, stderr=err)
        if not outcome.ok:
            logger.info("[%s] 门禁 %s 未通过（exit=%s）: %s", task_dir.name, gate, exit_code, outcome.summary()[:300])
        return outcome


GateScript = Union[int, Callable[[Path, str], int], None]


class FakeGateRunner:
    """测试用门禁：``script[gate]`` 为退出码或 ``callable(task_dir, gate) -> exit_code``。

    未配置的门禁默认通过。退出时会按 §6.4 格式写结果 JSON（含 ``owner_hint``），
    以便编排器的 ``owner_hint`` 路由逻辑被真实覆盖。``calls`` 记录调用以验证缓存复用。
    """

    def __init__(
        self,
        script: Optional[dict[str, GateScript]] = None,
        *,
        owner_hints: Optional[dict[str, str]] = None,
        details: Optional[dict[str, str]] = None,
        write_results: bool = True,
        logs_dir: Optional[Path] = None,
    ):
        self.script: dict[str, GateScript] = dict(script or {})
        self.owner_hints = dict(owner_hints or {})
        self.details = dict(details or {})
        self.write_results = write_results
        self.logs_dir = Path(logs_dir) if logs_dir else None
        self.calls: list[tuple[Path, str]] = []
        self._queue: dict[str, list[int]] = {}

    def fail_next(self, gate: str, times: int = 1, exit_code: int = EXIT_FAIL) -> None:
        """让指定门禁在接下来的 ``times`` 次调用中返回 ``exit_code``。"""
        self._queue.setdefault(gate, []).extend([exit_code] * times)

    def set(self, gate: str, exit_code: GateScript) -> None:
        if exit_code is None:
            self.script.pop(gate, None)
        else:
            self.script[gate] = exit_code

    def calls_for(self, gate: str) -> int:
        return sum(1 for _, g in self.calls if g == gate)

    async def run(self, task_dir: Path, gate: str) -> GateOutcome:
        task_dir = Path(task_dir)
        self.calls.append((task_dir, gate))
        queue = self._queue.get(gate)
        if queue:
            exit_code = queue.pop(0)
        else:
            spec = self.script.get(gate)
            if callable(spec):
                exit_code = int(spec(task_dir, gate))
            elif spec is None:
                exit_code = EXIT_PASS
            else:
                exit_code = int(spec)
        result_path: Optional[Path] = None
        result: Optional[dict[str, Any]] = None
        if self.write_results:
            # 整包检查的结果写到 logs/<batch>/gates/，不得进入交付包
            result_dir = package_gates_dir(task_dir, self.logs_dir) if gate == "check_package_ready" else None
            result_path = write_result(
                task_dir,
                gate,
                exit_code,
                result_dir=result_dir,
                checks=[
                    {
                        "name": f"{gate}_check",
                        "ok": exit_code == EXIT_PASS,
                        "detail": self.details.get(gate, "") if exit_code != EXIT_PASS else "",
                    }
                ],
                owner_hint=self.owner_hints.get(gate),
                detail=self.details.get(gate, ""),
            )
            result = load_result(result_path)
        return GateOutcome(gate=gate, exit_code=exit_code, result_path=result_path, result=result, stdout="", stderr="" if exit_code >= 0 else "fake failure")


__all__ = [
    "EXIT_FAIL",
    "EXIT_PASS",
    "EXIT_UNDETERMINED",
    "FakeGateRunner",
    "GateRunner",
    "GateScript",
    "SubprocessGateRunner",
    "gate_timestamp",
    "gates_dir",
    "package_gates_dir",
    "result_dirs_for",
    "latest_result_path",
    "load_result",
    "write_result",
]
