"""门禁运行器（``GateRunner`` 协议）。

门禁是阶段推进的唯一依据（ARCHITECTURE.md §6.4 / §8 / §10）。编排器只通过本协议调用门禁：

- ``run(task_dir, gate) -> GateOutcome``；
- 默认实现 :class:`SubprocessGateRunner` 执行 ``python -m gates.run --task <dir> --gates <gate> [--config <config.yaml>]``
  （带超时，子进程强制 UTF-8 输出），随后读取最新的 ``<dir>/.factory/gates/<gate>.<ts>.json``
  （结果目录候选见 :func:`result_dirs_for`；同一秒内重写的同名文件按内容签名识别）；
- 退出码 ``0 / 1 / 2`` 分别映射为 通过 / 失败 / 无法判定；无法判定不算通过，重试计入。
- 结果 JSON 的 ``owner_hint`` 与 ``ownership.json`` 共同决定反馈去向（由编排器处理）。

测试用 :class:`FakeGateRunner` 可脚本化返回退出码，并同样落盘结果 JSON。
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
import sys
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from gates.common import failed_owners_from_checks

from .config import Config
from .models import GATE_STAGE, GateOutcome

logger = logging.getLogger(__name__)

#: 混合形态（``docker.mode: hybrid-dind``）下在 dev-env 容器内执行的门禁（§11）：依赖 Docker 的门禁，
#: 以及既有静态子项又有动态子项的混合门禁（整模块在容器内运行，静态子项只读挂载的工作目录）。
#: 其余门禁（check_research / check_design / check_generated / check_instruction_lint / check_hygiene /
#: check_host_prereq / check_package_ready）始终在宿主执行。
DIND_GATES: frozenset[str] = frozenset(
    {
        "check_env_ready",
        "check_exploit_ready",
        "check_fixed_negative",
        "check_no_bypass",
        "check_evidence_live",
        "check_rung_delta",
        "check_instruction_solvable",
        "check_zero_leak",
    }
)

GATES_DIR = ".factory/gates"
EXIT_PASS = 0
EXIT_FAIL = 1
EXIT_UNDETERMINED = 2

#: 共享约定 4：结果文件名 ``<gate>.<YYYYMMDDTHHMMSSZ>.json``（UTC）
RESULT_TS_FORMAT = "%Y%m%dT%H%M%SZ"
_RESULT_FILE_RE = re.compile(r"^(?P<gate>[a-z0-9_]+)\.(?P<ts>\d{8}T\d{6}(?:\d{1,9})?Z)\.(?:json|log)$")


def gates_dir(task_dir: Path) -> Path:
    return Path(task_dir) / GATES_DIR


def gate_timestamp() -> str:
    """门禁结果文件名的时间戳：UTC ``YYYYMMDDTHHMMSSZ``（共享约定 4，与 gates.common.utc_timestamp 一致）。"""
    return datetime.now(UTC).strftime(RESULT_TS_FORMAT)


def parse_gate_timestamp(value: str) -> datetime | None:
    """解析结果文件名里的时间戳（``YYYYMMDDTHHMMSSZ``；兼容带微秒的 ``YYYYMMDDTHHMMSSffffffZ``）；失败返回 ``None``。"""
    text = str(value or "").strip()
    for fmt in (RESULT_TS_FORMAT, "%Y%m%dT%H%M%S%fZ"):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def result_timestamp(path: Path) -> datetime | None:
    """结果 JSON / 日志文件名中的时间戳；无法解析时退化为文件 mtime。"""
    m = _RESULT_FILE_RE.match(Path(path).name)
    if m:
        ts = parse_gate_timestamp(m.group("ts"))
        if ts is not None:
            return ts
    try:
        return datetime.fromtimestamp(Path(path).stat().st_mtime, tz=UTC)
    except OSError:
        return None


def package_gates_dir(batch_dir: Path, logs_dir: Path | None = None) -> Path:
    """整包检查（``check_package_ready``）的结果目录：``logs/<batch>/gates/``（§6.4，不写进交付包）。"""
    base = Path(logs_dir) if logs_dir else Path(batch_dir).parent.parent / "logs"
    return base / Path(batch_dir).name / "gates"


def packaged_task_gates_dir(task_dir: Path, logs_dir: Path | None = None) -> Path | None:
    """交付包单题（``<batch>/tasks/<task_id>/``）在 package 模式下的结果目录：``logs/<batch>/<task_id>/gates/``。

    与 ``gates.common.TaskContext.build`` 的缺省输出位置一致（gates.run 以仓库根为 cwd 时 ``logs/`` 相对仓库根）；
    不是交付包布局时返回 ``None``。
    """
    task_dir = Path(task_dir)
    if task_dir.parent.name != "tasks":
        return None
    # 缺省与 package_gates_dir 同一假设：<root>/dist/<batch>/tasks/<task_id> → <root>/logs/<batch>/<task_id>/gates
    base = Path(logs_dir) if logs_dir else task_dir.parent.parent.parent.parent / "logs"
    return base / task_dir.parent.parent.name / task_dir.name / "gates"


def result_dirs_for(task_dir: Path, logs_dir: Path | None = None) -> list[Path]:
    """某目录对应的门禁结果目录候选（按优先级）：

    1. ``<dir>/.factory/gates``（work 模式）；
    2. ``logs/<dir.name>/gates``（整包 ``check_package_ready``，``<dir>`` 为批次目录）；
    3. ``logs/<batch>/<task_id>/gates``（package 模式单题 ``<batch>/tasks/<task_id>/``）。
    """
    out = [gates_dir(task_dir), package_gates_dir(task_dir, logs_dir)]
    single = packaged_task_gates_dir(task_dir, logs_dir)
    if single is not None:
        out.append(single)
    return out


def _result_signature(path: Path) -> tuple[int, int, str] | None:
    """结果文件的变更签名（mtime_ns, size, 内容哈希）：同一秒内重写同名文件也能被识别。"""
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_size, hashlib.sha1(path.read_bytes()).hexdigest())
    except OSError:
        return None


def latest_result_path(task_dir: Path, gate: str, logs_dir: Path | None = None) -> Path | None:
    """某门禁最新的结果 JSON（文件名 ``<gate>.<ts>.json``），在候选结果目录中取时间戳最新者。"""
    candidates: list[tuple[datetime, Path]] = []
    for gdir in result_dirs_for(task_dir, logs_dir):
        if not gdir.exists():
            continue
        for p in gdir.glob(f"{gate}.*.json"):
            if p.stem == gate or not p.name.startswith(f"{gate}."):
                continue
            # 时间戳按共享约定 4 解析；不合规的文件名退化为 mtime 参与排序
            candidates.append((result_timestamp(p) or datetime.min.replace(tzinfo=UTC), p))
    if not candidates:
        return None
    candidates.sort(key=lambda item: (item[0], item[1].parent.as_posix(), item[1].name))
    return candidates[-1][1]


def load_result(path: Path | None) -> dict[str, Any] | None:
    if not path or not Path(path).exists():
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("读取门禁结果失败 %s: %s", path, exc)
        return None


def write_result(
    task_dir: Path,
    gate: str,
    exit_code: int,
    *,
    checks: list[dict[str, Any]] | None = None,
    owner_hint: str | None = None,
    detail: str = "",
    raw_log: str | None = None,
    result_dir: Path | None = None,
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
        "failed_owners": failed_owners_from_checks(checks if checks is not None else ([{"name": gate, "ok": exit_code == EXIT_PASS, "detail": detail}] if exit_code != EXIT_PASS else [])),
        "raw_log": log_name if raw_log is not None else None,
        "written_by": "orchestrator.fake",
        "timestamp": ts,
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
    """真实实现：``python -m gates.run --task <dir> --gates <gate>``。

    ``docker.mode: hybrid-dind`` 时，:data:`DIND_GATES` 中的门禁改为在 dev-env 的 ``factory-dind`` 容器内执行：
    宿主命令被改写为 ``docker compose -p <项目> -f dev-env/docker-compose.yaml exec -T factory-dind python3 -m gates.run ...``，
    ``--task`` / ``--config`` 映射为容器内路径，结果 JSON 仍写在挂载的工作目录里，由宿主侧按原有方式读取
    （结果 JSON 的 ``exec_location`` 为 ``dind``）。超时后先结束容器内的进程树，再结束宿主侧的 ``docker compose exec`` 客户端。
    """

    def __init__(
        self,
        config: Config | None = None,
        *,
        python_exe: str | None = None,
        cwd: Path | None = None,
        timeout: float | None = None,
        env: dict[str, str] | None = None,
        module: str = "gates.run",
        pass_config: bool = True,
        dev_env: Any | None = None,
    ):
        self.config = config
        self.python_exe = python_exe or (config.get("runner.python") if config else None) or sys.executable
        self.cwd = Path(cwd) if cwd else (config.repo_root if config else Path.cwd())
        self.timeout = timeout if timeout is not None else (config.gate_timeout_sec if config else 1800.0)
        self.env = env
        self.module = module
        # 把编排器使用的 config.yaml 原样交给门禁子进程：否则用户改过的 gates.* / docker.* 对门禁不生效
        self.pass_config = pass_config
        self.calls: list[tuple[Path, str]] = []
        # 混合形态：依赖 Docker 的门禁在 dev-env 容器内执行；显式传入 dev_env（测试）或由配置推导
        if dev_env is not None:
            self.dev_env = dev_env
        else:
            self.dev_env = _dev_env_for(config)
        self.exec_locations: dict[str, str] = {}

    # ------------------------------------------------------------------ 执行位置与命令
    def location_for(self, gate: str) -> str:
        """某门禁的执行位置：``dind``（容器内）或 ``host``。"""
        return "dind" if self.dev_env is not None and gate in DIND_GATES else "host"

    def command(self, task_dir: Path, gate: str) -> list[str]:
        cmd = [self.python_exe, "-m", self.module, "--task", str(task_dir), "--gates", gate]
        source = self.config.source_path if self.config else None
        if self.pass_config and source is not None and Path(source).is_file():
            cmd += ["--config", str(source)]
        return cmd

    def container_command(self, task_dir: Path, gate: str) -> list[str]:
        """容器内的命令行：解释器固定用 ``docker.dind.python``（宿主的 sys.executable / venv 不能给 Linux 容器复用），路径映射为容器内路径。

        ``--config`` 只在配置文件位于挂载目录之下时传递（否则容器内不可见，改用门禁内置缺省值并记录警告）。
        """
        assert self.dev_env is not None
        dev = self.dev_env
        python = str(self.config.get("docker.dind.python", "python3")) if self.config else "python3"
        cmd = [python, "-m", self.module, "--task", dev.to_container(task_dir), "--gates", gate]
        source = self.config.source_path if self.config else None
        if self.pass_config and source is not None and Path(source).is_file():
            if dev.path_map.mappable(str(source)):
                cmd += ["--config", dev.to_container(str(source))]
            else:
                logger.warning("config.yaml（%s）不在 dev-env 的挂载目录之下，容器内的门禁使用内置缺省配置", source)
        return cmd

    def host_command(self, task_dir: Path, gate: str, exec_id: str) -> list[str]:
        """实际在宿主执行的命令行：容器内门禁经 ``docker compose ... exec`` 封装，其余与 :meth:`command` 相同。"""
        if self.location_for(gate) != "dind":
            return self.command(task_dir, gate)
        env = {"PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1", **(self.env or {})}
        return self.dev_env.wrap(self.container_command(task_dir, gate), exec_id=exec_id, env=env, pidfile=True)

    def child_env(self) -> dict[str, str]:
        """门禁子进程的环境：继承宿主 + 调用方覆盖 + 强制 UTF-8 输出。

        Windows 上子进程的 stdout 默认用控制台代码页（如 GBK）编码，而这里按 UTF-8 解码，中文汇总会变成乱码；
        ``PYTHONIOENCODING`` / ``PYTHONUTF8`` 让子进程统一用 UTF-8（Linux / macOS 上无影响）。
        """
        env = dict(os.environ)
        env.setdefault("PYTHONIOENCODING", "utf-8")
        env.setdefault("PYTHONUTF8", "1")
        if self.env:
            env.update(self.env)
        return env

    async def kill(self, gate: str, exec_id: str, proc: asyncio.subprocess.Process | None) -> None:
        """结束门禁进程：容器内的门禁先结束容器内的整棵进程树（否则 ``docker compose up`` 等子进程会继续运行），再结束宿主客户端。"""
        if self.location_for(gate) == "dind":
            try:
                await self.dev_env.kill(exec_id)
            except Exception as exc:  # noqa: BLE001 - 结束失败也要继续结束宿主进程
                logger.warning("结束容器内的门禁进程失败: %s", exc)
        if proc is not None and proc.returncode is None:
            try:
                proc.kill()
            except ProcessLookupError:
                pass

    async def run(self, task_dir: Path, gate: str) -> GateOutcome:
        task_dir = Path(task_dir)
        logs_dir = self.config.logs_dir if self.config else None
        before = latest_result_path(task_dir, gate, logs_dir)
        before_sig = _result_signature(before) if before else None
        location = self.location_for(gate)
        exec_id = uuid.uuid4().hex[:12]
        if location == "dind":
            await self.dev_env.ensure_ready()
        cmd = self.host_command(task_dir, gate, exec_id)
        cwd = self.dev_env.cwd if location == "dind" else self.cwd
        env = self.dev_env.host_env() if location == "dind" else self.child_env()
        self.calls.append((task_dir, gate))
        self.exec_locations[gate] = location
        logger.info("[%s] 运行门禁 %s（%s）", task_dir.name, gate, location)
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=str(cwd),
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=self.timeout)
            exit_code: int = proc.returncode if proc.returncode is not None else -1
            out = stdout.decode("utf-8", errors="replace")
            err = stderr.decode("utf-8", errors="replace")
        except TimeoutError:
            await self.kill(gate, exec_id, proc)
            if proc is not None:
                await proc.communicate()
            exit_code, out, err = -1, "", f"gate timed out after {self.timeout}s"
        except (OSError, ValueError) as exc:
            exit_code, out, err = -1, "", f"failed to start gate: {exc}"

        after = latest_result_path(task_dir, gate, logs_dir)
        result_path: Path | None = None
        if after and (after != before or _result_signature(after) != before_sig):
            result_path = after  # 新写（或同一秒内重写）的结果文件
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
        outcome = GateOutcome(gate=gate, exit_code=exit_code, result_path=result_path, result=result, stdout=out, stderr=err, exec_location=location)
        if not outcome.ok:
            logger.info("[%s] 门禁 %s 未通过（exit=%s）: %s", task_dir.name, gate, exit_code, outcome.summary()[:300])
        return outcome


def _dev_env_for(config: Config | None) -> Any | None:
    """按 ``docker.mode`` 决定门禁是否需要 dev-env 封装层：仅 hybrid-dind（且当前进程不在容器内）时创建。"""
    if config is None or not config.hybrid:
        return None
    from .dind import DevEnv

    return DevEnv(config)


GateScript = int | Callable[[Path, str], int] | None


class FakeGateRunner:
    """测试用门禁：``script[gate]`` 为退出码或 ``callable(task_dir, gate) -> exit_code``。

    未配置的门禁默认通过。退出时会按 §6.4 格式写结果 JSON（含 ``owner_hint``），
    以便编排器的 ``owner_hint`` 路由逻辑被真实覆盖。``calls`` 记录调用以验证缓存复用。
    """

    def __init__(
        self,
        script: dict[str, GateScript] | None = None,
        *,
        owner_hints: dict[str, str] | None = None,
        details: dict[str, str] | None = None,
        write_results: bool = True,
        logs_dir: Path | None = None,
        checks: dict[str, list[dict[str, Any]]] | None = None,
    ):
        self.script: dict[str, GateScript] = dict(script or {})
        self.owner_hints = dict(owner_hints or {})
        self.details = dict(details or {})
        self.write_results = write_results
        self.logs_dir = Path(logs_dir) if logs_dir else None
        #: 按门禁显式给出的子项列表（每个子项 ``name`` / ``ok`` / ``detail``，可选 ``owner`` / ``target``），或返回该列表的
        #: ``callable(task_dir, gate)``（用于"首次失败、重跑通过"）：模拟"一个门禁里多个子项分属不同 owner"的真实结果，
        #: 退出码由子项推导（任一未通过即 exit 1）
        self.checks: dict[str, list[dict[str, Any]] | Callable[[Path, str], list[dict[str, Any]]]] = {g: v for g, v in (checks or {}).items()}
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
        explicit_checks = self.checks.get(gate)
        if callable(explicit_checks):
            explicit_checks = explicit_checks(task_dir, gate)
        if explicit_checks is not None:
            exit_code = EXIT_PASS if all(c.get("ok") for c in explicit_checks) else EXIT_FAIL
        else:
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
        result_path: Path | None = None
        result: dict[str, Any] | None = None
        if self.write_results:
            # 整包检查的结果写到 logs/<batch>/gates/，不得进入交付包
            result_dir = package_gates_dir(task_dir, self.logs_dir) if gate == "check_package_ready" else None
            check_list = (
                list(explicit_checks)
                if explicit_checks is not None
                else [
                    {
                        "name": f"{gate}_check",
                        "ok": exit_code == EXIT_PASS,
                        "detail": self.details.get(gate, "") if exit_code != EXIT_PASS else "",
                    }
                ]
            )
            result_path = write_result(
                task_dir,
                gate,
                exit_code,
                result_dir=result_dir,
                checks=check_list,
                owner_hint=self.owner_hints.get(gate),
                detail=self.details.get(gate, ""),
            )
            result = load_result(result_path)
        return GateOutcome(gate=gate, exit_code=exit_code, result_path=result_path, result=result, stdout="", stderr="" if exit_code >= 0 else "fake failure")


__all__ = [
    "DIND_GATES",
    "EXIT_FAIL",
    "EXIT_PASS",
    "EXIT_UNDETERMINED",
    "RESULT_TS_FORMAT",
    "FakeGateRunner",
    "GateRunner",
    "GateScript",
    "SubprocessGateRunner",
    "gate_timestamp",
    "gates_dir",
    "package_gates_dir",
    "packaged_task_gates_dir",
    "parse_gate_timestamp",
    "result_dirs_for",
    "result_timestamp",
    "latest_result_path",
    "load_result",
    "write_result",
]
