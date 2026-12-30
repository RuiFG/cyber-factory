"""方案 C（混合 DinD）封装层：docker.mode 语义、命令改写、路径映射、容器健康等待、超时 kill 作用到容器内进程、凭据不落盘。

全部用 mock 的命令执行器 / 子进程，不依赖 Docker（真实容器的端到端用例见 test_dind_docker.py，标记 ``docker``）。
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import time
from pathlib import Path, PurePosixPath
from typing import Any

import pytest

from orchestrator.config import DOCKER_MODES, load_config
from orchestrator.dind import (
    DIND_LOCATION,
    HOST_LOCATION,
    DevEnv,
    DevEnvError,
    PathMap,
    PathMappingError,
    forward_argv,
)
from orchestrator.gates import DIND_GATES, SubprocessGateRunner
from orchestrator.models import AgentType
from orchestrator.pi_runner import PiWorker, PiWorkerFactory
from orchestrator.script_executor import ScriptExecutor

SECRET = "sk-test-SECRET-0123456789"


class FakeDockerRunner:
    """记录 compose 命令；按 label 返回预设结果（ps 的状态可按调用次数变化）。"""

    def __init__(self, *, ps_states: list[dict[str, Any]] | None = None, fail_labels: set[str] | None = None):
        self.commands: list[tuple[list[str], dict[str, Any]]] = []
        self.ps_states = list(ps_states or [])
        self.fail_labels = set(fail_labels or ())
        self.stdins: list[bytes | None] = []

    async def run(self, cmd: list[str], cwd=None, timeout=None, env=None, label="", *, stdin=None, **kw):
        self.commands.append((list(cmd), {"cwd": cwd, "timeout": timeout, "env": env, "label": label}))
        self.stdins.append(stdin.encode("utf-8") if isinstance(stdin, str) else stdin)
        if label in self.fail_labels:
            return {"success": False, "returncode": 1, "stdout": "", "stderr": "boom", "command": cmd}
        stdout = ""
        if label == "dind-ps":
            stdout = json.dumps(self.ps_states.pop(0) if len(self.ps_states) > 1 else self.ps_states[0]) if self.ps_states else ""
        return {"success": True, "returncode": 0, "stdout": stdout, "stderr": "", "command": cmd}

    def labels(self) -> list[str]:
        return [meta["label"] for _, meta in self.commands]

    def by_label(self, label: str) -> list[list[str]]:
        return [cmd for cmd, meta in self.commands if meta["label"] == label]


def healthy(state: str = "running", health: str = "healthy", cid: str = "abc123") -> dict[str, Any]:
    return {"ID": cid, "State": state, "Health": health, "Service": "factory-dind"}


def hybrid_config(tmp_path: Path, **docker_mode: str):
    cfg = load_config(None, repo_root=tmp_path)
    cfg.data["docker"]["mode"] = docker_mode.get("mode", "hybrid-dind")
    cfg.data["docker"]["dind"]["pi_overlay"] = "off"
    return cfg


def make_dev_env(tmp_path: Path, runner: FakeDockerRunner | None = None, **docker_mode: str) -> DevEnv:
    cfg = hybrid_config(tmp_path, **docker_mode)
    return DevEnv(cfg, runner=runner or FakeDockerRunner())


# ---------------------------------------------------------------- docker.mode 语义


def test_docker_mode_values_are_validated(tmp_path: Path):
    assert DOCKER_MODES == ("host", "hybrid-dind", "dind")
    cfg = load_config(None, repo_root=tmp_path)
    assert cfg.docker_mode == "hybrid-dind" and cfg.hybrid  # 缺省值与 §12 / config.yaml 一致
    cfg.data["docker"]["mode"] = "host"
    assert not cfg.hybrid and cfg.effective_docker_mode == "host"
    cfg.data["docker"]["mode"] = "bogus"
    from orchestrator.config import _validate

    with pytest.raises(ValueError, match="docker.mode"):
        _validate(cfg)


def test_dind_mode_inside_container_behaves_like_host(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """dind：宿主只是把自身转发进容器；容器内的那次运行面对的是容器内引擎，按 host 形态执行，不再套一层 exec。"""
    cfg = load_config(None, repo_root=tmp_path)
    cfg.data["docker"]["mode"] = "dind"
    assert cfg.effective_docker_mode == "dind" and not cfg.hybrid
    monkeypatch.setenv("CF_DEV_ENV", "1")
    monkeypatch.setenv("CF_DIND_FORWARD", "1")
    assert cfg.in_dev_env and cfg.effective_docker_mode == "host"
    assert SubprocessGateRunner(cfg).dev_env is None


def test_fake_runners_never_touch_docker_even_with_hybrid_default(tmp_path: Path):
    """演示 / 单测用的 FakeGateRunner + FakeWorkerFactory 没有 dev-env：缺省 hybrid-dind 也不会去启动容器。"""
    from orchestrator.async_orchestrator import AsyncOrchestrator
    from orchestrator.demo import demo_worker_factory
    from orchestrator.gates import FakeGateRunner

    cfg = load_config(None, repo_root=tmp_path)
    orch = AsyncOrchestrator(cfg, gate_runner=FakeGateRunner(), worker_factory=demo_worker_factory(), clean_docker=False)
    assert orch.dev_env is None and not orch.hybrid and orch.executor.dev_env is None
    asyncio.run(orch._ensure_dev_env())  # 空操作，不抛异常、不执行任何 docker 命令


# ---------------------------------------------------------------- 路径映射


def _outside_path() -> Path:
    """一个肯定不在仓库与工作目录映射范围内的绝对路径（按平台构造，Linux 上没有盘符）。"""
    return Path(Path.cwd().drive + "\\elsewhere") if sys.platform == "win32" else Path("/elsewhere")


def test_path_map_windows_host_paths(tmp_path: Path):
    pm = PathMap([(tmp_path, "/factory"), (tmp_path / "work", "/factory/work"), (tmp_path / "runner", "/opt/runner")])
    assert pm.to_container(tmp_path / "work" / "CVE-2025-3248" / ".factory" / "gates") == "/factory/work/CVE-2025-3248/.factory/gates"
    assert pm.to_container(tmp_path / "runner" / "agent_worker.ts") == "/opt/runner/agent_worker.ts"  # 更长的前缀优先
    assert pm.to_container(tmp_path / "config.yaml") == "/factory/config.yaml"
    assert pm.to_container(tmp_path) == "/factory"
    assert pm.to_container("config.yaml", base=tmp_path) == "/factory/config.yaml"  # 相对路径相对仓库根
    if sys.platform == "win32":
        assert pm.to_container(str(tmp_path / "WORK").upper() + "\\x.json") == "/factory/work/x.json"  # 前缀不区分大小写，大小写保留
    assert pm.to_host("/factory/work/CVE-2025-3248/.factory/gates/x.json") == tmp_path / "work" / "CVE-2025-3248" / ".factory" / "gates" / "x.json"
    assert pm.to_host("/opt/runner/agent_worker.ts") == tmp_path / "runner" / "agent_worker.ts"
    assert pm.to_host("/etc/passwd") is None and pm.to_host("relative/x") is None
    assert pm.mappable(tmp_path / "x") and not pm.mappable(_outside_path())


def test_path_map_posix_host_paths():
    pm = PathMap([(PurePosixPath("/srv/repo"), "/factory"), (PurePosixPath("/srv/repo/work"), "/factory/work")])
    assert pm.to_container("/srv/repo/work/CVE-1/environment/docker-compose.yaml") == "/factory/work/CVE-1/environment/docker-compose.yaml"
    assert pm.to_container("/srv/repo/templates") == "/factory/templates"
    with pytest.raises(PathMappingError):
        pm.to_container("/etc/hosts")
    host = pm.to_host("/factory/work/CVE-1")
    assert host is not None and str(host).replace("\\", "/").endswith("srv/repo/work/CVE-1")


def test_dev_env_maps_configured_paths_and_runner(tmp_path: Path):
    (tmp_path / "dev-env").mkdir()
    (tmp_path / "dev-env" / "docker-compose.yaml").write_text("name: cf-dev\nservices:\n  factory-dind:\n    image: x\n", encoding="utf-8")
    cfg = hybrid_config(tmp_path)
    cfg.data["paths"]["work_dir"] = str(tmp_path / "elsewhere" / "work")  # 工作目录在仓库之外：仍映射到 /factory/work
    dev = DevEnv(cfg, runner=FakeDockerRunner())
    assert dev.project == "cf-dev"  # 取 compose 文件的 name:
    assert dev.to_container(tmp_path / "elsewhere" / "work" / "CVE-1") == "/factory/work/CVE-1"
    assert dev.to_container(cfg.repo_root / "runner" / "agent_worker.ts") == "/opt/runner/agent_worker.ts"
    assert dev.compose_files == [dev.compose_file]  # pi_overlay=off
    with pytest.raises(PathMappingError):
        dev.to_container(_outside_path())


def test_forward_argv_maps_only_mappable_absolute_paths(tmp_path: Path):
    dev = make_dev_env(tmp_path)
    argv = ["--cve", "CVE-2025-3248", "--config", str(tmp_path / "config.yaml"), "--export-transcripts", str(tmp_path / "logs" / "t"), "--verbose"]
    assert forward_argv(argv, dev) == ["--cve", "CVE-2025-3248", "--config", "/factory/config.yaml", "--export-transcripts", "/factory/logs/t", "--verbose"]
    assert forward_argv(["--config", "/etc/x.yaml"], dev) == ["--config", "/etc/x.yaml"]  # 不可映射：原样保留


# ---------------------------------------------------------------- 命令封装


def test_exec_args_and_wrap_shape(tmp_path: Path):
    dev = make_dev_env(tmp_path)
    dev.extra_env = {"CF_EXTRA": "1"}
    args = dev.exec_args(env={"A": "b=c"}, pass_env=["CYBER_FACTORY_API_KEY"], workdir="/factory/work/X")
    assert args[:6] == ["docker", "compose", "-p", "cyber-factory-dev-env", "-f", str(dev.compose_file)]
    assert args[6:10] == ["exec", "-T", "-w", "/factory/work/X"]
    env_pairs = [args[i + 1] for i, a in enumerate(args) if a == "-e"]
    assert "A=b=c" in env_pairs and "CF_EXEC_LOCATION=dind" in env_pairs and "CF_DEV_ENV=1" in env_pairs
    assert "PI_CODING_AGENT_DIR=/opt/cf-pi" in env_pairs and "CF_EXTRA=1" in env_pairs and "PYTHONUTF8=1" in env_pairs
    assert env_pairs[-1] == "CYBER_FACTORY_API_KEY"  # 机密只传键名：取值由 compose 客户端从自己的环境透传
    cmd = dev.wrap(["python3", "-m", "gates.run"], exec_id="id1", pidfile=True)
    assert cmd[-7:] == ["sh", "-c", 'mkdir -p /tmp/cf-dind && echo $$ > /tmp/cf-dind/id1.pid && exec "$@"', "cf-dind-exec", "python3", "-m", "gates.run"]
    assert cmd[cmd.index("factory-dind") + 1] == "sh"
    assert dev.wrap(["true"], exec_id="id2", pidfile=False)[-2:] == ["factory-dind", "true"]
    host_env = dev.host_env({"CYBER_FACTORY_API_KEY": SECRET})
    assert host_env["CYBER_FACTORY_API_KEY"] == SECRET


# ---------------------------------------------------------------- 容器生命周期


@pytest.mark.asyncio
async def test_ensure_ready_reuses_healthy_container_without_waiting(tmp_path: Path):
    runner = FakeDockerRunner(ps_states=[healthy()])
    dev = make_dev_env(tmp_path, runner)
    t0 = time.monotonic()
    status = await dev.ensure_ready()
    assert status["reused"] and status["recreated"] is False and time.monotonic() - t0 < 5
    # up -d 仍然执行一次（compose 自行比对配置，一致时不重建），随后不再等待
    assert runner.labels() == ["dind-ps", "dind-up", "dind-ps"]
    up = runner.by_label("dind-up")[0]
    assert up[:4] == ["docker", "compose", "-p", "cyber-factory-dev-env"] and up[-3:] == ["up", "-d", "--remove-orphans"]
    assert runner.commands[1][1]["cwd"] == dev.compose_file.parent
    # 幂等：第二次直接返回，不再执行命令
    await dev.ensure_ready()
    assert len(runner.commands) == 3


@pytest.mark.asyncio
async def test_ensure_ready_waits_for_health_and_times_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    states = [healthy(state="running", health="starting"), healthy(state="running", health="starting"), healthy()]
    runner = FakeDockerRunner(ps_states=states)
    dev = make_dev_env(tmp_path, runner)
    dev.health_poll_sec = 0.01
    status = await dev.ensure_ready()
    assert status["reused"] is False and status["recreated"] is False and status["health"] == "healthy"
    assert runner.labels() == ["dind-ps", "dind-up", "dind-ps", "dind-ps"]  # 初次 + up 后一次（仍 starting）+ 一次轮询后 healthy

    slow = FakeDockerRunner(ps_states=[healthy(health="starting")])
    dev2 = make_dev_env(tmp_path, slow)
    dev2.start_timeout_sec = 0.05
    dev2.health_poll_sec = 0.01
    with pytest.raises(DevEnvError, match="未达到 healthy"):
        await dev2.ensure_ready()
    assert "dind-logs" in slow.labels()


@pytest.mark.asyncio
async def test_ensure_ready_reports_docker_missing_and_up_failure(tmp_path: Path):
    runner = FakeDockerRunner(fail_labels={"dind-ps"})
    with pytest.raises(DevEnvError, match="Docker 不可用"):
        await make_dev_env(tmp_path, runner).ensure_ready()
    runner2 = FakeDockerRunner(fail_labels={"dind-up"})
    with pytest.raises(DevEnvError, match="启动失败"):
        await make_dev_env(tmp_path, runner2).ensure_ready()


@pytest.mark.asyncio
async def test_ensure_runner_syncs_sources_and_writes_keyless_models_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"providers": {
        "magpie": {"api": "openai-completions", "apiKey": SECRET, "baseUrl": "http://127.0.0.1:3425/v1", "models": []},
        "openai": {"apiKey": "sk-other", "baseUrl": "https://api.openai.com/v1"}}}), encoding="utf-8")
    monkeypatch.setenv("PI_MODELS_JSON", str(models))
    runner = FakeDockerRunner(ps_states=[healthy()])
    dev = make_dev_env(tmp_path, runner)
    assert dev.compose_files == [dev.compose_file]  # 不把宿主 models.json 挂进容器
    await dev.ensure_runner()
    labels = runner.labels()
    assert labels[-2:] == ["dind-runner-sync", "dind-models-json"]
    sync = runner.by_label("dind-runner-sync")[0]
    assert "dev-env-sync-runner.sh" in sync[-1] and "/opt/runner" in sync[-1] and "/factory/runner" in sync[-1]
    write = runner.by_label("dind-models-json")[0]
    assert write[-1] == "mkdir -p /opt/cf-pi && cat > /opt/cf-pi/models.json"
    content = runner.stdins[-1].decode("utf-8")
    assert SECRET not in content and "sk-other" not in content
    doc = json.loads(content)
    assert doc["providers"]["magpie"]["baseUrl"] == "http://host.docker.internal:3425/v1" and "apiKey" not in doc["providers"]["magpie"]
    assert doc["providers"]["openai"]["baseUrl"] == "https://api.openai.com/v1"
    assert dev.stored_api_key("magpie") == SECRET and dev.stored_api_key("openai") == "sk-other" and dev.stored_api_key("nope") == ""
    # 幂等
    await dev.ensure_runner()
    assert len(runner.commands) == len(labels)  # ensure_ready / ensure_runner 均已缓存：不再重复执行


@pytest.mark.asyncio
async def test_kill_targets_process_group_inside_container(tmp_path: Path):
    runner = FakeDockerRunner(ps_states=[healthy()])
    dev = make_dev_env(tmp_path, runner)
    await dev.kill("deadbeef")
    (cmd,) = runner.by_label("dind-kill")
    script = cmd[-1]
    assert cmd[cmd.index("factory-dind") + 1:] == ["sh", "-c", script]
    assert "/tmp/cf-dind/deadbeef.pid" in script and 'kill -TERM -- "-$p"' in script and 'kill -KILL -- "-$p"' in script
    assert "sleep 1" in script


@pytest.mark.asyncio
async def test_down_runs_compose_down_and_resets_state(tmp_path: Path):
    runner = FakeDockerRunner(ps_states=[healthy()])
    dev = make_dev_env(tmp_path, runner)
    await dev.ensure_ready()
    await dev.down()
    (cmd,) = runner.by_label("dind-down")
    assert cmd[-3:] == ["down", "--remove-orphans", "-v"] or cmd[-2:] == ["down", "--remove-orphans"]
    assert not dev._ready


# ---------------------------------------------------------------- 门禁：容器内执行


def test_gate_runner_location_and_commands(tmp_path: Path):
    cfg = hybrid_config(tmp_path)
    runner = FakeDockerRunner(ps_states=[healthy()])
    dev = DevEnv(cfg, runner=runner)
    g = SubprocessGateRunner(cfg, dev_env=dev, env={"FAKE": "1"})
    task = cfg.work_dir / "CVE-2025-3248"
    assert DIND_GATES >= {"check_env_ready", "check_exploit_ready", "check_fixed_negative", "check_no_bypass", "check_rung_delta", "check_instruction_solvable", "check_evidence_live", "check_zero_leak"}
    assert g.location_for("check_env_ready") == DIND_LOCATION and g.location_for("check_hygiene") == HOST_LOCATION
    assert g.location_for("check_host_prereq") == HOST_LOCATION and g.location_for("check_package_ready") == HOST_LOCATION
    host = g.host_command(task, "check_hygiene", "x")
    assert host[:7] == [sys.executable, "-m", "gates.run", "--task", str(task), "--gates", "check_hygiene"]  # 其后可带 --config
    inner = g.container_command(task, "check_env_ready")
    assert inner == ["python3", "-m", "gates.run", "--task", "/factory/work/CVE-2025-3248", "--gates", "check_env_ready"]
    dind = g.host_command(task, "check_env_ready", "x1")
    assert dind[:4] == ["docker", "compose", "-p", "cyber-factory-dev-env"] and dind[dind.index("factory-dind"):] == [
        "factory-dind", "sh", "-c", 'mkdir -p /tmp/cf-dind && echo $$ > /tmp/cf-dind/x1.pid && exec "$@"', "cf-dind-exec", *inner]
    pairs = [dind[i + 1] for i, a in enumerate(dind) if a == "-e"]
    assert "PYTHONUTF8=1" in pairs and "FAKE=1" in pairs and "CF_EXEC_LOCATION=dind" in pairs
    assert dind[dind.index("-w") + 1] == "/factory"
    # --config：位于仓库内 → 映射；仓库外 → 不传并告警
    cfg.source_path = tmp_path / "config.yaml"
    (tmp_path / "config.yaml").write_text("docker: {mode: host}\n", encoding="utf-8")
    assert g.container_command(task, "check_hygiene")[-2:] == ["--config", "/factory/config.yaml"]
    cfg.source_path = Path(cfg.work_dir.anchor) / "outside" / "config.yaml"
    assert "--config" not in g.container_command(task, "check_hygiene")  # 容器内不可见：不传（只记警告）


@pytest.mark.asyncio
async def test_gate_runner_ensures_ready_then_runs_and_records_location(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg = hybrid_config(tmp_path)
    runner = FakeDockerRunner(ps_states=[healthy()])
    dev = DevEnv(cfg, runner=runner)
    g = SubprocessGateRunner(cfg, dev_env=dev)
    task = cfg.work_dir / "CVE-2025-3248"
    task.mkdir(parents=True)
    seen: dict[str, Any] = {}

    class Proc:
        returncode = None

        async def communicate(self):
            Proc.returncode = 0
            gdir = task / ".factory" / "gates"
            gdir.mkdir(parents=True)
            (gdir / "check_env_ready.20260101T000000Z.json").write_text(json.dumps({"gate": "check_env_ready", "exit_code": 0, "ok": True, "checks": []}), encoding="utf-8")
            return b"", b""

    async def fake_exec(*cmd, **kw):
        seen["cmd"] = cmd
        seen["cwd"] = kw["cwd"]
        return Proc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    out = await g.run(task, "check_env_ready")
    assert out.ok and out.exec_location == DIND_LOCATION and out.result["gate"] == "check_env_ready"
    assert "docker" in seen["cmd"][:1] and seen["cwd"] == str(dev.compose_file.parent)
    assert runner.labels()[:2] == ["dind-ps", "dind-up"]  # 运行前确保容器就绪
    assert g.exec_locations["check_env_ready"] == "dind"
    # 宿主门禁不走容器
    out2 = await g.run(task, "check_hygiene")
    assert out2.exec_location == HOST_LOCATION and list(seen["cmd"][1:3]) == ["-m", "gates.run"]


@pytest.mark.asyncio
async def test_gate_timeout_kills_container_process_tree_then_host_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg = hybrid_config(tmp_path)
    runner = FakeDockerRunner(ps_states=[healthy()])
    dev = DevEnv(cfg, runner=runner)
    g = SubprocessGateRunner(cfg, dev_env=dev, timeout=0.05)
    killed: list[str] = []
    monkeypatch.setattr(dev, "kill", lambda exec_id: killed.append(exec_id) or _async_none())

    class Proc:
        returncode = None

        async def communicate(self, *a):
            await asyncio.sleep(30)

        def kill(self):
            Proc.returncode = -9

    async def fake_exec(*cmd, **kw):
        return Proc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    out = await g.run(cfg.work_dir / "CVE-2025-3248", "check_env_ready")
    assert out.exit_code < 0 and "timed out" in out.stderr and out.exec_location == "dind"
    assert len(killed) == 1  # 先结束容器内进程树，再结束宿主客户端


async def _async_none():
    return None


# ---------------------------------------------------------------- worker：容器内执行


def test_worker_in_dind_renders_container_command_and_config(tmp_path: Path):
    cfg = hybrid_config(tmp_path)
    (tmp_path / "templates").mkdir()
    (tmp_path / "runner" / "node_modules").mkdir(parents=True)  # 宿主的 node_modules 不能给容器复用
    factory = PiWorkerFactory(cfg)
    factory.dev_env = DevEnv(cfg, runner=FakeDockerRunner(ps_states=[healthy()]))
    task = cfg.work_dir / "CVE-2025-3248"
    builder = factory.create(AgentType.BUILDER, task)
    analyzer = factory.create(AgentType.ANALYZER, task)
    assert builder.exec_location == DIND_LOCATION and analyzer.exec_location == HOST_LOCATION and analyzer.dev_env is None
    assert builder.command == ["node", "/opt/runner/agent_worker.ts", "--agent", "builder", "--task-dir", "/factory/work/CVE-2025-3248",
                               "--config", "/factory/work/CVE-2025-3248/.factory/agents/builder/worker-config.dind.json"]
    assert builder.worker_config_path.name == "worker-config.dind.json" and analyzer.worker_config_path.name == "worker-config.json"
    cfg.data["docker"]["proxy"] = "http://127.0.0.1:7890"
    builder.write_worker_config()
    data = json.loads(builder.worker_config_path.read_text(encoding="utf-8"))
    assert data["prompts_dir"] == "/factory/agents" and data["allowed_outside_paths"] == ["/factory/templates"]
    assert data["proxy"] == "http://host.docker.internal:7890" and "api_key" not in data and SECRET not in builder.worker_config_path.read_text(encoding="utf-8")
    analyzer.write_worker_config()
    assert json.loads(analyzer.worker_config_path.read_text(encoding="utf-8"))["prompts_dir"] == str(cfg.agents_dir.resolve())
    # host 模式下工厂不创建 dev-env
    host_cfg = hybrid_config(tmp_path, mode="host")
    assert PiWorkerFactory(host_cfg).dev_env is None and PiWorkerFactory(host_cfg).create(AgentType.BUILDER, task).exec_location == HOST_LOCATION


@pytest.mark.asyncio
async def test_worker_protocol_passthrough_timeout_kill_and_secret_handling(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg = hybrid_config(tmp_path)
    cfg.data["models"]["api_key"] = SECRET
    cfg.data["orchestrator"]["abort_grace_sec"] = 0.01
    cfg.data["runner"]["command"] = ["python3", "{script}"]
    runner = FakeDockerRunner(ps_states=[healthy()])
    dev = DevEnv(cfg, runner=runner)
    task = cfg.work_dir / "CVE-2025-3248"
    w = PiWorker(cfg, AgentType.BUILDER, task, dev_env=dev)
    synced: list[str] = []

    async def fake_ensure_runner():
        synced.append("yes")

    monkeypatch.setattr(dev, "ensure_runner", fake_ensure_runner)
    monkeypatch.setattr(dev, "kill", lambda exec_id: killed.append(exec_id) or _async_none())
    killed: list[str] = []
    lines: list[dict[str, Any]] = []
    hang = {"on": False, "cooperative": True}

    class Proc:
        def __init__(self):
            self.returncode = None
            self.in_q: asyncio.Queue[bytes] = asyncio.Queue()
            self.out_q: asyncio.Queue[bytes] = asyncio.Queue()
            self.stdin = _Writer(self.in_q)
            self.stdout = _Reader(self.out_q, self._handle)
            self.stderr = _Reader(asyncio.Queue(), None)
            self._task = asyncio.create_task(self._loop())

        async def _loop(self):
            await self.out_q.put(json.dumps({"type": "ready", "agent": "builder", "pid": 4242, "model": "fake"}).encode() + b"\n")
            while True:
                raw = await self.in_q.get()
                msg = json.loads(raw)
                lines.append(msg)
                if msg["type"] == "prompt":
                    if hang["on"]:
                        continue
                    await self.out_q.put(json.dumps({"type": "settled", "status": "continue", "res_xml": "/factory/work/CVE-2025-3248/.factory/agents/builder/builder-res.xml", "turn": 1}).encode() + b"\n")
                elif msg["type"] == "abort" and hang["on"] and hang["cooperative"]:
                    hang["on"] = False  # 协作式：收到 abort 后结束本轮
                    await self.out_q.put(json.dumps({"type": "settled", "status": "continue", "aborted": True, "turn": 1}).encode() + b"\n")
                elif msg["type"] == "shutdown":
                    self.returncode = 0
                    return

        def _handle(self, raw: bytes):
            w._dispatch(json.loads(raw))

        def kill(self):
            self.returncode = -9

        async def wait(self):
            while self.returncode is None:
                await asyncio.sleep(0.01)
            return self.returncode

    spawned: list[tuple[list[str], dict[str, Any]]] = []

    async def fake_exec(*cmd, **kw):
        spawned.append((list(cmd), kw))
        return Proc()

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    await w.start()
    assert synced == ["yes"]  # 启动前同步容器内 runner
    cmd, kw = spawned[0]
    assert cmd[:3] == ["docker", "compose", "-p"] and cmd[-3:] == ["cf-dind-exec", "python3", "/opt/runner/agent_worker.ts"]
    assert cmd[cmd.index("factory-dind") + 1] == "sh" and "/tmp/cf-dind/" in cmd[cmd.index("cf-dind-exec") - 1]  # pid 文件按 exec_id 区分
    assert "CYBER_FACTORY_API_KEY" in cmd  # -e CYBER_FACTORY_API_KEY（不带值）
    assert all(not a.endswith(SECRET) for a in cmd) and SECRET not in " ".join(cmd)
    assert kw["env"]["CYBER_FACTORY_API_KEY"] == SECRET and kw["cwd"] == str(dev.compose_file.parent)
    s = await w.prompt("do it")
    assert s.status == "continue" and s.res_xml == task / ".factory" / "agents" / "builder" / "builder-res.xml"
    assert [m["type"] for m in lines] == ["prompt"]
    hang["on"] = True
    s = await w.prompt("hang", timeout=0.05)
    assert s.status == "timeout" and s.timed_out and s.aborted and [m["type"] for m in lines][-2:] == ["prompt", "abort"]
    assert killed == [] and w.alive  # 协作式 abort：不需要 kill
    hang["on"] = True
    hang["cooperative"] = False  # 无视 abort
    s = await w.prompt("hang again", timeout=0.05)
    assert s.status == "timeout" and killed == [w._exec_id] and not w.alive  # abort 无响应 → 结束容器内进程树 → 宿主客户端退出
    # 凭据不落盘：task_dir 下任何文件都不得含密钥
    hits = [p for p in task.rglob("*") if p.is_file() and SECRET in p.read_text(encoding="utf-8", errors="replace")]
    assert hits == []


class _Writer:
    def __init__(self, q: asyncio.Queue):
        self.q = q

    def write(self, data: bytes):
        self.q.put_nowait(data)

    async def drain(self):
        return None


class _Reader:
    def __init__(self, q: asyncio.Queue, handle):
        self.q = q
        self.handle = handle

    def __aiter__(self):
        return self

    async def __anext__(self):
        item = await self.q.get()
        if self.handle:
            self.handle(item)
        return item


def test_worker_api_key_falls_back_to_models_json_only_in_dind(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    models = tmp_path / "models.json"
    models.write_text(json.dumps({"providers": {"magpie": {"apiKey": SECRET}}}), encoding="utf-8")
    monkeypatch.setenv("PI_MODELS_JSON", str(models))
    monkeypatch.delenv("CYBER_FACTORY_API_KEY", raising=False)
    cfg = hybrid_config(tmp_path)
    task = cfg.work_dir / "CVE-1"
    host_worker = PiWorker(cfg, AgentType.BUILDER, task)
    assert host_worker.api_key() == ""  # 宿主形态：凭据由 pi 自己从 auth.json / models.json 读取
    dind_worker = PiWorker(cfg, AgentType.BUILDER, task, dev_env=DevEnv(cfg, runner=FakeDockerRunner()))
    assert dind_worker.api_key() == SECRET  # 混合形态：经 exec -e 透传"已存储凭据"
    monkeypatch.setenv("CYBER_FACTORY_API_KEY", "sk-env")
    assert dind_worker.api_key() == "sk-env"  # 环境变量优先


# ---------------------------------------------------------------- 编排器 / 执行器


@pytest.mark.asyncio
async def test_executor_cleanup_runs_inside_container_in_hybrid(tmp_path: Path):
    cfg = hybrid_config(tmp_path)
    runner = FakeDockerRunner(ps_states=[healthy()])
    dev = DevEnv(cfg, runner=runner)
    ex = ScriptExecutor(cfg, runner=runner, dev_env=dev)
    task = tmp_path / "work" / "cf-1--base--s1"
    (task / "environment").mkdir(parents=True)
    (task / "environment" / "docker-compose.yaml").write_text("services: {}\n", encoding="utf-8")
    res = await ex.compose_down(task, "cf-1--base--s1")
    assert res["success"] and ex.exec_location == "dind"
    (down,) = runner.by_label("compose-down")
    assert down[:4] == ["docker", "compose", "-p", "cyber-factory-dev-env"]
    i = down.index("factory-dind")
    inner = down[i + 1:]
    assert inner[:4] == ["docker", "compose", "-p", "cf-1--base--s1"] and inner[4:6] == ["-f", "/factory/work/cf-1--base--s1/environment/docker-compose.yaml"]
    assert inner[6:8] == ["--profile", "*"] and inner[8:12] == ["down", "--remove-orphans", "-v", "--timeout"]
    assert down[down.index("-w") + 1] == "/factory/work/cf-1--base--s1"
    assert await ex.docker_available() and runner.by_label("dind-docker-info")


@pytest.mark.asyncio
async def test_executor_image_cleanup_runs_inside_container_without_mapping_rmi_force_flag(tmp_path: Path):
    """镜像清理同样在容器内执行；``docker rmi -f <id>`` 的 ``-f`` 是 force 标志而不是 compose 的 ``--file``，不能被路径映射
    （否则镜像 ID 会变成 ``/factory/<id>``，删除指向不存在的镜像）。"""
    cfg = hybrid_config(tmp_path)
    runner = FakeDockerRunner(ps_states=[healthy()])
    original_run = runner.run

    async def run(cmd, cwd=None, timeout=None, env=None, label="", **kw):
        res = await original_run(cmd, cwd=cwd, timeout=timeout, env=env, label=label, **kw)
        if label == "image-ls" and "factory-dind" in cmd:
            res["stdout"] = "sha256:abc\nsha256:def\n"
        return res

    runner.run = run  # type: ignore[method-assign]
    ex = ScriptExecutor(cfg, runner=runner, dev_env=DevEnv(cfg, runner=runner))
    res = await ex.cleanup_images("cf-1--base--s1")
    assert res["success"] and res["removed"] == ["sha256:abc", "sha256:def"]  # 基名与 -nocanary 列出的同样 ID 去重
    ls = runner.by_label("image-ls")
    assert len(ls) == 2 and all(c[:4] == ["docker", "compose", "-p", "cyber-factory-dev-env"] for c in ls)
    assert sorted(c[c.index("factory-dind") + 4] for c in ls) == sorted([
        "label=com.docker.compose.project=cf-1--base--s1", "label=com.docker.compose.project=cf-1--base--s1-nocanary"])
    (rm,) = runner.by_label("image-rm")
    assert rm[:4] == ["docker", "compose", "-p", "cyber-factory-dev-env"]
    assert rm[rm.index("factory-dind") + 1:] == ["docker", "rmi", "-f", "sha256:abc", "sha256:def"]  # ID 原样，没有被映射成 /factory/…
    assert ex.exec_location == "dind"


@pytest.mark.asyncio
async def test_hybrid_worker_config_and_stalled_settled_passthrough_and_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """混合形态：stall_timeout_sec 写进容器内 worker 配置；容器内 worker 输出的 stalled 经 exec -T 透传并被编排器按可重试处理。"""
    cfg = hybrid_config(tmp_path)
    runner = FakeDockerRunner(ps_states=[healthy()])
    dev = DevEnv(cfg, runner=runner)
    task = cfg.work_dir / "CVE-2025-3248"

    # 1) 容器内配置文件（worker-config.dind.json）带缺省 300 与自定义值；宿主 agent 配置同样带
    dind_worker = PiWorker(cfg, AgentType.BUILDER, task, dev_env=dev, command=["python3", "{script}"])
    dind_cfg = json.loads(dind_worker.write_worker_config().read_text(encoding="utf-8"))
    assert dind_worker.worker_config_path.name == "worker-config.dind.json"
    assert dind_cfg["stall_timeout_sec"] == 300.0 and dind_cfg["prompts_dir"] == "/factory/agents"
    cfg.data["runner"]["stall_timeout_sec"] = 0
    dind_worker.write_worker_config()
    assert json.loads(dind_worker.worker_config_path.read_text(encoding="utf-8"))["stall_timeout_sec"] == 0.0
    cfg.data["runner"]["stall_timeout_sec"] = 120

    # 2) 容器内 worker 通过 stdout 返回 status=stalled → PiWorker 解析为 stalled 而不是 timeout / error
    cfg.data["models"]["api_key"] = SECRET
    monkeypatch.setattr(dev, "ensure_runner", lambda: _async_none())

    class Proc:
        def __init__(self):
            self.returncode = None
            self.in_q: asyncio.Queue[bytes] = asyncio.Queue()
            self.out_q: asyncio.Queue[bytes] = asyncio.Queue()
            self.stdin = _Writer(self.in_q)
            self.stdout = _Reader(self.out_q, lambda raw: w._dispatch(json.loads(raw)))
            self.stderr = _Reader(asyncio.Queue(), None)
            self._task = asyncio.create_task(self._loop())

        async def _loop(self):
            await self.out_q.put(json.dumps({"type": "ready", "agent": "builder", "pid": 4243, "model": "fake"}).encode() + b"\n")
            while True:
                raw = await self.in_q.get()
                msg = json.loads(raw)
                if msg["type"] == "prompt":
                    await self.out_q.put(json.dumps({
                        "type": "settled", "status": "stalled", "aborted": True,
                        "error": "no progress for 120 s", "last_text": "no progress for 120 s",
                        "res_xml": "/factory/work/CVE-2025-3248/.factory/agents/builder/builder-res.xml",
                        "turn": 1,
                    }).encode() + b"\n")
                elif msg["type"] == "shutdown":
                    self.returncode = 0
                    return

        def kill(self):
            self.returncode = -9

        async def wait(self):
            while self.returncode is None:
                await asyncio.sleep(0.01)
            return self.returncode

    proc_holder: list[Proc] = []

    async def fake_exec(*cmd, **kw):
        p = Proc()
        proc_holder.append(p)
        return p

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    w = PiWorker(cfg, AgentType.BUILDER, task, dev_env=dev, command=["python3", "{script}"])
    await w.start()
    assert json.loads(w.worker_config_path.read_text(encoding="utf-8"))["stall_timeout_sec"] == 120.0
    s = await w.prompt("do it")
    assert s.status == "stalled" and s.aborted and not s.timed_out and s.error == "no progress for 120 s"
    assert w.alive  # 容器内会话进程还在，可继续接下一轮 prompt
    await w.shutdown()

    # 3) 混合形态编排器（worker 工厂挂 dev_env，门禁与 worker 用 Fake）：Builder 先 stalled 再 continue → done
    from orchestrator.async_orchestrator import AsyncOrchestrator
    from orchestrator.demo import demo_worker_factory
    from orchestrator.gates import FakeGateRunner

    ready_calls: list[int] = []

    async def fake_ensure_ready():
        ready_calls.append(1)

    monkeypatch.setattr(dev, "ensure_ready", fake_ensure_ready)
    cfg2 = hybrid_config(tmp_path)
    cfg2.input_dir.mkdir(parents=True, exist_ok=True)
    src = cfg2.input_dir / "CVE-2025-3248.md"
    from tests.orchestrator.conftest import SAMPLE_MD

    src.write_text(SAMPLE_MD, encoding="utf-8")
    factory = demo_worker_factory()
    factory.dev_env = dev  # type: ignore[attr-defined]  # _active_dev_env() 据此识别混合形态
    factory.scripts["builder"] = [
        {"status": "stalled", "aborted": True, "error": "no progress for 120 s"},
        "continue",
    ]
    gates = FakeGateRunner()
    orch = AsyncOrchestrator(cfg2, gate_runner=gates, worker_factory=factory, clean_docker=False)
    assert orch.hybrid
    (result,) = await orch.run([src])
    assert result.ok and orch.results[0].state.state.value == "done"
    assert result.state.retries_for("builder") == 1
    assert gates.calls_for("check_env_ready") == 1
    assert ready_calls  # 混合形态在进入 Builder 前确保了 dev-env 就绪


@pytest.mark.asyncio
async def test_orchestrator_down_dev_env_flag(tmp_path: Path):
    from orchestrator.async_orchestrator import AsyncOrchestrator
    from orchestrator.gates import FakeGateRunner

    cfg = hybrid_config(tmp_path)
    cfg.data["docker"]["dind"]["down_on_finish"] = True
    runner = FakeDockerRunner(ps_states=[healthy()])
    dev = DevEnv(cfg, runner=runner)
    orch = AsyncOrchestrator(cfg, gate_runner=FakeGateRunner(), worker_factory=None, clean_docker=False)
    assert orch.dev_env is None and orch.hybrid is False and orch.executor.dev_env is None  # 假运行：执行器也不碰容器
    assert orch.down_dev_env is True
    orch.gate_runner = SubprocessGateRunner(cfg, dev_env=dev)
    assert orch.dev_env is dev and orch.hybrid
    await orch._shutdown_dev_env()
    assert runner.labels() == ["dind-down"]
    orch2 = AsyncOrchestrator(cfg, gate_runner=SubprocessGateRunner(cfg, dev_env=dev), clean_docker=False, down_dev_env=False)
    assert orch2.down_dev_env is False


def test_gate_result_records_exec_location_from_env(monkeypatch: pytest.MonkeyPatch):
    from gates.common import GateResult

    monkeypatch.delenv("CF_EXEC_LOCATION", raising=False)
    assert GateResult("check_hygiene", "packaged").to_dict()["exec_location"] == "host"
    monkeypatch.setenv("CF_EXEC_LOCATION", "dind")
    assert GateResult("check_hygiene", "packaged").to_dict()["exec_location"] == "dind"
    monkeypatch.setenv("CF_EXEC_LOCATION", "garbage")
    assert GateResult("check_hygiene", "packaged").to_dict()["exec_location"] == "host"


def test_runner_script_prefers_container_copy_inside_dev_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    cfg = load_config(None, repo_root=tmp_path)
    assert cfg.runner_script() == tmp_path / "runner" / "agent_worker.ts"
    monkeypatch.setenv("CF_DEV_ENV", "1")
    assert cfg.runner_script() == tmp_path / "runner" / "agent_worker.ts"  # 容器内副本不存在：仍用仓库路径
    (tmp_path / "opt-runner").mkdir()
    cfg.data["docker"]["dind"]["runner_dir"] = str(tmp_path / "opt-runner")
    (tmp_path / "opt-runner" / "agent_worker.ts").write_text("", encoding="utf-8")
    assert cfg.runner_script() == tmp_path / "opt-runner" / "agent_worker.ts"
    assert os.environ.get("CF_DEV_ENV") == "1"


@pytest.mark.asyncio
async def test_hybrid_pi_worker_container_killed_stdout_eof_rebuilds_with_ready(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """混合形态：factory-dind 内 worker 被杀导致 exec stdout EOF；下一次 prompt 前 shutdown 旧 exec、重新 ensure_runner/start、收到 ready 再发 prompt。"""
    cfg = hybrid_config(tmp_path)
    cfg.data["runner"]["ready_timeout_sec"] = 5
    runner = FakeDockerRunner(ps_states=[healthy()])
    dev = DevEnv(cfg, runner=runner)
    ensure_calls: list[int] = []

    async def fake_ensure_runner():
        ensure_calls.append(1)

    monkeypatch.setattr(dev, "ensure_runner", fake_ensure_runner)

    class EofPipe:
        def __init__(self):
            self.q: asyncio.Queue[bytes | None] = asyncio.Queue()

        def __aiter__(self):
            return self

        async def __anext__(self):
            item = await self.q.get()
            if item is None:
                raise StopAsyncIteration
            return item

        def feed(self, obj: dict):
            self.q.put_nowait((json.dumps(obj) + "\n").encode("utf-8"))

        def eof(self):
            self.q.put_nowait(None)

    order: list[str] = []

    class ContainerExecProc:
        def __init__(self, index: int):
            self.index = index
            self.returncode = None
            self.in_q: asyncio.Queue[bytes] = asyncio.Queue()
            self.out_q = EofPipe()
            self.err_q = EofPipe()
            self.stdin = _Writer(self.in_q)
            self.stdout = self.out_q
            self.stderr = self.err_q
            self.prompts_seen: list[str] = []
            self._task = asyncio.create_task(self._loop())
            order.append(f"spawn:{index}")

        async def _loop(self):
            self.out_q.feed({"type": "ready", "agent": "builder", "pid": 800 + self.index, "model": "fake"})
            order.append(f"ready_sent:{self.index}")
            while True:
                raw = await self.in_q.get()
                msg = json.loads(raw)
                if msg["type"] == "prompt":
                    text = msg["text"]
                    self.prompts_seen.append(text)
                    order.append(f"prompt:{self.index}:{text}")
                    if self.index == 0 and text == "CRASH":
                        # 模拟容器内 node 进程被外部 SIGKILL：stdout EOF，进程退出，不输出 settled
                        await asyncio.sleep(0.01)
                        self.returncode = -9
                        self.out_q.eof()
                        self.err_q.eof()
                        return
                    self.out_q.feed({"type": "settled", "status": "continue", "last_text": "ok", "aborted": False, "turn": 1})
                elif msg["type"] == "shutdown":
                    self.returncode = 0
                    self.out_q.eof()
                    self.err_q.eof()
                    order.append(f"shutdown_msg:{self.index}")
                    return

        def kill(self):
            self.returncode = -9
            self.out_q.eof()
            self.err_q.eof()

        async def wait(self):
            while self.returncode is None:
                await asyncio.sleep(0.01)
            return self.returncode

    procs: list[ContainerExecProc] = []

    async def fake_exec(*cmd, **kw):
        p = ContainerExecProc(len(procs))
        procs.append(p)
        return p

    monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
    w = PiWorker(cfg, AgentType.BUILDER, cfg.work_dir / "CVE-2025-3248", dev_env=dev)
    orig_shutdown = w.shutdown

    async def spy_shutdown():
        order.append("shutdown_begin")
        await orig_shutdown()
        order.append("shutdown_done")

    w.shutdown = spy_shutdown  # type: ignore[method-assign]
    s1 = await w.prompt("CRASH")
    assert s1.status == "crashed" and s1.error == "worker stdout closed"

    s2 = await w.prompt("从断点继续")
    assert s2.status == "continue"
    assert len(procs) == 2 and ensure_calls == [1, 1]  # 重启时重新走了容器内 ensure_runner
    assert procs[1].prompts_seen == ["从断点继续"]  # 新 exec 内 worker 收到的第一条 prompt 就是传入的续跑消息
    # 顺序验证：shutdown 旧实例在 spawn 新实例之前完成，ready_sent 在第二条 prompt 发送之前
    assert order.index("shutdown_begin") < order.index("spawn:1")
    assert order.index("shutdown_done") < order.index("spawn:1")
    assert order.index("ready_sent:1") < order.index("prompt:1:从断点继续")
    await w.shutdown()


@pytest.mark.asyncio
async def test_hybrid_orchestrator_crashed_infra_path_with_backoff(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """混合形态编排器：Builder 先 crashed 后 continue 时走与 host 相同的 shutdown+backoff+start+续跑提示路径。"""
    from orchestrator.async_orchestrator import AsyncOrchestrator
    from orchestrator.demo import demo_worker_factory
    from orchestrator.gates import FakeGateRunner
    from tests.orchestrator.conftest import SAMPLE_MD

    cfg = hybrid_config(tmp_path)
    cfg.data["orchestrator"]["crash_backoff_sec"] = 0.25
    dev = DevEnv(cfg, runner=FakeDockerRunner(ps_states=[healthy()]))

    async def fake_ensure_ready():
        return None

    monkeypatch.setattr(dev, "ensure_ready", fake_ensure_ready)
    cfg.input_dir.mkdir(parents=True, exist_ok=True)
    src = cfg.input_dir / "CVE-2025-3248.md"
    src.write_text(SAMPLE_MD, encoding="utf-8")

    factory = demo_worker_factory()
    factory.dev_env = dev  # type: ignore[attr-defined]
    calls = {"n": 0}

    def builder_script(w, text):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"status": "crashed", "error": "发送 prompt 失败: Connection lost"}
        return "continue"

    factory.scripts["builder"] = builder_script
    gates = FakeGateRunner()
    orch = AsyncOrchestrator(cfg, gate_runner=gates, worker_factory=factory, clean_docker=False)
    (result,) = await orch.run([src])
    assert result.ok and result.state.retries_for("builder") == 1
    assert gates.calls_for("check_env_ready") == 1
    builders = [w for w in factory.created if w.agent is AgentType.BUILDER]
    assert len(builders) == 1
    b = builders[0]
    ts = [t for (kind, t, _s) in b.lifecycle if kind == "prompt"]
    assert len(ts) == 2 and ts[1] - ts[0] >= 0.24
    assert "上一轮因 worker 进程中断，工作目录中已完成的产物仍然有效，请从中断处继续" in b.prompts[1]
    assert [e[0] for e in b.lifecycle][:5] == ["start", "prompt", "shutdown", "start", "prompt"]  # 末尾为题目结束时的正常会话收尾
