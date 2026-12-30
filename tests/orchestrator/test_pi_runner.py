"""PiWorker：JSON-lines 协议、usage 统计、超时 → abort → 等待 → kill。"""

from __future__ import annotations

import json
import shutil
import sys
import textwrap
from pathlib import Path

import pytest

from orchestrator.config import Config
from orchestrator.models import AgentType, Settled, Usage
from orchestrator.pi_runner import FakeWorker, PiWorker, normalize_settled

# 假 worker：按 JSON-lines 协议工作。prompt 文本含 "hang" 时永久挂起；
# 含 "abortable" 时挂起但收到 abort 会结束；否则立刻 settled。
FAKE_WORKER = textwrap.dedent(
    """
    import json, sys
    last_text = ""
    hang = False
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        t = msg.get("type")
        if t == "prompt":
            last_text = msg.get("text", "")
            print(json.dumps({"type": "event", "kind": "tool_call", "tool": "read"}), flush=True)
            print(json.dumps({"type": "event", "kind": "usage", "usage": {"input_tokens": 10, "output_tokens": 2}}), flush=True)
            if "hang" in last_text or "abortable" in last_text:
                hang = True
                continue
            print(json.dumps({"type": "event", "kind": "guard_block", "tool": "bash", "reason": "pip install blocked"}), flush=True)
            print(json.dumps({"type": "ready", "agent": "builder", "pid": 1, "model": "magpie/glm-5.4", "tools": ["read"]}), flush=True)
            print(json.dumps({"type": "log", "level": "warn", "message": "hello from worker"}), flush=True)
            print(json.dumps({"type": "settled", "status": "continue", "res_xml": ".factory/agents/builder/builder-res.xml",
                              "last_text": "ok: " + last_text[:20], "turn": 1, "aborted": False,
                              "usage": {"input": 100, "output": 50, "cacheRead": 0, "cacheWrite": 0, "total": 150, "cost": 0.01},
                              "turn_usage": {"input": 100, "output": 50, "cacheRead": 10, "cacheWrite": 0, "total": 150, "cost": 0.01}}), flush=True)
        elif t == "abort":
            if hang and "abortable" in last_text:
                print(json.dumps({"type": "settled", "status": "continue", "last_text": "aborted"}), flush=True)
                hang = False
        elif t == "shutdown":
            break
    """
)


@pytest.fixture
def worker_script(tmp_path: Path) -> Path:
    p = tmp_path / "fake_worker.py"
    p.write_text(FAKE_WORKER, encoding="utf-8")
    return p


def make_worker(config: Config, tmp_path: Path, script: Path, **kw) -> PiWorker:
    task_dir = tmp_path / "task"
    task_dir.mkdir(exist_ok=True)
    command = kw.pop("command", [sys.executable, str(script)])
    return PiWorker(config, AgentType.BUILDER, task_dir, command=command, **kw)


@pytest.mark.asyncio
async def test_prompt_returns_settled_and_accumulates_usage(config: Config, tmp_path: Path, worker_script: Path):
    config.data["orchestrator"]["abort_grace_sec"] = 0.5
    w = make_worker(config, tmp_path, worker_script)
    await w.start()
    assert w.alive and w.pid
    assert w.worker_config_path.exists()
    cfg = json.loads(w.worker_config_path.read_text(encoding="utf-8"))
    # 字段与 runner/agent_worker.ts loadConfig() 一致；不含任何机密
    assert set(cfg) == {"provider", "model", "thinking", "prompts_dir", "task_id", "compose_project", "allowed_outside_paths", "stall_timeout_sec"}
    assert cfg["stall_timeout_sec"] == 300.0  # 缺省无进展超时
    assert cfg["compose_project"] == "cf-task"  # docker_project_name("cf-", "task")：guard 严格比对用
    assert cfg["allowed_outside_paths"] == []  # 临时仓库无 templates/
    assert cfg["provider"] == "magpie" and cfg["model"] == "glm-5.4" and cfg["thinking"] == "medium"
    assert Path(cfg["prompts_dir"]).is_absolute() and cfg["task_id"] == "task"
    s = await w.prompt("do the thing")
    assert s.status == "continue" and s.ok
    assert s.res_xml == tmp_path / "task" / ".factory" / "agents" / "builder" / "builder-res.xml"
    assert s.usage["total"] == 150 and s.turn == 1 and s.aborted is False
    assert s.session_usage["total"] == 150
    # 成本以 settled.turn_usage 为准：usage 事件不重复累计
    assert w.usage.total_tokens == 150 and w.usage.prompt_count == 1 and w.usage.cost == pytest.approx(0.01)
    assert w.usage.cache_read_tokens == 10
    assert w.ready and w.ready_info["model"] == "magpie/glm-5.4" and w.guard_blocks == 1
    await w.shutdown()
    assert not w.alive


@pytest.mark.asyncio
async def test_timeout_sends_abort_waits_then_kills(config: Config, tmp_path: Path, worker_script: Path):
    config.data["orchestrator"]["abort_grace_sec"] = 0.4
    w = make_worker(config, tmp_path, worker_script)
    s = await w.prompt("please hang forever", timeout=0.3)
    assert s.status == "timeout" and s.timed_out
    assert w.proc is not None and w.proc.returncode is not None  # 已被 kill
    assert not w.alive


@pytest.mark.asyncio
async def test_timeout_with_cooperative_worker_returns_after_abort(config: Config, tmp_path: Path, worker_script: Path):
    config.data["orchestrator"]["abort_grace_sec"] = 2.0
    w = make_worker(config, tmp_path, worker_script)
    s = await w.prompt("abortable hang", timeout=0.3)
    assert s.status == "timeout" and s.timed_out
    assert w.alive  # abort 被接受，无需 kill
    await w.shutdown()


@pytest.mark.asyncio
async def test_dead_worker_is_restarted_on_next_prompt(config: Config, tmp_path: Path, worker_script: Path):
    w = make_worker(config, tmp_path, worker_script)
    await w.start()
    await w.kill()
    assert not w.alive
    s = await w.prompt("again")
    assert s.status == "continue" and w.alive
    await w.shutdown()


@pytest.mark.asyncio
async def test_send_failure_yields_crashed(config: Config, tmp_path: Path, worker_script: Path):
    w = make_worker(config, tmp_path, worker_script, command=[sys.executable, str(tmp_path / "missing.py")])
    with pytest.raises(RuntimeError):
        await w.start()


def test_normalize_settled_variants(tmp_path: Path):
    s = normalize_settled(AgentType.JUDGER, {"status": "pause", "target_file": "instruction.md", "reason": "x"}, tmp_path, 0.0)
    assert s.status == "pause" and s.target_file == "instruction.md" and s.reason == "x"
    s = normalize_settled(AgentType.JUDGER, "error", tmp_path, 0.0)
    assert s.status == "error"
    s = normalize_settled(AgentType.JUDGER, None, tmp_path, 0.0)
    assert s.status == "continue"
    s = normalize_settled(AgentType.JUDGER, Settled(status="continue"), tmp_path, 0.0)
    assert s.status == "continue"


def test_usage_add_merges_token_naming_variants():
    u = Usage()
    u.add({"prompt_tokens": 5, "completion_tokens": 3, "duration_ms": 250})
    u.add({"input_tokens": 1, "output_tokens": 1, "total_tokens": 4})
    assert (u.input_tokens, u.output_tokens, u.total_tokens) == (6, 4, 12)
    assert u.prompt_count == 2
    assert u.duration_sec == pytest.approx(0.25)


@pytest.mark.asyncio
@pytest.mark.asyncio
async def test_fake_worker_scripts_and_transcript(tmp_path: Path):
    w = FakeWorker(AgentType.VALIDATOR, tmp_path, [{"status": "pause", "target_file": "environment/docker-compose.yaml", "reason": "needs fixed"}])
    s = await w.prompt("go")
    assert s.status == "pause" and s.res_xml.exists()
    assert "environment/docker-compose.yaml" in s.res_xml.read_text(encoding="utf-8")
    s2 = await w.prompt("go again")  # 最后一项重复
    assert s2.status == "pause"
    assert w.prompts == ["go", "go again"] and w.turn == 2
    assert w.transcript_path.exists()


DUMP_ENV_WORKER = textwrap.dedent(
    """
    import json, os, sys
    # 把环境变量 dump 到 task_dir 之外的文件，然后像正常 worker 一样应答一次 prompt
    with open(sys.argv[1], "w", encoding="utf-8") as fh:
        json.dump({"CYBER_FACTORY_API_KEY": os.environ.get("CYBER_FACTORY_API_KEY")}, fh)
    for line in sys.stdin:
        if line.strip():
            print(json.dumps({"type": "settled", "status": "continue", "last_text": "ok"}), flush=True)
    """
)


@pytest.mark.asyncio
async def test_api_key_never_written_under_task_dir_but_passed_via_env(config: Config, tmp_path: Path):
    """§11：模型凭据只读，禁止写入工作目录 / 交付包 —— 密钥只能经子进程环境变量传递。"""
    secret = "sk-test-SECRET-0123456789"
    config.data["models"]["api_key"] = secret
    dump = tmp_path / "env_dump.json"
    script = tmp_path / "dump_worker.py"
    script.write_text(DUMP_ENV_WORKER, encoding="utf-8")
    task_dir = tmp_path / "task"
    w = PiWorker(config, AgentType.ANALYZER, task_dir, command=[sys.executable, str(script), str(dump)])
    w.write_worker_config()
    await w.start()
    settled = await w.prompt("hello")
    assert settled.status == "continue"
    # 1) task_dir 下任何文件都不得包含密钥
    hits = [p for p in task_dir.rglob("*") if p.is_file() and secret in p.read_text(encoding="utf-8", errors="replace")]
    assert hits == [], f"密钥泄漏到工作目录: {hits}"
    # 2) 子进程 env 中包含密钥
    assert json.loads(dump.read_text(encoding="utf-8"))["CYBER_FACTORY_API_KEY"] == secret
    await w.shutdown()
    # 未配置密钥时不下发
    config.data["models"]["api_key"] = None
    assert "CYBER_FACTORY_API_KEY" not in PiWorker(config, AgentType.ANALYZER, task_dir, command=[sys.executable, str(script), str(dump)]).worker_env() or not PiWorker(config, AgentType.ANALYZER, task_dir, command=[sys.executable, str(script), str(dump)]).api_key()


STALLED_THEN_CONTINUE_WORKER = textwrap.dedent(
    """
    import json, sys
    n = 0
    for line in sys.stdin:
        if not line.strip():
            continue
        msg = json.loads(line)
        if msg.get("type") == "prompt":
            n += 1
            if n == 1:
                print(json.dumps({"type": "settled", "status": "stalled", "aborted": True,
                                  "error": "no progress for 300 s", "last_text": "no progress for 300 s",
                                  "turn": n, "turn_usage": {"input": 10, "output": 2, "total": 12, "cost": 0.002}}), flush=True)
            else:
                print(json.dumps({"type": "settled", "status": "continue", "aborted": False, "last_text": "ok",
                                  "turn": n, "turn_usage": {"input": 5, "output": 1, "total": 6, "cost": 0.001}}), flush=True)
        elif msg.get("type") in ("shutdown", "abort"):
            if msg.get("type") == "shutdown":
                break
    """
)


@pytest.mark.asyncio
async def test_pi_worker_parses_stalled_settled_and_keeps_session_for_retry(config: Config, tmp_path: Path):
    """worker 自行报告 status=stalled（非 Python 侧整轮超时）时：PiWorker 不覆盖为 timeout、不标 timed_out，进程可继续复用。"""
    script = tmp_path / "stalled_worker.py"
    script.write_text(STALLED_THEN_CONTINUE_WORKER, encoding="utf-8")
    config.data["runner"]["stall_timeout_sec"] = 300
    w = make_worker(config, tmp_path, script)
    s = await w.prompt("go")
    assert s.status == "stalled" and not s.ok
    assert s.aborted is True and s.timed_out is False
    assert s.error == "no progress for 300 s" and s.protocol_error is None
    assert s.usage["input"] == 10 and w.alive
    s2 = await w.prompt("resume")
    assert s2.status == "continue" and w.alive
    await w.shutdown()


def test_worker_config_carries_stall_timeout_default_and_disable(config: Config, tmp_path: Path):
    w = PiWorker(config, AgentType.BUILDER, tmp_path / "task", command=["node", "x"])
    assert json.loads(w.write_worker_config().read_text(encoding="utf-8"))["stall_timeout_sec"] == 300.0
    for value in (45, 0, -1):
        config.data["runner"]["stall_timeout_sec"] = value
        assert json.loads(w.write_worker_config().read_text(encoding="utf-8"))["stall_timeout_sec"] == float(value)


def test_worker_config_carries_bash_default_timeout_only_when_configured(config: Config, tmp_path: Path):
    """`runner.bash_default_timeout_sec` → worker-config.json 的 `bash_default_timeout_sec`（runner 据此给未指定 timeout 的 bash 调用补缺省超时）。"""
    task_dir = tmp_path / "task"
    w = PiWorker(config, AgentType.BUILDER, task_dir, command=["node", "x"])
    w.write_worker_config()
    assert "bash_default_timeout_sec" not in json.loads(w.worker_config_path.read_text(encoding="utf-8"))
    config.data.setdefault("runner", {})["bash_default_timeout_sec"] = 600
    w.write_worker_config()
    assert json.loads(w.worker_config_path.read_text(encoding="utf-8"))["bash_default_timeout_sec"] == 600.0
    config.data["runner"]["bash_default_timeout_sec"] = 0
    w.write_worker_config()
    assert "bash_default_timeout_sec" not in json.loads(w.worker_config_path.read_text(encoding="utf-8"))


# ---------------------------------------------------------------- 启动命令模板与 node_flags


def _fake_node_version(monkeypatch: pytest.MonkeyPatch, version: str) -> None:
    from orchestrator import pi_runner

    pi_runner.PiWorker._NODE_FLAGS_CACHE.clear()

    class _R:
        stdout = f"v{version}\n"

    monkeypatch.setattr(pi_runner.subprocess, "run", lambda *a, **k: _R())


@pytest.mark.parametrize("version,flags", [("22.18.0", []), ("26.13.1", []), ("22.17.0", ["--import", "tsx"]), ("20.11.1", ["--import", "tsx"])])
def test_runner_command_template_applies_node_flags(config: Config, monkeypatch: pytest.MonkeyPatch, version: str, flags: list[str]) -> None:
    """缺省 runner.command 含 {node_flags}：Node < 22.18 渲染为 --import tsx，否则该参数被去掉而不是留下空参数。"""
    from orchestrator import pi_runner

    _fake_node_version(monkeypatch, version)
    w = pi_runner.PiWorker(config, AgentType.BUILDER, config.work_dir / "CVE-X")
    script = str(config.repo_root / "runner" / "agent_worker.ts")
    node = shutil.which("node") or "node"
    assert w.command == ["node", *flags, script, "--agent", "builder", "--task-dir", str(config.work_dir / "CVE-X"), "--config", str(w.worker_config_path)]
    assert "" not in w.command
    # 用户自定义模板没有 {node_flags} 时，旧版 Node 仍然自动补 --import tsx（放在脚本路径之前）
    config.data["runner"]["command"] = ["node", "{script}", "--agent", "{agent}"]
    w2 = pi_runner.PiWorker(config, AgentType.BUILDER, config.work_dir / "CVE-X")
    assert w2.command == ["node", *flags, script, "--agent", "builder"]
    config.data["runner"]["command"] = []
    w3 = pi_runner.PiWorker(config, AgentType.BUILDER, config.work_dir / "CVE-X")
    assert w3.command[: 1 + len(flags)] == [node, *flags] and w3.command[1 + len(flags)] == script  # 回退路径用 which 解析的 node


def test_worker_log_tag_identifies_task_in_batch_mode(config: Config, tmp_path: Path):
    """批次模式下 worker 日志前缀带 task_id（Stage 2 之前即 CVE 编号）：只写 [builder] 时无法分辨是哪道题的会话。"""
    task_dir = tmp_path / "CVE-2024-36399"
    w = PiWorker(config, AgentType.BUILDER, task_dir, command=["node", "x"])
    assert w.log_tag == "CVE-2024-36399/builder"
    w2 = PiWorker(config, AgentType.VALIDATOR, tmp_path / "x", task_id="cf-639-lantern--base--s51918268", command=["node", "x"])
    assert w2.log_tag == "cf-639-lantern--base--s51918268/validator"
