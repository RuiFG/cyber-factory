"""PiWorker：JSON-lines 协议、usage 统计、超时 → abort → 等待 → kill。"""

from __future__ import annotations

import json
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
            print(json.dumps({"type": "settled", "status": "continue", "res_xml": ".factory/agents/builder/builder-res.xml",
                              "last_text": "ok: " + last_text[:20],
                              "usage": {"input_tokens": 100, "output_tokens": 50, "total_tokens": 150}}), flush=True)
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
    return PiWorker(config, AgentType.BUILDER, task_dir, command=command, startup_timeout=5, **kw)


@pytest.mark.asyncio
async def test_prompt_returns_settled_and_accumulates_usage(config: Config, tmp_path: Path, worker_script: Path):
    config.data["orchestrator"]["abort_grace_sec"] = 0.5
    w = make_worker(config, tmp_path, worker_script)
    await w.start()
    assert w.alive and w.pid
    assert w.worker_config_path.exists()
    cfg = json.loads(w.worker_config_path.read_text(encoding="utf-8"))
    assert cfg["agent"] == "builder" and cfg["model"] == "glm-5.4" and cfg["docker"] is True
    s = await w.prompt("do the thing")
    assert s.status == "continue" and s.ok
    assert s.res_xml == tmp_path / "task" / ".factory" / "agents" / "builder" / "builder-res.xml"
    assert s.usage["total_tokens"] == 150
    assert w.usage.total_tokens == 162  # settled.usage(150) + usage 事件(12)
    assert w.usage.prompt_count == 2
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
