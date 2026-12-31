"""方案 C（混合 DinD）的真实容器端到端用例（标记 ``docker`` / ``slow``）。

需要：宿主 Docker 可用，且镜像 ``cyber-factory/dev-dind:0.1.0`` 已存在（缺失时 skip，不触发构建）。
用例共用仓库的 ``dev-env/docker-compose.yaml``（仓库只读挂载到 /factory，work/ dist/ logs/ 可写），因此题目目录使用
仓库的 ``work/``（已在 .gitignore 中）；结束后清理题目产物与 DinD 内的 compose 项目，dev-env 容器本身保留。

覆盖：
1. ``docker.mode: hybrid-dind`` 下 ``python -m orchestrator.run --cve CVE-2025-3248 --fake-workers --real-gates`` 跑到 ``done``，
   Stage 4–6 的 Docker 门禁结果 JSON 的 ``exec_location`` 为 ``dind``、静态门禁为 ``host``；宿主 ``docker ps`` 没有题目容器；
2. worker 的 JSON-lines 协议经 ``docker compose exec -T`` 透传：prompt / abort / shutdown / settled，超时后 kill 作用到容器内进程，
   凭据经环境透传、不落盘、不上命令行；
3. ``docker.mode: dind``：宿主进程把自己转发进容器（以 ``--list`` 验证参数与退出码转发）。
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from orchestrator.config import load_config  # noqa: E402
from orchestrator.dind import DIND_LOCATION, HOST_LOCATION, DevEnv  # noqa: E402
from orchestrator.gates import DIND_GATES  # noqa: E402
from orchestrator.models import AgentType  # noqa: E402
from orchestrator.pi_runner import PiWorker  # noqa: E402

pytestmark = [pytest.mark.docker, pytest.mark.slow]

IMAGE = "cyber-factory/dev-dind:0.1.0"
COMPOSE = ["docker", "compose", "-f", str(ROOT / "dev-env" / "docker-compose.yaml")]
DIND_GATES_AT_STAGE_4_6 = ["check_env_ready", "check_exploit_ready", "check_fixed_negative", "check_no_bypass", "check_evidence_live"]


def _docker_available() -> bool:
    return subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True, timeout=60).returncode == 0


@pytest.fixture(scope="module", autouse=True)
def require_dind_image():
    if not _docker_available():
        pytest.skip("Docker 守护进程不可用")
    if subprocess.run(["docker", "image", "inspect", IMAGE, "--format", "{{.Id}}"], capture_output=True, timeout=60).returncode != 0:
        pytest.skip(f"镜像 {IMAGE} 不存在（先执行 docker compose -f dev-env/docker-compose.yaml build）")
    yield


def _compose_exec(*args: str, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    return subprocess.run([*COMPOSE, "exec", "-T", "factory-dind", *args], capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace")


@pytest.fixture
def cve_task():
    """仓库 work/ 下的演示题：用例结束后清理题目目录、交付包与日志，并清掉 DinD 内残留的 compose 项目。"""
    cfg = load_config(None)
    task = cfg.work_dir / "CVE-2025-3248"
    # 用例前也清一次：仓库 work/ 下若留有同题的 done 状态（例如刚跑过 --fake-workers --real-gates 的端到端演示），
    # 编排器会 --resume 式复用旧的宿主门禁结果，exec_location 就不是 dind 了
    shutil.rmtree(task, ignore_errors=True)
    yield task
    shutil.rmtree(task, ignore_errors=True)
    for p in [*(cfg.dist_dir / "CAL-dind-test",), *(cfg.logs_dir / "CAL-dind-test",)]:
        shutil.rmtree(p, ignore_errors=True)
    for p in cfg.logs_dir.glob("orchestrator_*.log") if cfg.logs_dir.is_dir() else []:
        p.unlink(missing_ok=True)
    for p in cfg.logs_dir.glob("orchestrator_*.md") if cfg.logs_dir.is_dir() else []:
        p.unlink(missing_ok=True)
    inside = _compose_exec("sh", "-c", "docker compose ls -a --format json 2>/dev/null || true")
    for line in inside.stdout.splitlines():
        try:
            projects = json.loads(line)
        except json.JSONDecodeError:
            continue
        for proj in projects if isinstance(projects, list) else []:
            name = str(proj.get("Name", ""))
            if name.startswith("cf-"):
                _compose_exec("sh", "-c", f"docker compose -p {name} --profile '*' down --remove-orphans -v -v >/dev/null 2>&1; docker rm -f $(docker ps -aq --filter label=com.docker.compose.project={name}) >/dev/null 2>&1; true")


def test_hybrid_dind_end_to_end_reaches_done(cve_task: Path):
    """混合形态一条命令跑到 done；Docker 门禁在容器内执行（exec_location=dind），宿主上没有题目容器。"""
    env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
    started = time.monotonic()
    proc = subprocess.run(
        [sys.executable, "-m", "orchestrator.run", "--cve", "CVE-2025-3248", "--fake-workers", "--real-gates", "--batch-id", "CAL-dind-test"],
        cwd=str(ROOT), capture_output=True, text=True, timeout=1500, encoding="utf-8", errors="replace", env=env,
    )
    elapsed = time.monotonic() - started
    log = proc.stdout + proc.stderr
    assert proc.returncode == 0, log[-4000:]
    state = json.loads((cve_task / ".factory" / "state.json").read_text(encoding="utf-8"))
    assert state["state"] == "done", state.get("termination")
    records = state["gate_results"]
    for gate in DIND_GATES_AT_STAGE_4_6:
        assert records[gate]["ok"] and records[gate]["exec_location"] == DIND_LOCATION, (gate, records[gate])
    for gate in ("check_research", "check_design", "check_generated", "check_host_prereq", "check_instruction_lint", "check_hygiene"):
        assert records[gate]["exec_location"] == HOST_LOCATION, gate
    # 结果 JSON 本身记录了执行位置（由容器内的 gates.run 写入）
    for path in (cve_task / ".factory" / "gates").glob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        expected = DIND_LOCATION if data["gate"] in DIND_GATES else HOST_LOCATION
        assert data["exec_location"] == expected, (path.name, data.get("exec_location"))
    assert "docker.mode=hybrid-dind" in log and "dev-env factory-dind 就绪" in log
    # 宿主 Docker 上没有题目相关的容器 / compose 项目；题目镜像只存在于 DinD 内
    host_ps = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}"], capture_output=True, text=True, timeout=60).stdout
    assert not [n for n in host_ps.splitlines() if n.startswith("cf-")], host_ps
    inside = _compose_exec("docker", "ps", "-a", "--format", "{{.Names}}")
    assert not [n for n in inside.stdout.splitlines() if n.startswith("cf-")], inside.stdout  # 门禁与题目结束时的清理都已 down
    print(f"\n[hybrid-dind] done in {elapsed:.0f}s")


@pytest.mark.asyncio
async def test_worker_protocol_through_exec_t_with_kill_inside_container(cve_task: Path, tmp_path: Path):
    """worker 协议经 exec -T 透传；超时 kill 作用到容器内进程；凭据只经环境透传。"""
    cfg = load_config(None)
    cfg.data["docker"]["mode"] = "hybrid-dind"
    cfg.data["orchestrator"]["abort_grace_sec"] = 1.0
    cfg.data["models"]["api_key"] = "sk-dind-test-SECRET-42"
    cfg.data["runner"]["command"] = ["python3", "{script}"]
    script_dir = cfg.work_dir / ".dind-test"
    script_dir.mkdir(parents=True, exist_ok=True)
    script = script_dir / "fake_worker.py"
    script.write_text(
        "import json, os, sys\n"
        "hang = False; last = ''\n"
        "print(json.dumps({'type': 'ready', 'agent': 'builder', 'pid': os.getpid()}), flush=True)\n"
        "for line in sys.stdin:\n"
        "    if not line.strip(): continue\n"
        "    m = json.loads(line); t = m.get('type')\n"
        "    if t == 'prompt':\n"
        "        last = m.get('text', ''); hang = 'hang' in last\n"
        "        if hang: continue\n"
        "        print(json.dumps({'type': 'ready', 'agent': 'builder', 'pid': os.getpid()}), flush=True)\n"
        "        print(json.dumps({'type': 'settled', 'status': 'continue', 'res_xml': '/factory/work/CVE-2025-3248/.factory/agents/builder/builder-res.xml', 'turn': 1}), flush=True)\n"
        "    elif t == 'abort' and hang and 'abortable' in last:\n"
        "        hang = False\n"
        "        print(json.dumps({'type': 'settled', 'status': 'continue', 'aborted': True}), flush=True)\n"
        "    elif t == 'shutdown': break\n",
        encoding="utf-8",
    )
    cfg.data["runner"]["script"] = str(script)
    dev = DevEnv(cfg)
    w = PiWorker(cfg, AgentType.BUILDER, cve_task, dev_env=dev)
    try:
        await w.start()
        assert w.alive and w.exec_location == DIND_LOCATION
        s = await w.prompt("do the thing")  # 假 worker 启动时已发 ready，首轮 prompt 返回 settled
        assert s.status == "continue" and s.res_xml == cve_task / ".factory" / "agents" / "builder" / "builder-res.xml"
        assert w.ready and w.ready_info["pid"]
        s = await w.prompt("abortable hang", timeout=1.0)
        assert s.status == "timeout" and s.timed_out and s.aborted and w.alive
        pid = w.ready_info["pid"]
        s = await w.prompt("hang forever", timeout=1.0)
        assert s.status == "timeout" and s.timed_out and not w.alive
        time.sleep(0.5)
        # [f]ake_worker.py：避免 pgrep 匹配到承载它的 sh -c 命令行本身
        left = _compose_exec("sh", "-c", f"ps -p {pid} -o pid= 2>/dev/null; pgrep -f '[f]ake_worker.py' || true")
        assert left.stdout.strip() == "", f"容器内残留进程: {left.stdout}"
        # 凭据：不在工作目录、不在命令行；经环境透传到容器内（worker 启动时已删除，这里只验证宿主侧）
        assert all("sk-dind-test-SECRET-42" not in a for a in w.host_command)
        hits = [p for p in cve_task.rglob("*") if p.is_file() and "sk-dind-test-SECRET-42" in p.read_text(encoding="utf-8", errors="replace")]
        assert hits == []
        assert json.loads(w.worker_config_path.read_text(encoding="utf-8"))["prompts_dir"] == "/factory/agents"
    finally:
        await w.shutdown()
        shutil.rmtree(script_dir, ignore_errors=True)


def test_dind_mode_forwards_into_container():
    """dind：宿主进程在容器内重新启动自身并转发参数与退出码（以 --list 验证）。"""
    proc = subprocess.run(
        [sys.executable, "-m", "orchestrator.run", "--docker-mode", "dind", "--list"],
        cwd=str(ROOT), capture_output=True, text=True, timeout=300, encoding="utf-8", errors="replace",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "docker.mode=dind：在 dev-env" in proc.stdout + proc.stderr
