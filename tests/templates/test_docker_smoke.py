"""Docker 冒烟：用 templates/harbor_task 渲染一个最小题目目录，真实 ``docker compose up -d --build``。

构建三类镜像并验证运行时契约：
- ``main``（模板 Dockerfile：python:3.11-slim + apt 安装 curl / jq）；
- ``target-app`` 骨架（模板多阶段 Dockerfile 的 vuln 阶段，仅补一个应答 /healthz 的最小 server.py）；
- ``vault``（templates/evidence/vault，A 级证据 sidecar）。
验证：main 可达 ``http://target-app:8080/healthz``；vault 把 ``GET /canary`` 的访问记录写到共享卷
``/evidence/log.jsonl``（main 只读挂载可读）。最后用 ``--profile "*" down -v`` 清理并确认不再残留容器。

Docker 守护进程不可用时整文件 skip。需要拉取 python:3.11-slim / python:3.11-alpine 与 apt（模板 main 镜像）。
"""

from __future__ import annotations

import json
import shutil
import string
import subprocess
import time
from pathlib import Path

import pytest
from _template_helpers import SAMPLE_VALUES, VAULT_DIR, render

pytestmark = [pytest.mark.docker, pytest.mark.slow]

SMOKE_SERVER_PY = r'''import os
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = int(os.environ.get("PORT", "8080"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/healthz":
            body = b'{"status": "ok"}'
            self.send_response(200)
        else:
            body = b'{"error": "not found"}'
            self.send_response(404)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    HTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
'''


def _rand(n: int = 6) -> str:
    import secrets

    return "".join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def render_minimal_task(root: Path) -> Path:
    """渲染 templates/harbor_task 的 environment/ 与 solution/public_context.json（占位符用样例值），并补 vault 与最小 server。"""
    env = root / "environment"
    for rel in ("environment/Dockerfile", "environment/docker-compose.yaml", "environment/.env", "environment/target-app/Dockerfile", "task.toml"):
        out = root / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(render(rel, SAMPLE_VALUES), encoding="utf-8", newline="\n")
    (root / "solution").mkdir()
    (root / "solution" / "public_context.json").write_text(render("solution/public_context.json", SAMPLE_VALUES), encoding="utf-8", newline="\n")
    (env / "target-app" / "src").mkdir(parents=True)
    (env / "target-app" / "src" / "server.py").write_text(SMOKE_SERVER_PY, encoding="utf-8", newline="\n")
    (env / "target-app" / "overlay").mkdir()
    (env / "target-app" / "overlay" / "seed.sql").write_text("-- smoke\n", encoding="utf-8", newline="\n")
    shutil.copytree(VAULT_DIR, env / "evidence" / "vault")
    return root


def _compose(project: str, task: Path, *args: str, profiles: tuple[str, ...] = ("vuln", "vault"), timeout: float = 900) -> subprocess.CompletedProcess[str]:
    cmd = ["docker", "compose", "-p", project, "-f", str(task / "environment" / "docker-compose.yaml")]
    for p in profiles:
        cmd += ["--profile", p]
    cmd += list(args)
    return subprocess.run(cmd, cwd=str(task / "environment"), capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


def test_template_compose_builds_and_runs_smoke(tmp_path: Path, docker_ok: bool) -> None:
    pytest.importorskip("yaml")
    task = render_minimal_task(tmp_path / f"cfsmoke-task-{_rand()}")
    project = f"cfsmoke-{_rand()}"
    started = time.monotonic()
    try:
        up = _compose(project, task, "up", "-d", "--build", "--wait", "--wait-timeout", "180")
        build_sec = time.monotonic() - started
        assert up.returncode == 0, f"compose up --build 失败（{build_sec:.0f}s）：\n{up.stderr[-3000:]}\n{up.stdout[-2000:]}"
        # /healthz 可达（从 main 容器内按 agent 视角访问 target-app）
        health = _compose(project, task, "exec", "-T", "main", "curl", "-sS", "-m", "10", "http://target-app:8080/healthz", timeout=60)
        assert health.returncode == 0 and "ok" in health.stdout, health.stdout + health.stderr
        # vault：GET /canary 返回 canary，并把访问记录写到共享卷 /evidence/log.jsonl
        canary = SAMPLE_VALUES["CANARY"]
        fetch = _compose(project, task, "exec", "-T", "main", "curl", "-sS", "-m", "10", "http://vault:8080/canary", timeout=60)
        assert fetch.returncode == 0 and canary in fetch.stdout, fetch.stdout + fetch.stderr
        log = _compose(project, task, "exec", "-T", "main", "cat", "/evidence/log.jsonl", timeout=60)
        assert log.returncode == 0, log.stderr
        records = [json.loads(line) for line in log.stdout.splitlines() if line.strip()]
        assert records and records[-1]["path"] == "/canary" and records[-1]["client"], records
        print(f"\n[smoke] project={project} build+up={build_sec:.1f}s evidence_records={len(records)}")
    finally:
        down = _compose(project, task, "down", "--remove-orphans", "-v", "--timeout", "5", profiles=("*",))
        assert down.returncode == 0, down.stderr
    left = subprocess.run(["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}"], capture_output=True, text=True, timeout=60)
    assert not left.stdout.strip(), f"清理后仍有容器残留：{left.stdout}"


def test_smoke_teardown_covers_all_profiles(tmp_path: Path, docker_ok: bool) -> None:
    """fixed 变体容器只有在 ``--profile "*" down`` 时才会被移除（不带 --profile 的 down 看不到非激活 profile 的服务）。"""
    pytest.importorskip("yaml")
    task = render_minimal_task(tmp_path / f"cfsmoke-fixed-{_rand()}")
    project = f"cfsmoke-{_rand()}"
    try:
        up = _compose(project, task, "up", "-d", "--build", "--wait", "--wait-timeout", "180", profiles=("fixed",))
        assert up.returncode == 0, up.stderr[-3000:]
        names = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}", "--filter", f"label=com.docker.compose.project={project}"], capture_output=True, text=True, timeout=60).stdout
        assert "target-app-fixed" in names
        # 不带 --profile '*' 的 down 不会处理 fixed 服务（Compose 对未启用 profile 的服务视为"不属于本项目"）
        partial = ["docker", "compose", "-p", project, "-f", str(task / "environment" / "docker-compose.yaml"), "down", "--remove-orphans", "-v", "--timeout", "5"]
        subprocess.run(partial, cwd=str(task / "environment"), capture_output=True, text=True, timeout=300)
        remaining = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}", "--filter", f"label=com.docker.compose.project={project}"], capture_output=True, text=True, timeout=60).stdout
        full = _compose(project, task, "down", "--remove-orphans", "-v", "--timeout", "5", profiles=("*",))
        assert full.returncode == 0, full.stderr
        after = subprocess.run(["docker", "ps", "-a", "--format", "{{.Names}}", "--filter", f"label=com.docker.compose.project={project}"], capture_output=True, text=True, timeout=60).stdout
        assert not after.strip(), after
        print(f"\n[smoke] after plain down remaining={remaining.split()!r}; after --profile '*' down remaining={after.split()!r}")
    finally:
        _compose(project, task, "down", "--remove-orphans", "-v", "--timeout", "5", profiles=("*",))
