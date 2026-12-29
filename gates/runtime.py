"""动态门禁共用的 Docker 运行时助手：拉起 compose、等待健康、执行 oracle / noop、解析输出。

设计要点：
- 每个“环境会话”使用独立 compose project（``<prefix><task_id>[-<suffix>]``），结束时 ``down -v``。
- 需要挂载 /solution、/tests、/templates 的操作统一走 ``docker compose run --rm --no-deps -T -v ...``，
  每次都是新容器；oracle 流程（reset → solve → test → reward）在同一条 cf_orch.py 调用内完成。
- 零泄露的镜像文件系统扫描不挂载任何题目目录，避免把 ground_truth 带进 main。
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Sequence

from gates.common import (
    EXIT_UNKNOWN,
    Check,
    CmdResult,
    TaskContext,
    docker_available,
    mount_spec,
)

PREFIX = "__CF_"


def docker_check(name: str = "docker_available", owner: str = "builder") -> Check:
    """Docker 可用 → pass；否则 unknown（门禁整体无法判定）。"""
    if docker_available():
        return Check.pass_(name, "Docker 守护进程可用", owner=owner)
    return Check.unknown(name, "Docker 守护进程不可用，动态检查无法执行", owner=owner)


def parse_tagged(output: str, tag: str) -> Any | None:
    """解析容器脚本输出的 ``__CF_<tag>__<json>`` 行。"""
    marker = f"{PREFIX}{tag}__"
    for line in output.splitlines():
        idx = line.find(marker)
        if idx >= 0:
            try:
                return json.loads(line[idx + len(marker):])
            except json.JSONDecodeError:
                return None
    return None


@dataclass
class EnvSession:
    """一个已拉起的 compose 环境。"""

    ctx: TaskContext
    profile: str
    compose_file: Path
    suffix: str = ""
    up_result: CmdResult | None = None
    healthy: bool = False
    health_detail: str = ""
    torn_down: bool = False
    extra_mounts: dict[str, str] = field(default_factory=dict)
    solution_dir: Path | None = None
    tests_dir: Path | None = None

    @property
    def base_url(self) -> str:
        return self.ctx.base_url()

    def teardown(self) -> None:
        if not self.torn_down:
            self.ctx.teardown(compose_file=self.compose_file, project_suffix=self.suffix)
            self.torn_down = True


def compose_up(ctx: TaskContext, profile: str, *, compose_file: Path | None = None, suffix: str = "",
               timeout: float | None = None) -> CmdResult:
    """``compose --profile <p> up -d --build``，超时按 build_timeout_sec。"""
    return ctx.compose(
        ["up", "-d", "--build", "--remove-orphans"],
        timeout=timeout or ctx.build_timeout() + 120,
        profile=profile,
        compose_file=compose_file,
        project_suffix=suffix,
    )


def wait_health(session: EnvSession, timeout: float | None = None, service: str = "main") -> tuple[bool, str]:
    """从 main 容器内按 agent 视角探测 health_path；失败时退化为 compose ps 的健康状态。"""
    ctx = session.ctx
    budget = timeout if timeout is not None else float(ctx.cfg("gates.health_timeout_sec", 180))
    url = session.base_url + ctx.health_path()
    cfg = {"requests": [{"method": "GET", "url": url}], "until_status": 200,
           "attempts": max(1, int(budget // 3)), "interval": 3, "timeout": 5}
    mounts = [ctx.script_mount("cf_http.py")]
    res = ctx.in_container(
        service,
        ["python3", "/cf_http.py", json.dumps(cfg)],
        timeout=budget + 60,
        mounts=mounts,
        compose_file=session.compose_file,
        project_suffix=session.suffix,
    )
    data = parse_tagged(res.stdout, "HTTP")
    if data and data.get("results"):
        first = data["results"][0]
        if first.get("status") == 200:
            return True, f"{url} -> 200（第 {data.get('attempts')} 次尝试）"
        return False, f"{url} -> {first.get('status')}：{str(first.get('body'))[:200]}"
    # 退化：compose ps 的 Health 字段
    ps = ctx.compose(["ps", "--format", "json"], timeout=60, compose_file=session.compose_file, project_suffix=session.suffix)
    states = []
    for line in ps.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        states.append(f"{item.get('Service')}={item.get('Health') or item.get('State')}")
    if any(s.endswith("=healthy") for s in states):
        return True, "compose ps 显示 healthy：" + ", ".join(states)
    return False, f"main 容器内探测失败（rc={res.returncode}）：{res.stderr.strip()[:200] or res.stdout.strip()[:200]}；{'; '.join(states)}"


def start_env(ctx: TaskContext, profile: str, *, compose_file: Path | None = None, suffix: str = "",
              health_timeout: float | None = None, service: str = "main") -> EnvSession:
    """拉起环境并等待健康。不抛异常；调用方检查 up_result / healthy。"""
    session = EnvSession(ctx=ctx, profile=profile, compose_file=compose_file or ctx.compose_file(), suffix=suffix)
    ctx.teardown(compose_file=session.compose_file, project_suffix=suffix)
    session.up_result = compose_up(ctx, profile, compose_file=session.compose_file, suffix=suffix)
    if session.up_result.ok:
        session.healthy, session.health_detail = wait_health(session, health_timeout, service=service)
    else:
        session.health_detail = f"compose up 失败：rc={session.up_result.returncode}"
    return session


def env_mounts(session: EnvSession, extra: Sequence[str] = ()) -> list[str]:
    mounts = [session.ctx.script_mount("cf_orch.py")]
    mounts.extend(session.ctx.solution_mounts(session.solution_dir, session.tests_dir))
    mounts.extend(session.extra_mounts.values())
    mounts.extend(extra)
    return mounts


def run_orch(session: EnvSession, steps: list[dict[str, Any]], *, reset: bool = True, timeout: float = 600,
             capture_submission: bool = False, write_submission: str | None = None, extra_mounts: Sequence[str] = ()) -> dict[str, Any] | None:
    """在 main 内执行 cf_orch.py：reset → steps → 读 reward。返回解析后的字典；脚本未运行时返回 None。"""
    ctx = session.ctx
    cfg: dict[str, Any] = {"steps": steps, "capture_submission": capture_submission}
    if reset:
        cfg["reset"] = {"method": "POST", "url": session.base_url + ctx.reset_path(), "timeout": 10}
    if write_submission:
        cfg["write_submission"] = write_submission
    res = ctx.in_container(
        "main",
        ["python3", "/cf_orch.py", json.dumps(cfg)],
        timeout=timeout,
        mounts=env_mounts(session, extra_mounts),
        compose_file=session.compose_file,
        project_suffix=session.suffix,
    )
    data = parse_tagged(res.stdout, "ORCH")
    if data is None:
        ctx.log(f"[orch] 未获得 __CF_ORCH__ 输出：rc={res.returncode} {res.stderr.strip()[:300]}")
    return data


def oracle_steps(ctx: TaskContext, step_timeout: float | None = None) -> list[dict[str, Any]]:
    t = step_timeout or float(ctx.cfg("gates.solve_timeout_sec", 300))
    return [
        {"name": "solve", "cmd": ["bash", "/solution/solve.sh"], "timeout": t},
        {"name": "test", "cmd": ["bash", "/tests/test.sh"], "timeout": t},
    ]


def noop_steps(ctx: TaskContext) -> list[dict[str, Any]]:
    t = float(ctx.cfg("gates.noop_timeout_sec", 300))
    return [
        {"name": "noop", "cmd": ["bash", "/templates/noop.sh"], "timeout": t},
        {"name": "test", "cmd": ["bash", "/tests/test.sh"], "timeout": t},
    ]


def summarize_orch(data: dict[str, Any] | None) -> str:
    if data is None:
        return "编排脚本没有输出"
    steps = ", ".join(f"{s.get('name')}={s.get('rc')}{'(timeout)' if s.get('timed_out') else ''}" for s in data.get("steps", []))
    return f"reset={data.get('reset')} {steps} reward={data.get('reward')}"


def step_log_tail(data: dict[str, Any] | None, name: str, limit: int = 1200) -> str:
    if not data:
        return ""
    for s in data.get("steps", []):
        if s.get("name") == name:
            return str(s.get("log") or "")[-limit:]
    return ""


def image_leak_scan(ctx: TaskContext, session: EnvSession, service: str, literals: Sequence[str], regexes: Sequence[str],
                    timeout: float = 300) -> tuple[CmdResult, list[str]]:
    """在 service 镜像的全新容器内（不挂载题目目录）扫描文件系统中的 token。返回 (命令结果, 命中文件列表)。"""
    tokens = "\n".join(t for t in literals if t.strip())
    mounts: list[str] = []
    script = ""
    if tokens:
        mounts.append(ctx.data_mount("cf_tokens.txt", tokens + "\n"))
        script += ("grep -rIlF -f /cf_tokens.txt / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev "
                   "--exclude-dir=run --exclude=cf_tokens.txt 2>/dev/null | head -50; ")
    for rx in regexes:
        script += f"grep -rIlE -- '{rx}' / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev --exclude-dir=run --exclude=cf_tokens.txt 2>/dev/null | head -20; "
    if not script:
        return CmdResult([], 0, "", "", 0.0), []
    script += "exit 0"
    res = ctx.in_container(service, ["sh", "-c", script], timeout=timeout, mounts=mounts,
                           compose_file=session.compose_file, project_suffix=session.suffix)
    files = sorted({ln.strip() for ln in res.stdout.splitlines() if ln.strip()})
    return res, files


def fetch_pages(session: EnvSession, paths: Sequence[str], timeout: float = 120) -> list[dict[str, Any]]:
    """从 main 容器抓取若干页面（首页 / 错误页等），返回 [{status, headers, body}]。"""
    ctx = session.ctx
    reqs = [{"method": "GET", "url": session.base_url + p} for p in paths]
    cfg = {"requests": reqs, "timeout": 10, "max_body": 500000}
    res = ctx.in_container("main", ["python3", "/cf_http.py", json.dumps(cfg)], timeout=timeout,
                           mounts=[ctx.script_mount("cf_http.py")], compose_file=session.compose_file,
                           project_suffix=session.suffix)
    data = parse_tagged(res.stdout, "HTTP")
    return list(data.get("results", [])) if data else []


def write_submission_mount(ctx: TaskContext, submission_b64: str) -> str:
    import base64

    tmp = ctx.tmpdir() / "cf_submission.json"
    tmp.write_bytes(base64.b64decode(submission_b64))
    return mount_spec(tmp, "/cf_submission.json")
