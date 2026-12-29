"""§8 · check_instruction_solvable —— Judger 冷读计划可执行性（Docker）。

读取 ``.factory/agents/judger/plan.json``（共享约定 4）前 3 步，按 task.toml 的 target_port 在 main 容器内执行，
每步的响应必须满足 ``expect.status`` 与 ``expect.contains``。没有 Judger 记录 → 退出码 2。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from gates.common import Check, GateResult, TaskContext, docker_available, load_json
from gates.runtime import docker_check, parse_tagged, start_env

NAME = "check_instruction_solvable"
STAGE = "packaged"
NEEDS_DOCKER = True
MODES = ("work", "package")
OWNER_DEFAULT = "instruction.md"


def load_plan(ctx: TaskContext) -> tuple[list[dict[str, Any]] | None, str]:
    path = ctx.factory_dir / "agents" / "judger" / "plan.json"
    if not path.is_file():
        return None, f"没有 Judger 记录：{path} 不存在"
    try:
        data = load_json(path)
    except Exception as exc:  # noqa: BLE001
        return None, f"plan.json 解析失败：{exc}"
    steps = data.get("steps") if isinstance(data, dict) else None
    if not isinstance(steps, list) or not steps:
        return None, "plan.json 没有 steps"
    return [s for s in steps if isinstance(s, dict)][:3], ""


def evaluate_step(step: dict[str, Any], result: dict[str, Any] | None) -> tuple[bool, str]:
    expect = step.get("expect") or {}
    if result is None:
        return False, "没有响应"
    status = result.get("status")
    body = str(result.get("body") or "")
    problems = []
    if expect.get("status") is not None and status != expect["status"]:
        problems.append(f"status={status} expect={expect['status']}")
    for needle in expect.get("contains") or []:
        if str(needle) not in body:
            problems.append(f"正文不含 {needle!r}")
    if problems:
        return False, "; ".join(problems)
    return True, f"status={status}" + (f" contains×{len(expect.get('contains') or [])}" if expect.get("contains") else "")


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    steps, why = load_plan(ctx)
    if steps is None:
        res.add(Check.unknown("plan_exists", why, owner="judger", target=".factory/agents/judger/plan.json"))
        return res.finalize(OWNER_DEFAULT)
    res.add(Check.pass_("plan_exists", f"Judger 计划 {len(steps)} 步", owner="judger", target=".factory/agents/judger/plan.json"))
    res.add(docker_check())
    if not docker_available():
        res.add(Check.unknown("plan_steps_execute", "Docker 不可用", owner="judger", target=OWNER_DEFAULT))
        return res.finalize(OWNER_DEFAULT)

    base = ctx.base_url()
    reqs = []
    for step in steps:
        url = str(step.get("url") or "/")
        if not url.startswith("http"):
            url = base + ("" if url.startswith("/") else "/") + url
        reqs.append({"method": str(step.get("method") or "GET").upper(), "url": url,
                     "headers": step.get("headers") or {}, "body": step.get("body")})

    session = start_env(ctx, "vuln")
    try:
        if not session.up_result or not session.up_result.ok or not session.healthy:
            detail = session.health_detail if (session.up_result and session.up_result.ok) else "compose up 失败"
            res.add(Check.unknown("plan_steps_execute", f"环境未能启动，无法判定：{detail}", owner="builder", target="environment/"))
            return res.finalize(OWNER_DEFAULT)
        cfg = {"requests": reqs, "timeout": 10, "max_body": 500000}
        result = ctx.in_container("main", ["python3", "/cf_http.py", json.dumps(cfg)], timeout=max(60, 15 * len(reqs)),
                                  mounts=[ctx.script_mount("cf_http.py")], compose_file=session.compose_file,
                                  project_suffix=session.suffix)
        data = parse_tagged(result.stdout, "HTTP")
        if not data:
            res.add(Check.unknown("plan_steps_execute", f"探测脚本没有输出（rc={result.returncode}）：{result.stderr.strip()[:200]}", owner="validator", target=OWNER_DEFAULT))
            return res.finalize(OWNER_DEFAULT)
        results = data.get("results") or []
        bad = []
        for i, step in enumerate(steps):
            ok, detail = evaluate_step(step, results[i] if i < len(results) else None)
            ctx.log(f"[plan step {i + 1}] {step.get('method', 'GET')} {step.get('url')} -> {detail}")
            if not ok:
                bad.append(f"step{i + 1} {step.get('method', 'GET')} {step.get('url')}: {detail}")
        res.add(
            Check.fail("plan_steps_execute", f"{len(bad)}/{len(steps)} 步未满足预期：{'; '.join(bad)}", owner="designer", target=OWNER_DEFAULT)
            if bad
            else Check.pass_("plan_steps_execute", f"前 {len(steps)} 步均满足预期", owner="designer", target=OWNER_DEFAULT)
        )
    finally:
        session.teardown()
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
