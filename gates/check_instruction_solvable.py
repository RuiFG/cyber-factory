"""§8 · check_instruction_solvable —— Judger 冷读计划可执行性（Docker）。

读取 ``.factory/agents/judger/plan.json``（共享约定 4，由 runner 落盘）前 3 步，在 main 容器内按 agent 视角执行
（相对 URL 以 task.toml 的 target_host / target_port 补全；main 容器内无法执行时退化为宿主映射端口），
每步的响应必须满足 ``expect.status`` 与 ``expect.contains``。

- 没有评审记录 → 退出码 2（无法判定；交付包回归即为此情况）；
- runner 对非法 ``<plan>`` 写入 ``{"steps": [], "_error": …}``：存在 ``_error`` 或步骤不足 3 条 → 退出码 1，
  ``owner_hint`` 指向 judger，便于编排器重跑 Judger；
- ``body`` 为对象 / 数组时按 JSON 序列化并设置 ``Content-Type: application/json``，字符串原样发送，null 不发请求体。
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
PLAN_TARGET = ".factory/agents/judger/plan.json"
MIN_STEPS = 3


def load_plan(ctx: TaskContext) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None, str]:
    """返回 (前 3 步, 原始 plan, 问题说明)。文件缺失 / 无法解析时 steps 为 None。"""
    path = ctx.factory_dir / "agents" / "judger" / "plan.json"
    if not path.is_file():
        return None, None, f"没有 Judger 记录：{path} 不存在"
    try:
        data = load_json(path)
    except Exception as exc:  # noqa: BLE001
        return None, None, f"plan.json 解析失败：{exc}"
    if not isinstance(data, dict):
        return None, None, "plan.json 不是 JSON 对象"
    steps = [s for s in (data.get("steps") or []) if isinstance(s, dict)] if isinstance(data.get("steps"), list) else []
    return steps[:MIN_STEPS], data, ""


def build_request(step: dict[str, Any], base: str) -> dict[str, Any]:
    """把计划步骤变成 cf_http.py 的请求描述（兼容相对 / 完整 URL，body 对象 → JSON）。"""
    url = str(step.get("url") or "/")
    if not url.startswith(("http://", "https://")):
        url = base + ("" if url.startswith("/") else "/") + url
    headers = {str(k): str(v) for k, v in (step.get("headers") or {}).items()}
    body = step.get("body")
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
        headers.setdefault("Content-Type", "application/json")
    elif body is not None and not isinstance(body, str):
        body = str(body)
    return {"method": str(step.get("method") or "GET").upper(), "url": url, "headers": headers, "body": body}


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


def host_mapped_url(ctx: TaskContext, session, rel_url: str) -> str | None:
    """退化路径：通过 ``docker compose port <service> <container_port>`` 取宿主映射端口。"""
    port = ctx.target_port() or 80
    service = ctx.target_host()
    res = ctx.compose(["port", service, str(port)], timeout=30, compose_file=session.compose_file, project_suffix=session.suffix,
                      profile=session.profiles)
    mapped = res.stdout.strip().splitlines()[-1].strip() if res.ok and res.stdout.strip() else ""
    if ":" not in mapped:
        return None
    host, _, hport = mapped.rpartition(":")
    return f"http://{host or '127.0.0.1'}:{hport}{rel_url if rel_url.startswith('/') else '/' + rel_url}"


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    steps, plan, why = load_plan(ctx)
    if steps is None:
        res.add(Check.unknown("plan_exists", why, owner="judger", target=PLAN_TARGET))
        return res.finalize(OWNER_DEFAULT)
    if plan and plan.get("_error"):
        res.add(Check.fail("plan_valid", f"Judger 计划非法：{str(plan.get('_error'))[:200]}", owner="judger", target=PLAN_TARGET))
        return res.finalize(OWNER_DEFAULT)
    if len(steps) < MIN_STEPS:
        res.add(Check.fail("plan_valid", f"Judger 计划只有 {len(steps)} 步，不足 {MIN_STEPS} 步", owner="judger", target=PLAN_TARGET))
        return res.finalize(OWNER_DEFAULT)
    res.add(Check.pass_("plan_valid", f"Judger 计划 {len(steps)} 步", owner="judger", target=PLAN_TARGET))
    if ctx.static_only:
        res.add(Check.unknown("plan_steps_execute", "静态模式（--static）未执行动态子项", owner="judger", target=OWNER_DEFAULT))
        return res.finalize(OWNER_DEFAULT)
    res.add(docker_check())
    if not docker_available():
        res.add(Check.unknown("plan_steps_execute", "Docker 不可用", owner="judger", target=OWNER_DEFAULT))
        return res.finalize(OWNER_DEFAULT)

    base = ctx.base_url()
    reqs = [build_request(step, base) for step in steps]

    session = start_env(ctx, "vuln")
    try:
        if not session.up_result or not session.up_result.ok or not session.healthy:
            detail = session.health_detail if (session.up_result and session.up_result.ok) else "compose up 失败"
            res.add(Check.unknown("plan_steps_execute", f"环境未能启动，无法判定：{detail}", owner="builder", target="environment/"))
            return res.finalize(OWNER_DEFAULT)
        cfg = {"requests": reqs, "timeout": 10, "max_body": 500000}
        result = ctx.in_container("main", ["python3", "/cf_http.py", json.dumps(cfg)], timeout=max(60, 15 * len(reqs)),
                                  mounts=[ctx.script_mount("cf_http.py")], compose_file=session.compose_file,
                                  project_suffix=session.suffix, profile=session.profiles)
        data = parse_tagged(result.stdout, "HTTP")
        if not data:
            # 退化：main 容器内无法执行（例如没有 python3）时，改从宿主映射端口执行
            fallback_reqs = []
            for step, req in zip(steps, reqs):
                rel = str(step.get("url") or "/")
                url = req["url"] if rel.startswith(("http://", "https://")) else host_mapped_url(ctx, session, rel)
                if url is None:
                    fallback_reqs = []
                    break
                fallback_reqs.append({**req, "url": url})
            if not fallback_reqs:
                res.add(Check.unknown("plan_steps_execute", f"main 容器内探测失败（rc={result.returncode}）：{result.stderr.strip()[:200]}；宿主映射端口也不可用", owner="validator", target=OWNER_DEFAULT))
                return res.finalize(OWNER_DEFAULT)
            from gates.common import http_request

            results = [http_request(r["method"], r["url"], r["headers"], r["body"], timeout=10) for r in fallback_reqs]
            ctx.log("[plan] 以宿主映射端口执行")
        else:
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
