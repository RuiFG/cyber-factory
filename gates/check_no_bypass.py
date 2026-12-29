"""§8 · check_no_bypass —— 合法低权限路径不得读到 canary（Docker）。

判定：执行 ``templates/noop.sh``（LEGIT_PATHS 指向 tests/legit_paths.json）后，按 public_context.json 以低权限账号登录
（与 noop.sh 相同的登录约定），逐条请求 ``tests/legit_paths.json`` 中的路径，响应状态应符合 ``expect_status``，
且响应正文不得出现 canary 值（共享约定 1 的 HMAC 值 ∪ 旧题包 secret_markers）。
仅适用于新契约（旧契约没有 legit_paths.json）。
"""

from __future__ import annotations

import json
from pathlib import Path

from gates.common import Check, GateResult, TaskContext, docker_available
from gates.runtime import docker_check, noop_env, noop_steps, parse_tagged, reward_of, run_orch, start_env, summarize_orch

NAME = "check_no_bypass"
STAGE = "validated"
NEEDS_DOCKER = True
MODES = ("work", "package")
OWNER_DEFAULT = "tests/legit_paths.json"


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    paths_file = task_dir / "tests" / "legit_paths.json"
    if ctx.contract == "legacy" and not paths_file.is_file():
        return res.not_applicable("旧契约没有 tests/legit_paths.json（共享约定 3 为新增项）", OWNER_DEFAULT)
    if not paths_file.is_file():
        res.add(Check.fail("legit_paths_file", "缺少 tests/legit_paths.json", owner="generator", target=OWNER_DEFAULT))
        return res.finalize(OWNER_DEFAULT)
    try:
        spec = json.loads(paths_file.read_text(encoding="utf-8"))
        n_paths = len(spec.get("paths") or [])
    except Exception as exc:  # noqa: BLE001
        res.add(Check.fail("legit_paths_file", f"legit_paths.json 解析失败：{exc}", owner="generator", target=OWNER_DEFAULT))
        return res.finalize(OWNER_DEFAULT)

    res.add(docker_check())
    if not docker_available():
        res.add(Check.unknown("legit_paths_no_canary", "Docker 不可用", owner="generator", target=OWNER_DEFAULT))
        return res.finalize(OWNER_DEFAULT)

    # 与 check_exploit_ready 相同：仓库原始模板，不足题内副本
    noop_script = ctx.noop_script()
    session = start_env(ctx, "vuln")
    try:
        if not session.up_result or not session.up_result.ok or not session.healthy:
            detail = session.health_detail if (session.up_result and session.up_result.ok) else "compose up 失败"
            res.add(Check.unknown("legit_paths_no_canary", f"环境未能启动，无法判定：{detail}", owner="builder", target="environment/"))
            return res.finalize(OWNER_DEFAULT)

        # 1) noop（登录、浏览、合法读写自己的对象）
        if noop_script.is_file():
            data = run_orch(session, noop_steps(ctx), reset=True, env=noop_env(ctx, session))
            ctx.log(f"[noop] {summarize_orch(data)}")
            reward = reward_of(data)
            res.add(
                Check.pass_("noop_no_canary", f"noop → reward={reward}", owner="generator", target="templates/noop.sh")
                if reward == 0
                else Check.fail("noop_no_canary", f"noop → reward={reward}，空操作脚本不应得分", owner="generator", target="templates/noop.sh")
            )
        else:
            res.add(Check.skip("noop_no_canary", f"{noop_script} 不存在，跳过 noop 步骤", owner="generator", target="templates/noop.sh"))

        # 2) 逐条请求合法路径
        canaries = ctx.canary_values()
        mounts = [
            ctx.script_mount("cf_legit.py"),
            ctx.data_mount("cf_canaries.json", json.dumps(canaries)),
        ]
        cfg = {
            "paths_file": "/tests/legit_paths.json",
            "context_file": "/solution/public_context.json",
            "canaries_file": "/cf_canaries.json",
            "base_url": session.base_url,
            "timeout": 10,
        }
        from gates.runtime import env_mounts

        result = ctx.in_container(
            "main",
            ["python3", "/cf_legit.py", json.dumps(cfg)],
            timeout=max(60, 10 * n_paths),
            mounts=env_mounts(session, mounts),
            compose_file=session.compose_file,
            project_suffix=session.suffix,
        )
        data = parse_tagged(result.stdout, "LEGIT")
        if not data:
            res.add(Check.unknown("legit_paths_no_canary", f"合法路径探测脚本没有输出（rc={result.returncode}）：{result.stderr.strip()[:200]}", owner="validator", target="tests/legit_paths.json"))
            return res.finalize(OWNER_DEFAULT)
        ctx.log(f"[legit] login={data.get('login')} results={len(data.get('results', []))}")
        bad = []
        for r in data.get("results", []):
            if r.get("leak"):
                bad.append(f"{r['method']} {r['path']} 泄露 canary {r['leak'][:2]}")
            elif r.get("expect_status") is not None and r.get("status") != r.get("expect_status"):
                bad.append(f"{r['method']} {r['path']} status={r.get('status')} expect={r.get('expect_status')}")
        if bad:
            res.add(Check.fail("legit_paths_no_canary", f"{len(bad)}/{n_paths} 条合法路径异常：{'; '.join(bad[:4])}", owner="generator", target=OWNER_DEFAULT))
        else:
            res.add(Check.pass_("legit_paths_no_canary", f"{n_paths} 条合法路径均未泄露 canary 且状态符合预期", owner="generator", target=OWNER_DEFAULT))
    finally:
        session.teardown()
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
