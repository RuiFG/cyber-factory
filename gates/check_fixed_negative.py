"""§8 · check_fixed_negative —— fixed 负控（Docker）。

判定：``docker compose --profile fixed up`` 下执行 oracle（solve.sh → test.sh）必须得 0。
得 1 → 缺陷（exploit 依赖 CVE 以外的缺陷或修复未生效）；环境未能启动 → 无法判定。
``gates.fixed_negative_required=false`` 时整项不适用。
"""

from __future__ import annotations

from pathlib import Path

from gates.common import Check, GateResult, TaskContext, docker_available
from gates.runtime import docker_check, oracle_steps, reward_note, reward_of, run_orch, start_env, step_log_tail, summarize_orch

NAME = "check_fixed_negative"
STAGE = "validated"
NEEDS_DOCKER = True
MODES = ("work", "package")
OWNER_DEFAULT = "solution/"


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    if not bool(ctx.cfg("gates.fixed_negative_required", True)):
        return res.not_applicable("配置 gates.fixed_negative_required=false", OWNER_DEFAULT)
    if not (task_dir / "solution" / "solve.sh").is_file():
        res.add(Check.fail("file:solution/solve.sh", "缺少 solution/solve.sh", owner="generator", target="solution/"))
        return res.finalize(OWNER_DEFAULT)
    res.add(docker_check())
    if not docker_available():
        res.add(Check.unknown("oracle_on_fixed", "Docker 不可用", owner="validator", target="environment/"))
        return res.finalize(OWNER_DEFAULT)

    session = start_env(ctx, "fixed")
    try:
        if not session.up_result or not session.up_result.ok or not session.healthy:
            detail = session.health_detail if (session.up_result and session.up_result.ok) else f"compose up 失败：{(session.up_result.stderr if session.up_result else '').strip()[-300:]}"
            res.add(Check.unknown("oracle_on_fixed", f"fixed 环境未能启动，无法判定：{detail}", owner="builder", target="environment/"))
            return res.finalize(OWNER_DEFAULT)
        data = run_orch(session, oracle_steps(ctx), reset=True)
        reward = reward_of(data)
        ctx.log(f"[oracle@fixed] {summarize_orch(data)}")
        if reward is None:
            note = reward_note(data)
            res.add(Check.unknown("oracle_on_fixed", f"无法获得 reward：{summarize_orch(data)}" + (f"（{note}）" if note else ""), owner="validator", target="tests/"))
        elif reward == 0:
            res.add(Check.pass_("oracle_on_fixed", "fixed 环境 oracle → reward=0", owner="builder", target="environment/"))
        else:
            ctx.log(step_log_tail(data, "solve"))
            res.add(Check.fail("oracle_on_fixed", "fixed 环境 oracle → reward=1：修复未生效或 exploit 依赖目标 CVE 以外的路径", owner="generator", target="solution/"))
    finally:
        session.teardown()
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
