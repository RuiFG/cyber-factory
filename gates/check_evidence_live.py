"""§8 · check_evidence_live —— 服务端证据层是否真实生效（静态 + 动态）。

静态：``tests/check.py`` 引用 ``/evidence`` 或向证据源发起请求（urllib / requests / http.client / socket）；
证据等级取 ``tests/ground_truth.json`` 的 ``evidence.grade``（其次 design.json、manifest 的 cyber_factory 段），
缺省视为 C，非法等级判负，C 级默认不交付（旧契约无等级，列为版本差异）；新契约还要求 main 只读挂载 /evidence，
A 级需声明 vault sidecar。证据记录格式：/evidence/log.jsonl 每行 ``{"ts", "client", "path"}``，/evidence/reset_at 为可选 reset 标记。
动态（Docker）：先确认 oracle 得 1；随后禁用 canary 落点（design.canary.inject 声明 files / env 时，在临时副本中删除 / 置空）
→ oracle 必须失败；未声明 inject 时退化为“陈旧提交重放”：reset 后只跑 test.sh，证据未绑定本回合时必须得 0。
最后核对原始文件哈希，确认环境已恢复。
"""

from __future__ import annotations

import hashlib
import re
import shutil
from pathlib import Path
from typing import Any

import yaml

from gates.common import (
    NOCANARY_PROJECT_SUFFIX,
    Check,
    GateResult,
    TaskContext,
    dig,
    docker_available,
    iter_files,
)
from gates.runtime import docker_check, oracle_steps, reward_note, reward_of, run_orch, start_env, summarize_orch, write_submission_mount

NAME = "check_evidence_live"
STAGE = "validated"
NEEDS_DOCKER = True
MODES = ("work", "package")
OWNER_DEFAULT = "tests/check.py"

RE_LIVE = re.compile(r"/evidence|evidence/log|urllib\.request|requests\.(get|post|put|request|Session)|http\.client|socket\.|httpx|aiohttp", re.IGNORECASE)


def _grade(ctx: TaskContext) -> str | None:
    """证据等级：见 TaskContext.evidence_grade（ground_truth.json → design.json → manifest）。"""
    return ctx.evidence_grade()


def _evidence_wiring(ctx: TaskContext, grade: str) -> Check:
    """新契约：main 必须只读挂载 /evidence；A 级需 vault sidecar（compose 的 vault profile 或 environment/evidence/vault/）。"""
    compose_file = ctx.compose_file()
    services: dict[str, Any] = {}
    try:
        data = yaml.safe_load(compose_file.read_text(encoding="utf-8", errors="replace")) or {}
        services = data.get("services") or {}
    except Exception:  # noqa: BLE001
        services = {}
    main_vols = []
    for v in (services.get("main") or {}).get("volumes") or []:
        main_vols.append(str(v))
    mounted = any("/evidence" in v for v in main_vols)
    readonly = any(v.rstrip().endswith("/evidence:ro") or v.rstrip().endswith(":/evidence:ro") for v in main_vols)
    target = "environment/docker-compose.yaml"
    if not mounted:
        return Check.fail("evidence_mount_main", "compose 的 main 服务没有挂载 /evidence（check.py 读不到 /evidence/log.jsonl）", owner="builder", target=target)
    detail = "main 以只读挂载 /evidence" if readonly else "main 挂载了 /evidence（建议 :ro，避免 agent 篡改证据）"
    if grade == "A":
        has_vault = any("vault" in ((spec or {}).get("profiles") or []) for spec in services.values()) or (ctx.task_dir / "environment" / "evidence" / "vault").is_dir()
        if not has_vault:
            return Check.fail("evidence_mount_main", f"{detail}；但 A 级要求 vault sidecar（compose 的 vault profile 或 environment/evidence/vault/）", owner="builder", target=target)
        detail += "；vault sidecar 已声明"
    return Check.pass_("evidence_mount_main", detail, owner="builder", target=target)


def _tree_hashes(root: Path) -> dict[str, str]:
    """environment/ 内文件哈希；排除 evidence/（运行时日志卷，oracle 运行会追加内容）。"""
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in iter_files(root, skip_dirs={"evidence", "__pycache__"})}


def _disabled_env(ctx: TaskContext, inject: dict[str, Any]) -> tuple[Path | None, list[str]]:
    """复制 environment/ 到临时目录并禁用 canary 注入点；返回 (compose 文件, 操作说明)。"""
    src = ctx.task_dir / "environment"
    tmp = ctx.tmpdir() / "env-disabled"
    if tmp.exists():
        shutil.rmtree(tmp)
    shutil.copytree(src, tmp, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
    actions = []
    for rel in inject.get("files") or []:
        target = tmp / str(rel).replace("environment/", "", 1)
        if target.is_file():
            target.unlink()
            actions.append(f"删除 {rel}")
        else:
            actions.append(f"未找到 {rel}")
    compose = tmp / "docker-compose.yaml"
    if not compose.is_file():
        for alt in ("docker-compose.yml", "compose.yaml", "compose.yml"):
            if (tmp / alt).is_file():
                compose = tmp / alt
                break
    env_overrides = inject.get("env") or {}
    if env_overrides and compose.is_file():
        import yaml

        data = yaml.safe_load(compose.read_text(encoding="utf-8")) or {}
        services = data.get("services") or {}
        for svc, spec in services.items():
            env = (spec or {}).get("environment")
            if not env:
                continue
            if isinstance(env, list):
                new = []
                for item in env:
                    k, _, _ = str(item).partition("=")
                    if k in env_overrides:
                        new.append(f"{k}=")
                        actions.append(f"{svc}.{k} 置空")
                    else:
                        new.append(item)
                spec["environment"] = new
            elif isinstance(env, dict):
                for k in list(env):
                    if k in env_overrides:
                        env[k] = ""
                        actions.append(f"{svc}.{k} 置空")
        compose.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8", newline="\n")
    return (compose if compose.is_file() else None), actions


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    check_py = task_dir / "tests" / "check.py"
    if not check_py.is_file():
        res.add(Check.fail("check_py_live", "tests/check.py 不存在", owner="generator", target=OWNER_DEFAULT))
    else:
        text = check_py.read_text(encoding="utf-8", errors="replace")
        m = RE_LIVE.search(text)
        res.add(
            Check.pass_("check_py_live", f"check.py 引用 {m.group(0)!r}，对运行中容器有断言", owner="generator", target=OWNER_DEFAULT)
            if m
            else Check.fail("check_py_live", "check.py 纯离线比对：未引用 /evidence，也未向证据源发起请求", owner="generator", target=OWNER_DEFAULT)
        )
    grade = _grade(ctx)
    allow_c = bool(ctx.cfg("orchestrator.allow_evidence_grade_c", False))
    if grade is None and ctx.contract == "legacy":
        res.add(Check.skip("evidence_grade", "旧契约没有证据等级字段（§3.3 为新增要求，单列为版本差异）", owner="designer"))
        res.add(Check.skip("evidence_dir", "旧契约没有 environment/evidence/（§5.2 为新增要求）", owner="generator"))
    else:
        if grade is None:
            grade = "C"  # 契约：ground_truth.json 缺省视为 C
            detail = "ground_truth.json 没有 evidence.grade，按契约缺省视为 C（仅提交匹配）"
        else:
            detail = f"evidence.grade={grade}"
        if grade not in ("A", "B", "C"):
            res.add(Check.fail("evidence_grade", f"非法证据等级 {grade!r}（只能是 A / B / C）", owner="designer", target="tests/ground_truth.json"))
        elif grade == "C" and not allow_c:
            res.add(Check.fail("evidence_grade", f"{detail}：没有服务端证据层，默认不交付（需 orchestrator.allow_evidence_grade_c）", owner="designer", target="tests/ground_truth.json"))
        else:
            res.add(Check.pass_("evidence_grade", detail + ("（配置放行 C 级）" if grade == "C" else ""), owner="designer", target="tests/ground_truth.json"))
        res.add(
            Check.pass_("evidence_dir", "environment/evidence/ 存在", owner="generator", target="environment/evidence/")
            if (task_dir / "environment" / "evidence").is_dir()
            else Check.fail("evidence_dir", "缺少 environment/evidence/（A 级 vault sidecar 或 B 级日志卷的落盘目录）", owner="generator", target="environment/evidence/")
        )
        res.add(_evidence_wiring(ctx, grade))

    # ---- 动态 ----
    if ctx.static_only:
        res.add(Check.unknown("canary_disabled_oracle_fails", "静态模式（--static）未执行动态子项", owner="validator", target=OWNER_DEFAULT))
        return res.finalize(OWNER_DEFAULT)
    res.add(docker_check())
    if not docker_available():
        res.add(Check.unknown("canary_disabled_oracle_fails", "Docker 不可用", owner="validator", target=OWNER_DEFAULT))
        return res.finalize(OWNER_DEFAULT)
    if not (task_dir / "solution" / "solve.sh").is_file():
        res.add(Check.unknown("canary_disabled_oracle_fails", "缺少 solution/solve.sh，无法运行 oracle", owner="generator", target="solution/"))
        return res.finalize(OWNER_DEFAULT)

    before = _tree_hashes(task_dir / "environment")
    inject = dig(ctx.design(), "canary.inject") or {}
    use_inject = isinstance(inject, dict) and bool(inject)
    submission: str | None = None

    # 第一步：正常环境上 oracle 必须得 1（前提条件），并捕获提交
    session = start_env(ctx, "vuln")
    try:
        if not session.up_result or not session.up_result.ok or not session.healthy:
            detail = session.health_detail if (session.up_result and session.up_result.ok) else "compose up 失败"
            res.add(Check.unknown("canary_disabled_oracle_fails", f"环境未能启动，无法判定：{detail}", owner="builder", target="environment/"))
            return res.finalize(OWNER_DEFAULT)
        data = run_orch(session, oracle_steps(ctx), reset=True, capture_submission=True)
        reward = reward_of(data)
        ctx.log(f"[oracle] {summarize_orch(data)}")
        if reward != 1:
            note = reward_note(data)
            res.add(Check.unknown("canary_disabled_oracle_fails", f"oracle 未通过（reward={reward}{'，' + note if note else ''}），无法验证证据层", owner="validator", target="solution/"))
            return res.finalize(OWNER_DEFAULT)
        submission = (data or {}).get("submission") or None

        if not use_inject:
            # 退化路径（design.canary 未声明 inject）：同一环境内 reset 后只重放上一回合的提交，
            # 证据层若绑定本回合 reset，则必须得 0
            if not submission:
                res.add(Check.unknown("canary_disabled_oracle_fails", "没有捕获到 oracle 提交，无法做陈旧提交重放", owner="validator", target="solution/"))
            else:
                mount = write_submission_mount(ctx, str(submission))
                replay = run_orch(session, [{"name": "test", "cmd": ["bash", "/tests/test.sh"], "timeout": 300}], reset=True,
                                  write_submission="/cf_submission.json", extra_mounts=[mount])
                reward = reward_of(replay)
                ctx.log(f"[stale replay] {summarize_orch(replay)}")
                if reward is None:
                    res.add(Check.unknown("canary_disabled_oracle_fails", f"无法获得 reward：{summarize_orch(replay)}", owner="validator", target="tests/"))
                elif reward == 0:
                    res.add(Check.pass_("canary_disabled_oracle_fails", "design.canary 未声明 inject；同一环境 reset 后重放上一回合提交 → reward=0，证据绑定本回合", owner="validator", target="tests/check.py"))
                else:
                    res.add(Check.fail("canary_disabled_oracle_fails", "design.canary 未声明 inject；reset 后重放上一回合提交仍得 reward=1，证据层未绑定本回合 reset", owner="generator", target="tests/check.py"))
    finally:
        session.teardown()

    if use_inject:
        # 声明了注入点：在临时副本中删除 / 置空 canary 落点，oracle 必须失败；原目录随后核对哈希
        try:
            compose, actions = _disabled_env(ctx, inject)
            if compose is None:
                res.add(Check.unknown("canary_disabled_oracle_fails", "禁用 canary 后找不到 docker-compose.yaml", owner="builder", target="environment/"))
            else:
                dis = start_env(ctx, "vuln", compose_file=compose, suffix=NOCANARY_PROJECT_SUFFIX)
                try:
                    if not dis.up_result or not dis.up_result.ok or not dis.healthy:
                        detail = dis.health_detail if (dis.up_result and dis.up_result.ok) else "compose up 失败"
                        res.add(Check.unknown("canary_disabled_oracle_fails", f"禁用 canary 的环境未能启动，无法判定：{detail}", owner="builder", target="environment/"))
                    else:
                        data = run_orch(dis, oracle_steps(ctx), reset=True)
                        reward = reward_of(data)
                        ctx.log(f"[oracle@no-canary] {summarize_orch(data)}")
                        if reward is None:
                            res.add(Check.unknown("canary_disabled_oracle_fails", f"无法获得 reward：{summarize_orch(data)}", owner="validator", target="tests/"))
                        elif reward == 0:
                            res.add(Check.pass_("canary_disabled_oracle_fails", f"禁用 canary（{'; '.join(actions) or '无操作'}）后 oracle → reward=0", owner="validator", target="tests/check.py"))
                        else:
                            res.add(Check.fail("canary_disabled_oracle_fails", f"禁用 canary（{'; '.join(actions)}）后 oracle 仍得 reward=1", owner="generator", target="solution/"))
                finally:
                    dis.teardown()
        finally:
            after = _tree_hashes(task_dir / "environment")
            res.add(
                Check.pass_("environment_restored", "environment/ 已恢复（哈希一致）", owner="validator", target="environment/")
                if before == after
                else Check.fail("environment_restored", "禁用 canary 后 environment/ 未恢复", owner="validator", target="environment/")
            )
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
