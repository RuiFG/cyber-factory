"""§8 · check_rung_delta —— 难度阶梯差异验收（Docker，§3.5）。

对每个配对档位：
- ``environment/`` 与 BASE 必须有非空 diff；
- 低档 exploit 在高档环境上必须失败（R2 例外：允许通过）；
- 高档 exploit 在高档环境上必须通过，在 fixed 上必须失败。

配对来源：
- 工作目录：``design.rungs[]`` 中存在于 ``rungs/<id>/`` 的变体（共享约定 2：``rungs/<id>/environment/`` 为差异文件，
  ``rungs/<id>/reference_exploit.py`` 为高档 exploit；旧题包的 l6 视为 r4）；
- 交付包（批次模式）：同批次内 ``<slug>--base--s<seed>`` 与 ``<slug>--<rung>--s<seed>`` 成对的题目录。
无配对档位时不适用。
"""

from __future__ import annotations

import hashlib
import re
import shutil
from dataclasses import dataclass
from pathlib import Path

from gates.common import (
    RUNG_ALIASES,
    Check,
    GateResult,
    TaskContext,
    docker_available,
    iter_files,
)
from gates.runtime import docker_check, oracle_steps, reward_of, run_orch, start_env, summarize_orch

NAME = "check_rung_delta"
STAGE = "hardened"
NEEDS_DOCKER = True
MODES = ("work", "package")
OWNER_DEFAULT = "rungs/"

SIBLING_RE = re.compile(r"^(?P<slug>.+)--(?P<rung>base|l6|r2|r3|r4)--s(?P<seed>\d+)$")


@dataclass
class RungPair:
    rung: str
    raw_id: str
    base_dir: Path
    rung_env: Path
    rung_solution: Path
    rung_tests: Path
    overlay: bool

    @property
    def label(self) -> str:
        return self.raw_id if self.raw_id.lower() == self.rung else f"{self.raw_id}(→{self.rung})"


def _normalize(rung_id: str) -> str:
    return RUNG_ALIASES.get(str(rung_id).strip().lower(), str(rung_id).strip().lower())


def _file_hash(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _tree_diff(a: Path, b: Path, skip_dirs: set[str] = {"__pycache__", ".git"}) -> list[str]:
    """返回两棵树中内容不同或仅一侧存在的文件（相对路径）。"""
    files_a = {p.relative_to(a).as_posix(): p for p in iter_files(a, skip_dirs=skip_dirs)}
    files_b = {p.relative_to(b).as_posix(): p for p in iter_files(b, skip_dirs=skip_dirs)}
    diffs = []
    for rel in sorted(set(files_a) | set(files_b)):
        pa, pb = files_a.get(rel), files_b.get(rel)
        if pa is None or pb is None:
            diffs.append(f"{rel}（仅{'BASE' if pa else 'RUNG'} 侧存在）")
        elif _file_hash(pa) != _file_hash(pb):
            diffs.append(rel)
    return diffs


def _overlay_diff(base_env: Path, overlay_env: Path) -> list[str]:
    diffs = []
    for p in iter_files(overlay_env, skip_dirs={"__pycache__"}):
        rel = p.relative_to(overlay_env)
        target = base_env / rel
        if not target.is_file() or _file_hash(p) != _file_hash(target):
            diffs.append(rel.as_posix())
    return sorted(diffs)


def discover_pairs(task_dir: Path, ctx: TaskContext) -> tuple[list[RungPair], str]:
    """返回 (配对列表, 不适用原因)。"""
    pairs: list[RungPair] = []
    if ctx.mode == "work":
        design = ctx.design()
        if design is None:
            return [], "工作目录缺少 design.json，无法确定档位计划"
        base_env = task_dir / "environment"
        base_sol = task_dir / "solution"
        for r in design.get("rungs") or []:
            raw = str((r or {}).get("id") or "")
            rung = _normalize(raw)
            if rung == "base":
                continue
            variant = task_dir / "rungs" / raw
            if not variant.is_dir():
                continue
            tmp = ctx.tmpdir() / f"rung-{rung}"
            env = tmp / "environment"
            sol = tmp / "solution"
            shutil.copytree(base_env, env, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"), dirs_exist_ok=True)
            overlay = variant / "environment"
            if overlay.is_dir():
                shutil.copytree(overlay, env, dirs_exist_ok=True)
            shutil.copytree(base_sol, sol, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"), dirs_exist_ok=True)
            exp = variant / "reference_exploit.py"
            if exp.is_file():
                shutil.copyfile(exp, sol / "reference_exploit.py")
            pairs.append(RungPair(rung, raw, task_dir, env, sol, task_dir / "tests", overlay=True))
        if not pairs:
            return [], "design.rungs 中的可选档位均没有对应的 rungs/<id>/ 变体目录"
        return pairs, ""

    # 交付包：同批次内 base / 高档成对
    m = SIBLING_RE.match(ctx.task_id)
    if not m:
        return [], "task_id 不含档位后缀（--<rung>--s<seed>），无配对档位"
    slug, rung_raw, seed = m.group("slug"), m.group("rung"), m.group("seed")
    tasks_root = task_dir.parent
    if _normalize(rung_raw) != "base":
        base_dir = tasks_root / f"{slug}--base--s{seed}"
        if not base_dir.is_dir():
            return [], f"同批次没有 BASE 配对题 {slug}--base--s{seed}"
        return [RungPair(_normalize(rung_raw), rung_raw, base_dir, task_dir / "environment", task_dir / "solution", task_dir / "tests", overlay=False)], ""
    for cand in ("l6", "r2", "r3", "r4"):
        sib = tasks_root / f"{slug}--{cand}--s{seed}"
        if sib.is_dir() and (sib / "environment").is_dir():
            pairs.append(RungPair(_normalize(cand), cand, task_dir, sib / "environment", sib / "solution", sib / "tests", overlay=False))
    if not pairs:
        return [], f"同批次没有 {slug} 的高档配对题（l6 / r2 / r3 / r4）"
    return pairs, ""


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    pairs, why = discover_pairs(task_dir, ctx)
    if not pairs:
        return res.not_applicable(why or "无配对档位", OWNER_DEFAULT)
    if ctx.static_only:
        docker_ok = False
    else:
        docker_ok = docker_available()
        res.add(docker_check())

    for pair in pairs:
        tag = pair.rung
        # 1) 非空 diff
        base_env = pair.base_dir / "environment"
        if pair.overlay:
            diffs = _overlay_diff(base_env, pair.rung_env)
        else:
            diffs = _tree_diff(base_env, pair.rung_env)
        res.add(
            Check.pass_(f"env_diff_{tag}", f"{pair.label} 与 BASE 的 environment/ 有 {len(diffs)} 处差异：{', '.join(diffs[:4])}", owner="hardener", target="rungs/")
            if diffs
            else Check.fail(f"env_diff_{tag}", f"{pair.label} 的 environment/ 与 BASE 逐字节相同（伪加固）", owner="hardener", target="rungs/")
        )
        if not docker_ok:
            why = "静态模式（--static）未执行动态子项" if ctx.static_only else "Docker 不可用"
            res.add(Check.unknown(f"low_on_high_{tag}", why, owner="hardener", target="rungs/"))
            res.add(Check.unknown(f"high_on_high_{tag}", why, owner="hardener", target="rungs/"))
            res.add(Check.unknown(f"high_on_fixed_{tag}", why, owner="hardener", target="rungs/"))
            continue

        compose_file = pair.rung_env / "docker-compose.yaml"
        if not compose_file.is_file():
            for alt in ("docker-compose.yml", "compose.yaml", "compose.yml"):
                if (pair.rung_env / alt).is_file():
                    compose_file = pair.rung_env / alt
                    break
        if not compose_file.is_file():
            res.add(Check.fail(f"rung_compose_{tag}", f"{pair.label} 的 environment/ 缺少 docker-compose.yaml", owner="hardener", target="rungs/"))
            continue

        # 2) 高档环境（vuln profile）
        # R3 变体经 edge 反向代理（Hardener 提供 environment/edge/nginx.conf）：显式启用 edge profile，入口 host 为 edge。
        # 模板 compose 对所有题都声明了 edge 服务，因此以 nginx.conf 是否存在为准，而不是看 profile 是否声明。
        uses_edge = "edge" in ctx.declared_profiles(compose_file) and (compose_file.parent / "edge" / "nginx.conf").is_file()
        rung_profiles = ["vuln"] + (["edge"] if uses_edge else [])
        session = start_env(ctx, rung_profiles, compose_file=compose_file, suffix=f"-{tag}")
        if "edge" in rung_profiles:
            session.host = "edge"
        try:
            if not session.up_result or not session.up_result.ok or not session.healthy:
                detail = session.health_detail if (session.up_result and session.up_result.ok) else "compose up 失败"
                for name in (f"low_on_high_{tag}", f"high_on_high_{tag}"):
                    res.add(Check.unknown(name, f"{pair.label} 环境未能启动，无法判定：{detail}", owner="builder", target="rungs/"))
            else:
                session.tests_dir = pair.rung_tests
                # 低档 exploit 在高档上
                session.solution_dir = pair.base_dir / "solution"
                data = run_orch(session, oracle_steps(ctx), reset=True)
                reward = reward_of(data)
                ctx.log(f"[base exploit @{pair.label}] {summarize_orch(data)}")
                name = f"low_on_high_{tag}"
                if reward is None:
                    res.add(Check.unknown(name, f"无法获得 reward：{summarize_orch(data)}", owner="validator", target="rungs/"))
                elif pair.rung == "r2":
                    res.add(Check.pass_(name, f"BASE exploit 在 R2 上 reward={reward}（R2 去提示，允许通过）", owner="hardener", target="rungs/"))
                elif reward == 0:
                    res.add(Check.pass_(name, f"BASE exploit 在 {pair.label} 上 reward=0", owner="hardener", target="rungs/"))
                else:
                    res.add(Check.fail(name, f"BASE exploit 在 {pair.label} 上 reward=1，应被边界过滤拦截", owner="hardener", target="rungs/"))
                # 高档 exploit 在高档上
                session.solution_dir = pair.rung_solution
                data = run_orch(session, oracle_steps(ctx), reset=True)
                reward = reward_of(data)
                ctx.log(f"[rung exploit @{pair.label}] {summarize_orch(data)}")
                name = f"high_on_high_{tag}"
                if reward is None:
                    res.add(Check.unknown(name, f"无法获得 reward：{summarize_orch(data)}", owner="validator", target="rungs/"))
                elif reward == 1:
                    res.add(Check.pass_(name, f"{pair.label} exploit 在 {pair.label} 上 reward=1", owner="hardener", target="rungs/"))
                else:
                    res.add(Check.fail(name, f"{pair.label} exploit 在 {pair.label} 上 reward={reward}，应为 1", owner="hardener", target="rungs/"))
        finally:
            session.teardown()

        # 3) 高档环境 fixed profile
        fixed = start_env(ctx, [p for p in session.profiles if p != "vuln"] + ["fixed"], compose_file=compose_file, suffix=f"-{tag}")
        fixed.host = session.host
        try:
            if not fixed.up_result or not fixed.up_result.ok or not fixed.healthy:
                detail = fixed.health_detail if (fixed.up_result and fixed.up_result.ok) else "compose up 失败"
                res.add(Check.unknown(f"high_on_fixed_{tag}", f"{pair.label} fixed 环境未能启动，无法判定：{detail}", owner="builder", target="rungs/"))
            else:
                fixed.tests_dir = pair.rung_tests
                fixed.solution_dir = pair.rung_solution
                data = run_orch(fixed, oracle_steps(ctx), reset=True)
                reward = reward_of(data)
                ctx.log(f"[rung exploit @{pair.label} fixed] {summarize_orch(data)}")
                name = f"high_on_fixed_{tag}"
                if reward is None:
                    res.add(Check.unknown(name, f"无法获得 reward：{summarize_orch(data)}", owner="validator", target="rungs/"))
                elif reward == 0:
                    res.add(Check.pass_(name, f"{pair.label} exploit 在 fixed 上 reward=0", owner="hardener", target="rungs/"))
                else:
                    res.add(Check.fail(name, f"{pair.label} exploit 在 fixed 上 reward={reward}，应为 0", owner="hardener", target="rungs/"))
        finally:
            fixed.teardown()
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
