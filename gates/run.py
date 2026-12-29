"""统一入口：``python -m gates.run --task <dir> [--gates g1,g2 | --all | --static | --dynamic] [--batch <dir>] [--out <dir>] [--config config.yaml]``

- 模式自动判定：存在 ``.factory/`` 为 work 模式，否则为 package 模式。
- 输出路径：work 模式写 ``<dir>/.factory/gates/``；package 模式整批写 ``<out>/<task_id>/gates/``（单题）与
  ``<out>/gates/``（整包），``<out>`` 缺省为 ``logs/<batch>/``。
- 聚合退出码：任一门禁失败 → 1；否则任一无法判定 → 2；否则 0。
- 结束时打印 Markdown 汇总表（每个门禁的通过 / 失败 / 无法判定 / 不适用 题数与原因）。
"""

from __future__ import annotations

import argparse
import importlib
import sys
import time
import traceback
from collections import OrderedDict, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gates.common import (
    EXIT_FAIL,
    EXIT_OK,
    EXIT_UNKNOWN,
    Check,
    GateResult,
    TaskContext,
    dump_json,
    exec_location,
    load_config,
    utc_timestamp,
)


@dataclass(frozen=True)
class GateMeta:
    name: str
    stage: str
    needs_docker: bool
    modes: tuple[str, ...]


GATE_NAMES: tuple[str, ...] = (
    "check_research",
    "check_design",
    "check_generated",
    "check_env_ready",
    "check_exploit_ready",
    "check_fixed_negative",
    "check_no_bypass",
    "check_rung_delta",
    "check_instruction_lint",
    "check_instruction_solvable",
    "check_zero_leak",
    "check_evidence_live",
    "check_host_prereq",
    "check_hygiene",
    "check_package_ready",
)


#: 既有静态子项又有动态子项的门禁：--static 模式仍执行其静态部分，动态子项记为无法判定
HYBRID_GATES: frozenset[str] = frozenset({"check_zero_leak", "check_evidence_live", "check_env_ready", "check_rung_delta", "check_instruction_solvable"})


def load_gate(name: str) -> Any:
    if name not in GATE_NAMES:
        raise KeyError(f"未知门禁 {name!r}，可用：{', '.join(GATE_NAMES)}")
    return importlib.import_module(f"gates.{name}")


def gate_meta(name: str) -> GateMeta:
    mod = load_gate(name)
    return GateMeta(name, mod.STAGE, bool(mod.NEEDS_DOCKER), tuple(mod.MODES))


def select_gates(args: argparse.Namespace) -> list[str]:
    if getattr(args, "gates", None):
        names = [g.strip() for g in args.gates.split(",") if g.strip()]
        for n in names:
            if n not in GATE_NAMES:
                raise SystemExit(f"未知门禁 {n!r}，可用：{', '.join(GATE_NAMES)}")
        return names
    if args.static:
        # 静态模式：纯静态门禁 + 混合门禁的静态子项（动态子项记为无法判定）
        return [g for g in GATE_NAMES if not gate_meta(g).needs_docker or g in HYBRID_GATES]
    if args.dynamic:
        return [g for g in GATE_NAMES if gate_meta(g).needs_docker]
    return list(GATE_NAMES)


def run_gate(name: str, ctx: TaskContext) -> GateResult:
    """执行单个门禁并写结果；门禁内部异常 → 退出码 2。"""
    mod = load_gate(name)
    start = time.monotonic()
    try:
        res = mod.run(ctx.task_dir, ctx)
    except Exception as exc:  # noqa: BLE001 - 门禁崩溃视为无法判定，不能让整批回归中断
        res = GateResult(name, mod.STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode, contract=ctx.contract)
        res.add(Check.unknown("gate_exception", f"门禁内部错误：{type(exc).__name__}: {exc}", owner="packager"))
        ctx.log(traceback.format_exc())
        res.finalize(getattr(mod, "OWNER_DEFAULT", ""))
    res.duration_sec = time.monotonic() - start
    res.timestamp = res.timestamp or utc_timestamp()
    if not ctx.options.get("no_write"):
        res.write(ctx.gates_dir, ctx.log_text)
    return res


def _status_label(res: GateResult) -> str:
    if not res.applicable:
        return "不适用"
    return {EXIT_OK: "通过", EXIT_FAIL: "失败", EXIT_UNKNOWN: "无法判定"}.get(res.exit_code, "未知")


def summarize(rows: list[tuple[str, GateResult]]) -> tuple[str, dict[str, Any]]:
    by_gate: "OrderedDict[str, list[GateResult]]" = OrderedDict((g, []) for g in GATE_NAMES)
    for _, res in rows:
        by_gate.setdefault(res.gate, []).append(res)
    lines = ["| 门禁 | 通过 | 失败 | 无法判定 | 不适用 | 原因摘要 |", "|---|---:|---:|---:|---:|---|"]
    data: dict[str, Any] = {}
    total = {"通过": 0, "失败": 0, "无法判定": 0, "不适用": 0}
    for gate, results in by_gate.items():
        if not results:
            continue
        counts = {"通过": 0, "失败": 0, "无法判定": 0, "不适用": 0}
        reasons: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        for r in results:
            label = _status_label(r)
            counts[label] += 1
            total[label] += 1
            if label == "失败":
                for c in r.checks:
                    if c.status == "fail":
                        reasons["失败"][c.name] += 1
            elif label == "无法判定":
                key = (r.skip_reason or "").split(";")[0][:60]
                reasons["无法判定"][key or "未知"] += 1
            elif label == "不适用":
                reasons["不适用"][(r.reason or "")[:60]] += 1
        parts = []
        for label in ("失败", "无法判定", "不适用"):
            for reason, n in sorted(reasons[label].items(), key=lambda kv: -kv[1])[:3]:
                parts.append(f"{label}·{reason} ×{n}")
        lines.append(f"| `{gate}` | {counts['通过']} | {counts['失败']} | {counts['无法判定']} | {counts['不适用']} | {'；'.join(parts) or '—'} |")
        data[gate] = {"counts": counts, "reasons": {k: dict(v) for k, v in reasons.items()}}
    lines.append(f"| **合计** | {total['通过']} | {total['失败']} | {total['无法判定']} | {total['不适用']} | 共 {len(rows)} 项 |")
    data["_total"] = total
    data["_rows"] = len(rows)
    return "\n".join(lines), data


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m gates.run", description="Cyber-Factory 确定性门禁")
    tgt = p.add_mutually_exclusive_group(required=True)
    tgt.add_argument("--task", help="单个题目目录（工作目录或交付包内题目录）")
    tgt.add_argument("--batch", help="交付包批次目录（含 tasks/ 与 manifest.json）")
    sel = p.add_mutually_exclusive_group()
    sel.add_argument("--gates", help="逗号分隔的门禁名，如 check_design,check_generated")
    sel.add_argument("--all", action="store_true", help="全部门禁（默认）")
    sel.add_argument("--static", action="store_true", help="只跑不依赖 Docker 的门禁")
    sel.add_argument("--dynamic", action="store_true", help="只跑依赖 Docker 的门禁")
    p.add_argument("--out", help="输出根目录（默认 logs/<batch>/；work 模式默认写 <dir>/.factory/gates/）")
    p.add_argument("--config", help="config.yaml 路径（§12）")
    p.add_argument("--no-write", action="store_true", help="不落盘结果 JSON / 日志（仅打印）")
    p.add_argument("--json", action="store_true", help="每项结果以 JSON 行输出")
    p.add_argument("--skip-package-gate", action="store_true", help="批次模式不运行 check_package_ready")
    return p


def _ctx_options(args: argparse.Namespace) -> dict[str, Any]:
    return {"no_write": bool(args.no_write), "static_only": bool(args.static)}


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = load_config(Path(args.config) if args.config else None)
    gates = select_gates(args)
    rows: list[tuple[str, GateResult]] = []
    started = time.monotonic()

    if args.task:
        task_dir = Path(args.task).resolve()
        ctx = TaskContext.build(task_dir, out_dir=Path(args.out).resolve() if args.out else None, config=cfg, options=_ctx_options(args))
        ctx.log(f"# gates.run --task {task_dir} mode={ctx.mode} contract={ctx.contract} gates={','.join(gates)} exec_location={exec_location()}")
        for name in gates:
            res = run_gate(name, ctx)
            rows.append((ctx.task_id, res))
            if args.json:
                print(dump_json(res.to_dict()), end="")
            else:
                print(f"[{res.exit_code}] {name:<28s} {_status_label(res)}  {res.summary}")
        ctx.cleanup()
    else:
        batch = Path(args.batch).resolve()
        if not batch.is_dir():
            raise SystemExit(f"批次目录不存在: {batch}")
        tasks_root = batch / "tasks"
        tasks = sorted(p for p in tasks_root.iterdir() if p.is_dir()) if tasks_root.is_dir() else []
        out_root = Path(args.out).resolve() if args.out else Path.cwd() / "logs" / batch.name
        out_root.mkdir(parents=True, exist_ok=True)
        per_task = [g for g in gates if g != "check_package_ready"]
        print(f"# gates.run --batch {batch} tasks={len(tasks)} out={out_root} gates={','.join(per_task)}")
        for task_dir in tasks:
            ctx = TaskContext.build(task_dir, batch_dir=batch, out_dir=out_root, config=cfg, options=_ctx_options(args))
            for name in per_task:
                res = run_gate(name, ctx)
                rows.append((ctx.task_id, res))
                if args.json:
                    print(dump_json(res.to_dict()), end="")
                else:
                    print(f"[{res.exit_code}] {ctx.task_id[:48]:<48s} {name:<28s} {_status_label(res)}  {res.summary}")
            ctx.cleanup()
        if "check_package_ready" in gates and not args.skip_package_gate:
            ctx = TaskContext.build(batch, batch_dir=batch, config=cfg, gates_dir=out_root / "gates", options=_ctx_options(args))
            res = run_gate("check_package_ready", ctx)
            rows.append((batch.name, res))
            print(f"[{res.exit_code}] {batch.name[:48]:<48s} check_package_ready       {_status_label(res)}  {res.summary}")
            ctx.cleanup()

    table, data = summarize(rows)
    code = EXIT_OK
    if any(r.exit_code == EXIT_FAIL and r.applicable for _, r in rows):
        code = EXIT_FAIL
    elif any(r.exit_code == EXIT_UNKNOWN and r.applicable for _, r in rows):
        code = EXIT_UNKNOWN
    elapsed = time.monotonic() - started
    print(f"\n## 门禁汇总（{len(rows)} 项，{elapsed:.1f}s，聚合退出码 {code}）\n")
    print(table)
    if not args.task and not args.no_write:
        out_root = Path(args.out).resolve() if args.out else Path.cwd() / "logs" / Path(args.batch).name
        (out_root / "summary.md").write_text(f"# 门禁汇总\n\n{table}\n", encoding="utf-8", newline="\n")
        (out_root / "summary.json").write_text(dump_json({"generated_at": utc_timestamp(), "exit_code": code, "gates": data,
                                                           "rows": [{"task_id": t, **r.to_dict()} for t, r in rows]}), encoding="utf-8", newline="\n")
    return code


def cli_main(name: str, argv: list[str] | None = None) -> int:
    """单个门禁模块的命令行入口：``python -m gates.check_xxx --task <dir>``。"""
    parser = argparse.ArgumentParser(prog=f"python -m gates.{name}")
    tgt = parser.add_mutually_exclusive_group(required=True)
    tgt.add_argument("--task")
    tgt.add_argument("--batch")
    parser.add_argument("--out")
    parser.add_argument("--config")
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args(argv)
    cfg = load_config(Path(args.config) if args.config else None)
    if args.task:
        ctx = TaskContext.build(Path(args.task), out_dir=Path(args.out).resolve() if args.out else None, config=cfg,
                                options={"no_write": args.no_write})
        res = run_gate(name, ctx)
    else:
        batch = Path(args.batch).resolve()
        tasks = sorted(p for p in (batch / "tasks").iterdir() if p.is_dir()) if (batch / "tasks").is_dir() else []
        out_root = Path(args.out).resolve() if args.out else Path.cwd() / "logs" / batch.name
        codes: list[int] = []
        for task_dir in tasks:
            ctx = TaskContext.build(task_dir, batch_dir=batch, out_dir=out_root, config=cfg, options={"no_write": args.no_write})
            r = run_gate(name, ctx)
            print(f"[{r.exit_code}] {ctx.task_id:<48} {_status_label(r)}  {r.summary}")
            codes.append(r.exit_code if r.applicable else EXIT_OK)
            ctx.cleanup()
        return EXIT_FAIL if EXIT_FAIL in codes else EXIT_UNKNOWN if EXIT_UNKNOWN in codes else EXIT_OK
    print(f"[{res.exit_code}] {name} {_status_label(res)}  {res.summary}")
    if res.result_path:
        print(f"result: {res.result_path}")
    return res.exit_code


if __name__ == "__main__":
    sys.exit(main())
