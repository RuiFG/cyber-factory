"""CLI 入口（``python -m orchestrator.run``）。

::

    python -m orchestrator.run --cve CVE-2025-12345 [--resume] [--config config.yaml]
    python -m orchestrator.run --cve original_cves_md/CVE-2025-12345.md
    python -m orchestrator.run --batch original_cves_md/            # 多题并发
    python -m orchestrator.run --phase1 --cve ...                   # Stage 1–3
    python -m orchestrator.run --phase2 --cve ...                   # Stage 4–7
    python -m orchestrator.run --gates-only --cve ...               # 只跑当前阶段门禁
    python -m orchestrator.run --dry-run --cve ...                  # 不启动 worker：Intake + 静态门禁
    python -m orchestrator.run --list                               # 列出 CVE 与状态
    python -m orchestrator.run --cve ... --export-transcripts out/  # 汇总复制 transcript
    python -m orchestrator.run --cve ... --fake-workers              # 本地演示（FakeWorker + FakeGateRunner）
    python -m orchestrator.run --cve ... --fake-workers --real-gates  # 假 agent + 真实门禁子进程（可选 Docker）
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from .config import load_config
from .gates import SubprocessGateRunner
from .intake import discover_cve_files, resolve_cve_input
from .models import TaskState
from .report import (
    export_transcripts,
    format_task_table,
    list_tasks,
    setup_logging,
    write_report_md,
)

logger = logging.getLogger("orchestrator.run")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m orchestrator.run",
        description="Cyber-Factory 编排器：真实 CVE → Harbor v1.4 黑盒攻击题",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--cve", nargs="+", metavar="CVE-ID|md", help="要处理的 CVE 编号或 Markdown 路径（可多个）")
    parser.add_argument("--batch", metavar="DIR", help="输入目录：处理其中全部 CVE-*.md（默认 paths.input_dir）")
    parser.add_argument("--phase1", action="store_true", help="只运行 Stage 1–3（Analyzer / Designer / Generator）")
    parser.add_argument("--phase2", action="store_true", help="只运行 Stage 4–7（需已达到 generated）")
    parser.add_argument("--gates-only", action="store_true", help="不启动 agent，只运行当前阶段的适用门禁")
    parser.add_argument("--list", action="store_true", help="列出可处理的 CVE 与状态")
    parser.add_argument("--resume", action="store_true", help="从 .factory/state.json 恢复进度")
    parser.add_argument("--config", default=None, help="配置文件路径（默认仓库根 config.yaml）")
    parser.add_argument("--dry-run", action="store_true", help="不启动 worker：仅 Intake 与静态门禁")
    parser.add_argument("--batch-id", default=None, help="批次号（默认取配置 orchestrator.batch_id 或 CAL-YYYY-MM）")
    parser.add_argument("--export-transcripts", metavar="DIR", default=None, help="把每题 transcript.jsonl 汇总复制到该目录")
    parser.add_argument("--fake-workers", action="store_true", help="本地演示：FakeWorker + FakeGateRunner（不调用模型、不用 Docker）")
    parser.add_argument("--real-gates", action="store_true", help="与 --fake-workers 搭配：agent 仍为假，但门禁走真实的 python -m gates.run 子进程（动态门禁需要 Docker）")
    parser.add_argument("--no-docker-cleanup", action="store_true", help="结束后不执行 docker compose down")
    parser.add_argument("--verbose", action="store_true", help="DEBUG 日志")
    return parser


def _collect_inputs(args: argparse.Namespace, config) -> list[Path]:
    if args.cve:
        return [resolve_cve_input(v, config) for v in args.cve]
    input_dir = Path(args.batch) if args.batch else config.input_dir
    if not input_dir.exists():
        raise FileNotFoundError(f"输入目录不存在: {input_dir}")
    files = discover_cve_files(input_dir)
    if not files:
        raise FileNotFoundError(f"{input_dir} 下没有 CVE-*.md")
    return files


async def _run(args: argparse.Namespace) -> int:
    from .async_orchestrator import AsyncOrchestrator

    config = load_config(args.config)
    inputs = _collect_inputs(args, config)
    phase = "phase1" if args.phase1 else ("phase2" if args.phase2 else "full")
    gate_runner = None
    worker_factory = None
    if args.fake_workers:
        if args.real_gates:
            from .demo import demo_worker_factory

            gate_runner = SubprocessGateRunner(config)
            worker_factory = demo_worker_factory()
        else:
            from .demo import demo_gate_runner, demo_worker_factory

            gate_runner = demo_gate_runner()
            worker_factory = demo_worker_factory()
    elif args.real_gates:
        raise SystemExit("--real-gates 必须与 --fake-workers 搭配使用")
    orch = AsyncOrchestrator(
        config,
        gate_runner=gate_runner,
        worker_factory=worker_factory,
        dry_run=args.dry_run,
        phase=phase,
        batch_id=args.batch_id,
        clean_docker=not args.no_docker_cleanup,
    )
    mode = "dry-run" if args.dry_run else ("gates-only" if args.gates_only else ("fake-workers+real-gates" if args.real_gates else ("fake-workers" if args.fake_workers else "run")))
    logger.info("=" * 60)
    logger.info("%s %s · %s · %d 题", config.name, config.version, mode, len(inputs))
    logger.info("输入: %s", ", ".join(str(p) for p in inputs))
    logger.info("配置: %s · 工作目录: %s · 批次: %s", config.source_path or "(缺省)", config.work_dir, orch.batch_id)
    logger.info("=" * 60)
    results = await orch.run(inputs, resume=args.resume, gates_only=args.gates_only)
    log_path = _current_log_file()
    if log_path is None:
        log_path = config.logs_dir / "orchestrator_latest.log"
    md = write_report_md(results, log_path, config=config, phase=phase, mode=mode, batch_id=orch.batch_id)
    logger.info("报告: %s", md)
    if args.export_transcripts:
        copied = export_transcripts(results, Path(args.export_transcripts))
        logger.info("已导出 %d 份 transcript 到 %s", len(copied), args.export_transcripts)
    for r in results:
        logger.info("%s: %s", r.cve_id, r.status)
    failed = [r for r in results if r.state.termination and r.state.termination.kind in ("failed", "unsuitable")]
    skipped = [r for r in results if r.state.state is TaskState.SKIPPED]
    if skipped:
        logger.info("跳过 %d 题（宿主前置条件不足，不计入失败），清单见 logs/%s/skipped.json", len(skipped), orch.batch_id)
    return 1 if failed else 0


def _current_log_file() -> Path | None:
    for h in logging.getLogger().handlers:
        if isinstance(h, logging.FileHandler):
            return Path(h.baseFilename)
    return None


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")  # 控制台代码页无法表示的字符用 ? 代替，不让日志中断流程
            except (ValueError, OSError):  # pragma: no cover
                pass
    args = build_parser().parse_args(argv)
    if args.list:
        config = load_config(args.config)
        rows = list_tasks(config, Path(args.batch) if args.batch else None)
        print(format_task_table(rows))
        return 0
    config = load_config(args.config)
    setup_logging(config, verbose=args.verbose)
    try:
        return asyncio.run(_run(args))
    except KeyboardInterrupt:  # pragma: no cover
        logger.warning("被中断")
        return 130


if __name__ == "__main__":
    sys.exit(main())
