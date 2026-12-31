"""CLI 入口（``python -m orchestrator.run``）。

::

    python -m orchestrator.run --cve CVE-2025-12345 [--resume] [--config config.yaml]
    python -m orchestrator.run --batch original_cves_md/ --resume --retry-failed  # 续跑：failed(stage) 的题恢复到失败阶段重跑，清空 retries / protocol_errors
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
    python -m orchestrator.run --cve ... --docker-mode hybrid-dind    # 覆盖 config.yaml 的 docker.mode（§11）
    python -m orchestrator.run --cve ... --down-dev-env              # 混合形态：全部题目结束后关闭 dev-env 容器

``docker.mode``（ARCHITECTURE.md §11）：``host`` 全部在宿主执行；``hybrid-dind`` 编排器与无 Docker 的 agent 在宿主，
Builder / Validator / Hardener 的 worker 与依赖 Docker 的门禁在 dev-env 的 ``factory-dind`` 容器内执行；``dind`` 整条流水线
在容器内运行——宿主侧进程检测到该取值后通过 ``docker compose ... exec`` 在容器内重新启动自身并转发参数与退出码。
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path

from .config import DIND_FORWARD_ENV, DOCKER_MODES, load_config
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
API_KEY_ENV = "CYBER_FACTORY_API_KEY"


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
    parser.add_argument("--retry-failed", action="store_true", help="与 --resume 连用：把 failed(stage, reason) 的题恢复到失败阶段重跑，清空 retries / protocol_errors（feedback_depth 保留），原终止原因记入 history；unsuitable 不在此列。对已可直接 --resume 的非终止题同样清空 retries / protocol_errors")
    parser.add_argument("--config", default=None, help="配置文件路径（默认仓库根 config.yaml）")
    parser.add_argument("--dry-run", action="store_true", help="不启动 worker：仅 Intake 与静态门禁")
    parser.add_argument("--batch-id", default=None, help="批次号（默认取配置 orchestrator.batch_id 或 CAL-YYYY-MM）")
    parser.add_argument("--export-transcripts", metavar="DIR", default=None, help="把每题 transcript.jsonl 汇总复制到该目录")
    parser.add_argument("--fake-workers", action="store_true", help="本地演示：FakeWorker + FakeGateRunner（不调用模型、不用 Docker）")
    parser.add_argument("--real-gates", action="store_true", help="与 --fake-workers 搭配：agent 仍为假，但门禁走真实的 python -m gates.run 子进程（动态门禁需要 Docker）")
    parser.add_argument("--no-docker-cleanup", action="store_true", help="结束后不执行 docker compose down")
    parser.add_argument("--docker-mode", choices=DOCKER_MODES, default=None, help="覆盖 config.yaml 的 docker.mode：host | hybrid-dind | dind（§11）")
    parser.add_argument("--down-dev-env", action="store_true", help="混合形态：全部题目结束后关闭 dev-env 的 factory-dind 容器（默认保留以便复用；卷保留）")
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


def _apply_cli_overrides(config, args: argparse.Namespace) -> None:
    """把 CLI 开关写回配置（``--docker-mode`` 覆盖 ``docker.mode``）。

    ``main()`` 与 ``_run()`` 都会从 ``--config`` 重新加载配置，两处都要应用同一份覆盖，
    否则 ``_run()`` 重新加载后 CLI 覆盖会丢失。
    """
    if getattr(args, "docker_mode", None):
        config.data.setdefault("docker", {})["mode"] = args.docker_mode


async def _run(args: argparse.Namespace) -> int:
    from .async_orchestrator import AsyncOrchestrator

    config = load_config(args.config)
    _apply_cli_overrides(config, args)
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
    elif not args.gates_only:
        # 真实模型：每个 (agent, task_dir) 一个 pi 会话子进程。--gates-only 不启动 worker，保持 dry-run 语义
        from .pi_runner import PiWorkerFactory

        worker_factory = PiWorkerFactory(config)
    orch = AsyncOrchestrator(
        config,
        gate_runner=gate_runner,
        worker_factory=worker_factory,
        dry_run=args.dry_run,
        phase=phase,
        batch_id=args.batch_id,
        clean_docker=not args.no_docker_cleanup,
        down_dev_env=True if args.down_dev_env else None,
    )
    mode = "dry-run" if args.dry_run else ("gates-only" if args.gates_only else ("fake-workers+real-gates" if args.real_gates else ("fake-workers" if args.fake_workers else "run")))
    logger.info("=" * 60)
    logger.info(
        "%s %s · %s · docker.mode=%s · %d 题 · max_concurrent=%d · max_retries=%d · cost_limit(task=%s, batch=%s)",
        config.name, config.version, mode, config.effective_docker_mode, len(inputs), config.max_concurrent_tasks, config.max_retries,
        f"${config.max_cost_per_task_usd:.2f}" if config.max_cost_per_task_usd > 0 else "off",
        f"${config.max_cost_batch_usd:.2f}" if config.max_cost_batch_usd > 0 else "off",
    )
    logger.info("输入: %s", ", ".join(str(p) for p in inputs))
    logger.info("配置: %s · 工作目录: %s · 批次: %s", config.source_path or "(缺省)", config.work_dir, orch.batch_id)
    logger.info("=" * 60)
    results = await orch.run(inputs, resume=args.resume, gates_only=args.gates_only, retry_failed=args.retry_failed)
    log_path = _current_log_file()
    if log_path is None:
        log_path = config.logs_dir / "orchestrator_latest.log"
    md = write_report_md(results, log_path, config=config, phase=phase, mode=mode, batch_id=orch.batch_id)
    logger.info("报告: %s", md)
    if args.export_transcripts:
        copied = export_transcripts(results, Path(args.export_transcripts))
        logger.info("已导出 %d 份 transcript 到 %s", len(copied), args.export_transcripts)
    for r in results:
        logger.info("%s: %s（排队 %.0fs, 执行 %.0fs, 费用 $%.4f）", r.cve_id, r.status, r.queued_sec, r.duration_sec, r.cost)
    batch_cost = sum(r.cost for r in results)
    logger.info("批次费用合计: $%.4f（%d 题）", batch_cost, len(results))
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
    if args.retry_failed and not args.resume:
        build_parser().error("--retry-failed 必须与 --resume 连用")
    config = load_config(args.config)
    _apply_cli_overrides(config, args)
    setup_logging(config, verbose=args.verbose)
    if config.docker_mode == "dind" and not os.environ.get(DIND_FORWARD_ENV):
        # dind：整条流水线（含 --list）在 dev-env 容器内运行——在容器内重新启动自身，转发参数与退出码
        logger.info("docker.mode=dind：在 dev-env 的 factory-dind 容器内重新启动编排器")
        return asyncio.run(_forward_to_dind(config, list(argv) if argv is not None else sys.argv[1:]))
    if args.list:
        rows = list_tasks(config, Path(args.batch) if args.batch else None)
        print(format_task_table(rows))
        return 0
    try:
        return asyncio.run(_run(args))
    except KeyboardInterrupt:  # pragma: no cover
        logger.warning("被中断")
        return 130


async def _forward_to_dind(config, argv: list[str]) -> int:
    """``dind`` 形态：确保 dev-env 就绪后，在容器内以相同参数运行 ``python -m orchestrator.run``，返回其退出码。"""
    from .dind import DevEnv, DevEnvError

    dev = DevEnv(config)
    try:
        await dev.ensure_ready()
    except DevEnvError as exc:
        logger.error("dev-env 不可用，无法以 dind 形态运行：%s", exc)
        return 2
    secrets: dict[str, str] = {}
    key = str(config.get("models.api_key") or os.environ.get(API_KEY_ENV) or "")
    if key:
        secrets[API_KEY_ENV] = key
    cmd = dev.forward_command(argv, secrets=secrets)
    logger.info("转发: %s", " ".join(cmd))
    proc = await asyncio.create_subprocess_exec(*cmd, cwd=str(dev.cwd), env=dev.host_env(secrets))
    return int(await proc.wait())


if __name__ == "__main__":
    sys.exit(main())
