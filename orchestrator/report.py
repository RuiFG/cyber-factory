"""报告与导出（M4）：``logs/orchestrator_<ts>.{log,md}``、``--list``、``--export-transcripts``。"""

from __future__ import annotations

import logging
import shutil
import sys
from collections.abc import Iterable
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import Config
from .intake import discover_cve_files, work_dir_for
from .models import TaskState, TaskStateData


def setup_logging(config: Config, *, verbose: bool = False, log_path: Path | None = None) -> Path:
    """配置根 logger：控制台 + ``logs/orchestrator_<ts>.log``（返回日志路径）。"""
    level = logging.DEBUG if verbose else getattr(logging, str(config.get("logging.level", "INFO")).upper(), logging.INFO)
    logs_dir = config.logs_dir
    logs_dir.mkdir(parents=True, exist_ok=True)
    path = Path(log_path) if log_path else logs_dir / f"orchestrator_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
    fmt = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    root = logging.getLogger()
    root.setLevel(level)
    for h in list(root.handlers):
        root.removeHandler(h)
        if isinstance(h, logging.FileHandler):
            h.close()
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    root.addHandler(console)
    if config.get("logging.save_conversations", True):
        fh = logging.FileHandler(path, encoding="utf-8")
        fh.setFormatter(fmt)
        root.addHandler(fh)
    return path


def _fmt_gates(first_pass: dict[str, str]) -> str:
    if not first_pass:
        return "—"
    return ", ".join(f"{k.replace('check_', '')}@{v[11:19] if v else '?'}" for k, v in sorted(first_pass.items()))


def _fmt_cleanup(cleanup: dict) -> str:
    """``TaskRunResult.cleanup`` 的一行摘要：compose down 是否成功、镜像删除了多少 / 为什么没删。"""
    down = "compose down 成功" if cleanup.get("compose_down") else "compose down 未成功"
    if cleanup.get("error"):
        down += f"（{cleanup['error']}）"
    images = cleanup.get("images")
    if images is None:
        return f"{down}；镜像：未删除（题目未终止、``docker.cleanup_images=false`` 或清理未能执行）"
    if images.get("success"):
        return f"{down}；镜像：按 compose 项目标签删除 {len(images.get('removed') or [])} 个（{', '.join(images.get('projects') or [])}）"
    return f"{down}；镜像：清理失败，不影响题目状态（{images.get('error') or '未知原因'}）"


def write_report_md(
    results: Iterable[Any],
    log_path: Path,
    *,
    config: Config | None = None,
    phase: str = "full",
    mode: str = "run",
    batch_id: str = "",
) -> Path:
    """生成 ``logs/orchestrator_<ts>.md``：每题一行（状态、各门禁首次通过时间、重试次数、token 用量）。"""
    results = list(results)
    md_path = Path(log_path).with_suffix(".md")
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        f"# Cyber-Factory 编排报告（{phase} · {mode}）",
        "",
        f"- 生成时间：{now}",
        f"- 批次：`{batch_id or '—'}`",
        f"- 题数：{len(results)}；完成 `{sum(1 for r in results if r.ok)}`；提前终止（failed / unsuitable）`{sum(1 for r in results if r.state.termination and r.state.termination.kind in ('failed', 'unsuitable'))}`；跳过（SKIP，不计入失败）`{sum(1 for r in results if r.state.state is TaskState.SKIPPED)}`；未完成 `{sum(1 for r in results if not r.state.state.is_terminal)}`",
        "",
        "## 每题一行",
        "",
        "| CVE | task_id | 状态 | 门禁首次通过 | 重试 | token（in / out / total） | 耗时(s) | 工作目录 |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in results:
        u = r.state.total_usage()
        retries = ", ".join(f"{k}:{v}" for k, v in sorted(r.retries.items())) or "0"
        lines.append(
            f"| {r.cve_id} | `{r.task_id}` | {r.status} | {_fmt_gates(r.gate_first_pass)} | {retries} | "
            f"{u.input_tokens} / {u.output_tokens} / {u.total_tokens} | {r.duration_sec:.0f} | `{r.task_dir}` |"
        )
    lines += ["", "## 终止（failed / unsuitable，计入失败）", ""]
    any_term = False
    for r in results:
        if r.state.termination and r.state.termination.kind in ("failed", "unsuitable"):
            t = r.state.termination
            lines.append(f"- {r.cve_id}: `{t.describe()}` @ {t.at}")
            any_term = True
    if not any_term:
        lines.append("- 无")
    lines += ["", "## 跳过（SKIP，不计入失败）", ""]
    skipped = [r for r in results if r.state.state is TaskState.SKIPPED]
    if not skipped:
        lines.append("- 无")
    for r in skipped:
        skip = r.state.skip or {}
        req = skip.get("requirements") or {}
        unmet = skip.get("unmet") or []
        facts = skip.get("host_facts") or {}
        req_text = "; ".join(f"{k}={v}" for k, v in req.items() if v not in (None, [], 0, "")) or "（task.toml [host] 未声明）"
        unmet_text = "; ".join(str(u.get("check", "")) + (f"（{u.get('detail')}）" if u.get("detail") else "") for u in unmet if isinstance(u, dict)) or "—"
        facts_text = "; ".join(
            f"{k}={facts[k]}" for k in ("cgroup_version", "cpu_count", "memory_mb", "docker_cpu_count", "docker_memory_mb", "os") if facts.get(k) is not None
        )
        lines.append(
            f"- {r.cve_id}（`{r.task_id}`）：`{r.status}` — 原因：{skip.get('skip_reason', '—')}；"
            f"SKIP 的门禁：{', '.join(sorted(g for g, rec in r.state.gate_results.items() if rec.skipped)) or '—'}；"
            f"所需前置条件：{req_text}；未满足 / 无法判定：{unmet_text}；宿主事实：{facts_text or '—'}"
        )
    lines += ["", "## Docker 资源回收（题目结束时）", ""]
    cleaned = [r for r in results if getattr(r, "cleanup", None)]
    if not cleaned:
        lines.append("- 无记录（``--no-docker-cleanup`` / ``--dry-run``，或没有可清理的 compose 文件与镜像）")
    for r in cleaned:
        lines.append(f"- {r.cve_id}（`{r.task_id}`）：{_fmt_cleanup(r.cleanup)}")
    lines += ["", "## 成本统计（按 agent）", "", "| agent | tokens in | tokens out | prompts | 会话耗时(s) |", "|---|---|---|---|---|"]
    totals: dict[str, dict[str, float]] = {}
    for r in results:
        for agent, u in r.state.usage.items():
            agg = totals.setdefault(agent, {"in": 0, "out": 0, "prompts": 0, "dur": 0.0})
            agg["in"] += u.input_tokens
            agg["out"] += u.output_tokens
            agg["prompts"] += u.prompt_count
            agg["dur"] += u.duration_sec
    for agent, agg in sorted(totals.items()):
        lines.append(f"| {agent} | {int(agg['in'])} | {int(agg['out'])} | {int(agg['prompts'])} | {agg['dur']:.0f} |")
    if not totals:
        lines.append("| — | 0 | 0 | 0 | 0 |")
    lines += ["", "## 会话记录（transcript）", ""]
    for r in results:
        if not r.transcripts:
            lines.append(f"- {r.cve_id}: 无会话")
            continue
        lines.append(f"- {r.cve_id}:")
        for t in r.transcripts:
            lines.append(f"  - `{t}`{'（已落盘）' if Path(t).exists() else '（未产生）'}")
    lines.append("")
    md_path.parent.mkdir(parents=True, exist_ok=True)
    with open(md_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))
    return md_path


def export_transcripts(results: Iterable[Any], dest: Path) -> list[Path]:
    """把每题的 ``transcript.jsonl`` 复制到 ``<dest>/<task_id>/<agent>.jsonl``，并生成 ``index.md``。"""
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    copied: list[Path] = []
    index = ["# Transcript 导出", ""]
    for r in results:
        if not r.transcripts:
            continue
        task_dest = dest / (r.task_id or r.cve_id)
        index.append(f"- {r.cve_id} → `{task_dest}`")
        task_dest.mkdir(parents=True, exist_ok=True)
        for t in r.transcripts:
            t = Path(t)
            if not t.exists():
                continue
            target = task_dest / f"{t.parent.name}.jsonl"
            shutil.copy2(t, target)
            copied.append(target)
            index.append(f"  - `{target.name}`（{t.stat().st_size} 字节）")
    with open(dest / "index.md", "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(index) + "\n")
    return copied


def list_tasks(config: Config, input_dir: Path | None = None) -> list[dict[str, Any]]:
    """列出可处理的 CVE 及其状态（读 ``work/<CVE-ID>/.factory/state.json``）。"""
    rows: list[dict[str, Any]] = []
    for md in discover_cve_files(input_dir or config.input_dir):
        cve_id = md.stem.upper()
        state = TaskStateData.load(work_dir_for(config, cve_id))
        rows.append(
            {
                "cve_id": cve_id,
                "source": str(md),
                "state": state.state.value if state else "—",
                "status": state.describe() if state else "未处理",
                "task_id": state.task_id if state and state.task_id else "",
                "retries": dict(state.retries) if state else {},
                "tokens": state.total_usage().total_tokens if state else 0,
                "updated_at": state.updated_at if state else "",
            }
        )
    return rows


def format_task_table(rows: list[dict[str, Any]]) -> str:
    lines = [f"可处理 CVE（{len(rows)}）：", "", "| CVE | 状态 | task_id | 重试 | token | 更新时间 |", "|---|---|---|---|---|---|"]
    for r in rows:
        retries = ", ".join(f"{k}:{v}" for k, v in r["retries"].items()) or "0"
        lines.append(f"| {r['cve_id']} | {r['status']} | `{r['task_id'] or '—'}` | {retries} | {r['tokens']} | {r['updated_at'] or '—'} |")
    return "\n".join(lines)


__all__ = ["setup_logging", "write_report_md", "export_transcripts", "list_tasks", "format_task_table"]
