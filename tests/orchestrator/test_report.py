"""报告 md、transcript 导出、--list、CLI 端到端（fake workers）。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from orchestrator.config import Config
from orchestrator.intake import run_intake, work_dir_for
from orchestrator.models import TaskState, TaskStateData, Termination
from orchestrator.report import export_transcripts, format_task_table, list_tasks, write_report_md
from orchestrator.run import main
from tests.orchestrator.conftest import write_cve


def _result(cve: str, state: TaskState, task_id: str = "cf-1--base--s1", term: Termination | None = None):
    from orchestrator.async_orchestrator import TaskRunResult

    st = TaskStateData(task_id=task_id, cve_id=cve, state=state)
    if term:
        st.termination = term
    st.add_usage("analyzer", {"input_tokens": 10, "output_tokens": 5})
    return TaskRunResult(cve_id=cve, task_id=task_id, task_dir=Path("work") / cve, state=st, status=st.describe(), gate_first_pass={"check_research": "2026-01-01T10:00:00+00:00"}, retries={"analyzer": 1}, transcripts=[Path("work") / cve / ".factory/agents/analyzer/transcript.jsonl"])


def test_write_report_md_rows_and_cost(tmp_path: Path):
    log = tmp_path / "logs" / "orchestrator_20260101_000000.log"
    log.parent.mkdir()
    results = [
        _result("CVE-2025-0001", TaskState.DONE),
        _result("CVE-2025-0002", TaskState.FAILED, term=Termination(kind="failed", stage="validated", reason="gates failed: check_exploit_ready(exit=1)")),
    ]
    md = write_report_md(results, log, batch_id="CAL-T")
    assert md.name == "orchestrator_20260101_000000.md"
    text = md.read_text(encoding="utf-8")
    assert "| CVE-2025-0001 | `cf-1--base--s1` | done |" in text
    assert "failed(validated, gates failed: check_exploit_ready(exit=1))" in text
    assert "research@10:00:00" in text
    assert "| analyzer | 20 | 10 | 2 |" in text
    assert "transcript.jsonl" in text
    assert "题数：2；完成 `1`；提前终止（failed / unsuitable）`1`；跳过（SKIP，不计入失败）`0`；未完成 `0`" in text
    assert "## 跳过（SKIP，不计入失败）\n\n- 无" in text
    assert "## Docker 资源回收（题目结束时）\n\n- 无记录" in text


def test_write_report_md_summarizes_docker_cleanup(tmp_path: Path):
    """报告列出每题的 compose down 结果与镜像清理结果（删除了多少 / 为什么没删），失败不影响题目状态。"""
    from orchestrator.async_orchestrator import TaskRunResult

    def with_cleanup(cve: str, state: TaskState, cleanup: dict) -> TaskRunResult:
        r = _result(cve, state)
        r.cleanup = cleanup
        return r

    log = tmp_path / "logs" / "orchestrator_20260101_000000.log"
    log.parent.mkdir()
    results = [
        with_cleanup("CVE-2025-0001", TaskState.DONE, {"compose_down": True, "images": {"success": True, "removed": ["a", "b", "c"], "projects": ["cf-1--base--s1", "cf-1--base--s1-nocanary"]}}),
        with_cleanup("CVE-2025-0002", TaskState.GENERATED, {"compose_down": True, "images": None}),
        with_cleanup("CVE-2025-0003", TaskState.DONE, {"compose_down": True, "images": {"success": False, "removed": [], "error": "cf-3: boom"}}),
        with_cleanup("CVE-2025-0004", TaskState.FAILED, {"compose_down": False, "images": None, "error": "docker daemon gone"}),
    ]
    text = write_report_md(results, log, batch_id="CAL-T").read_text(encoding="utf-8")
    assert "- CVE-2025-0001（`cf-1--base--s1`）：compose down 成功；镜像：按 compose 项目标签删除 3 个（cf-1--base--s1, cf-1--base--s1-nocanary）" in text
    assert "- CVE-2025-0002（`cf-1--base--s1`）：compose down 成功；镜像：未删除（题目未终止、``docker.cleanup_images=false`` 或清理未能执行）" in text
    assert "- CVE-2025-0003（`cf-1--base--s1`）：compose down 成功；镜像：清理失败，不影响题目状态（cf-3: boom）" in text
    assert "- CVE-2025-0004（`cf-1--base--s1`）：compose down 未成功（docker daemon gone）；镜像：未删除" in text


def test_export_transcripts_copies_existing_files(tmp_path: Path):
    src = tmp_path / "work" / "CVE-1" / ".factory" / "agents" / "analyzer"
    src.mkdir(parents=True)
    (src / "transcript.jsonl").write_text('{"role":"user"}\n', encoding="utf-8")
    r = _result("CVE-1", TaskState.DONE)
    r.transcripts = [src / "transcript.jsonl", tmp_path / "missing.jsonl"]
    copied = export_transcripts([r], tmp_path / "out")
    assert copied == [tmp_path / "out" / "cf-1--base--s1" / "analyzer.jsonl"]
    assert (tmp_path / "out" / "index.md").exists()


def test_list_tasks_reads_state(tmp_path: Path, config: Config):
    md = write_cve(config, "CVE-2025-0001")
    write_cve(config, "CVE-2025-0002")
    run_intake(md, config, batch_id="CAL-T")
    st = TaskStateData.load(work_dir_for(config, "CVE-2025-0001"))
    st.state = TaskState.BUILT
    st.task_id = "cf-89-x--base--s1"
    st.save(work_dir_for(config, "CVE-2025-0001"))
    rows = list_tasks(config)
    assert [r["cve_id"] for r in rows] == ["CVE-2025-0001", "CVE-2025-0002"]
    assert rows[0]["status"] == "built" and rows[1]["status"] == "未处理"
    table = format_task_table(rows)
    assert "| CVE-2025-0001 | built | `cf-89-x--base--s1` |" in table and "未处理" in table


def _paths(repo: Path) -> dict:
    """paths 相对路径相对仓库根解析；这里配置文件在临时目录，故写绝对路径。"""
    return {"paths": {k: str(repo / v) for k, v in {"input_dir": "original_cves_md", "work_dir": "work", "dist_dir": "dist", "logs_dir": "logs"}.items()}}


def test_cli_list_and_fake_workers_end_to_end(tmp_path: Path, capsys):
    repo = tmp_path / "repo"
    (repo / "original_cves_md").mkdir(parents=True)
    (repo / "original_cves_md" / "CVE-2025-3248.md").write_text("# CVE-2025-3248\n\nSQL injection in a vendor portal.\n", encoding="utf-8")
    cfg_path = repo / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(_paths(repo)), encoding="utf-8")

    assert main(["--list", "--config", str(cfg_path)]) == 0
    assert "CVE-2025-3248" in capsys.readouterr().out

    out = tmp_path / "transcripts"
    code = main(["--cve", "CVE-2025-3248", "--config", str(cfg_path), "--fake-workers", "--export-transcripts", str(out), "--no-docker-cleanup"])
    assert code == 0
    reports = sorted((repo / "logs").glob("orchestrator_*.md"))
    assert len(reports) == 1 and (repo / "logs" / (reports[0].stem + ".log")).exists()
    text = reports[0].read_text(encoding="utf-8")
    assert "| CVE-2025-3248 | `cf-89-quill--base--s" in text and "| done |" in text
    assert (out / "index.md").exists()
    state = json.loads((repo / "work" / "CVE-2025-3248" / ".factory" / "state.json").read_text(encoding="utf-8"))
    assert state["state"] == "done"
    # 再次运行（非 resume）会从头开始；--resume 则直接结束
    assert main(["--cve", "CVE-2025-3248", "--config", str(cfg_path), "--fake-workers", "--resume"]) == 0


def test_cli_dry_run_runs_real_gates_and_reports_research_defect(tmp_path: Path):
    repo = tmp_path / "repo"
    (repo / "original_cves_md").mkdir(parents=True)
    (repo / "original_cves_md" / "CVE-2025-3248.md").write_text("# CVE-2025-3248\n\nx\n", encoding="utf-8")
    cfg_path = repo / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(_paths(repo)), encoding="utf-8")
    code = main(["--cve", "CVE-2025-3248", "--config", str(cfg_path), "--dry-run"])
    assert code == 0  # 没有 failed 任务
    state = json.loads((repo / "work" / "CVE-2025-3248" / ".factory" / "state.json").read_text(encoding="utf-8"))
    # gates/ 已并入仓库：dry-run 会真实运行 check_research。仅有 Intake 产物的工作目录缺少 5 份研究文档，
    # 属于发现缺陷（退出码 1），而不是"模块缺失"的无法判定（退出码 2，见 test_gate_runner.py）。
    assert state["state"] == "intake" and state["gate_results"]["check_research"]["exit_code"] == 1


def test_cli_exit_code_ignores_skipped(tmp_path: Path):
    import yaml

    from orchestrator.run import main

    repo = tmp_path / "repo"
    (repo / "original_cves_md").mkdir(parents=True)
    (repo / "original_cves_md" / "CVE-2025-3248.md").write_text("# CVE-2025-3248\n\nx\n", encoding="utf-8")
    cfg_path = repo / "config.yaml"
    cfg_path.write_text(yaml.safe_dump({"paths": {k: str(repo / v) for k, v in {"input_dir": "original_cves_md", "work_dir": "work", "dist_dir": "dist", "logs_dir": "logs"}.items()}}), encoding="utf-8")
    # fake-workers 演示下 host_prereq 通过；此处验证 CLI 退出码不受 skipped 逻辑影响（skipped 不计入失败）
    code = main(["--cve", "CVE-2025-3248", "--config", str(cfg_path), "--fake-workers", "--no-docker-cleanup"])
    assert code == 0


def test_cli_real_run_builds_worker_factory_and_keeps_docker_mode_override(tmp_path: Path, monkeypatch):
    """不带 --fake-workers / --dry-run 的真实运行必须创建 PiWorkerFactory（否则编排器静默退化为 dry-run），
    且 --docker-mode 的覆盖在 _run() 重新加载配置后仍然生效。"""
    import orchestrator.async_orchestrator as ao
    from orchestrator.pi_runner import PiWorkerFactory

    captured: dict = {}

    async def fake_run(self, inputs, *, resume=False, gates_only=False, retry_failed=False):
        captured["dry_run"] = self.dry_run
        captured["factory"] = self.worker_factory
        captured["docker_mode"] = self.config.docker_mode
        captured["hybrid"] = self.hybrid
        captured["resume"] = resume
        captured["retry_failed"] = retry_failed
        return []

    monkeypatch.setattr(ao.AsyncOrchestrator, "run", fake_run)
    repo = tmp_path / "repo"
    (repo / "original_cves_md").mkdir(parents=True)
    (repo / "original_cves_md" / "CVE-2025-3248.md").write_text("# CVE-2025-3248\n\nx\n", encoding="utf-8")
    cfg_path = repo / "config.yaml"
    cfg_path.write_text(yaml.safe_dump({**_paths(repo), "docker": {"mode": "hybrid-dind"}}), encoding="utf-8")

    assert main(["--cve", "CVE-2025-3248", "--config", str(cfg_path), "--docker-mode", "host", "--no-docker-cleanup"]) == 0
    assert captured["dry_run"] is False
    assert isinstance(captured["factory"], PiWorkerFactory)
    assert captured["docker_mode"] == "host" and captured["hybrid"] is False

    # 显式 --dry-run 仍为 dry-run（不启动 worker）
    captured.clear()
    assert main(["--cve", "CVE-2025-3248", "--config", str(cfg_path), "--docker-mode", "host", "--dry-run"]) == 0
    assert captured["dry_run"] is True and captured["docker_mode"] == "host"


def test_cli_rejects_retry_failed_without_resume(tmp_path: Path, capsys):
    """``--retry-failed`` 必须与 ``--resume`` 连用：单独使用时 argparse 报错退出 2，不启动任何编排。"""
    from orchestrator.run import main

    repo = tmp_path / "repo"
    (repo / "original_cves_md").mkdir(parents=True)
    (repo / "original_cves_md" / "CVE-2025-3248.md").write_text("# CVE-2025-3248\n\nx\n", encoding="utf-8")
    cfg_path = repo / "config.yaml"
    cfg_path.write_text(yaml.safe_dump(_paths(repo)), encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        main(["--cve", "CVE-2025-3248", "--config", str(cfg_path), "--retry-failed", "--fake-workers"])
    assert exc.value.code == 2
    assert "--retry-failed 必须与 --resume 连用" in capsys.readouterr().err


def test_cli_passes_resume_and_retry_failed_to_orchestrator(tmp_path: Path, monkeypatch):
    """CLI 把 ``--resume --retry-failed`` 原样传到 ``AsyncOrchestrator.run``。"""
    import orchestrator.async_orchestrator as ao
    from orchestrator.run import main

    captured: dict = {}

    async def fake_run(self, inputs, *, resume=False, gates_only=False, retry_failed=False):
        captured.update(resume=resume, retry_failed=retry_failed, n=len(inputs))
        return []

    monkeypatch.setattr(ao.AsyncOrchestrator, "run", fake_run)
    repo = tmp_path / "repo"
    (repo / "original_cves_md").mkdir(parents=True)
    (repo / "original_cves_md" / "CVE-2025-3248.md").write_text("# CVE-2025-3248\n\nx\n", encoding="utf-8")
    cfg_path = repo / "config.yaml"
    cfg_path.write_text(yaml.safe_dump({**_paths(repo), "docker": {"mode": "host"}}), encoding="utf-8")
    assert main(["--cve", "CVE-2025-3248", "--config", str(cfg_path), "--resume", "--retry-failed", "--fake-workers", "--no-docker-cleanup"]) == 0
    assert captured == {"resume": True, "retry_failed": True, "n": 1}
