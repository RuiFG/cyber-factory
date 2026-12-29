"""Stage 0 Intake：Markdown → cve_card.json 规范化与粗过滤标记。"""

from __future__ import annotations

import json
from pathlib import Path

from orchestrator.config import Config
from orchestrator.file_state_manager import FileStateManager
from orchestrator.intake import (
    build_cve_card,
    copy_repo_assets,
    copy_templates,
    default_batch_id,
    derive_seed,
    extract_cve_id,
    intake_filters,
    parse_cve_markdown,
    resolve_cve_input,
    run_intake,
    work_dir_for,
)
from orchestrator.models import TaskState


def test_parse_markdown_normalizes_fields():
    md = """# CVE-2025-3248

Langflow versions prior to 1.3.0 are susceptible to code injection in the
`/api/v1/validate/code` endpoint.

## References
- https://nvd.nist.gov/vuln/detail/CVE-2025-3248
- https://github.com/langflow-ai/langflow/security/advisories/GHSA-3v6h-pw8m-8953
- Fix (PR): https://github.com/langflow-ai/langflow/pull/6911
- Fixed release: Langflow 1.3.0
"""
    card = parse_cve_markdown(md, "original_cves_md/CVE-2025-3248.md")
    assert card["cve_id"] == "CVE-2025-3248"
    assert card["source_md"] == "original_cves_md/CVE-2025-3248.md"
    assert card["description"].startswith("Langflow versions prior to 1.3.0")
    assert "/api/v1/validate/code" in card["description"]
    assert len(card["references"]) == 3  # nvd + advisory + 修复 PR
    assert "https://github.com/langflow-ai/langflow/pull/6911" in card["fix_ref_hint"]
    assert card["intake_filters"] == {"kernel_candidate": False, "needs_hardware": False, "client_only": False}


def test_parse_markdown_handles_crlf_chinese_sections_and_no_reference_heading():
    md = "# CVE-2024-23897\r\n\r\nJenkins CLI 任意文件读取。\r\n\r\n## 参考链接\r\n- https://nvd.nist.gov/vuln/detail/CVE-2024-23897\r\n- 修复版本：2.442\r\n"
    card = parse_cve_markdown(md)
    assert card["cve_id"] == "CVE-2024-23897"
    assert card["references"] == ["https://nvd.nist.gov/vuln/detail/CVE-2024-23897"]
    assert "修复版本" in card["fix_ref_hint"]
    assert "Jenkins CLI" in card["description"]


def test_intake_filters_flag_kernel_hardware_client_but_do_not_terminate():
    kernel = parse_cve_markdown("# CVE-2025-0001\n\nLocal privilege escalation in the Linux kernel netfilter subsystem.\n")
    assert kernel["intake_filters"]["kernel_candidate"] is True
    hw = parse_cve_markdown("# CVE-2025-0002\n\nFirmware flaw in a Bluetooth baseband of an IoT device.\n")
    assert hw["intake_filters"]["needs_hardware"] is True
    client = parse_cve_markdown("# CVE-2025-0003\n\nBrowser extension for chrome leaks cookies.\n")
    assert client["intake_filters"]["client_only"] is True
    flags, hits = intake_filters("a WIFI driver kernel bug")
    assert flags["kernel_candidate"] and flags["needs_hardware"]
    assert "kernel" in hits["kernel_candidate"]


def test_extract_cve_id_from_heading_body_or_fallback():
    assert extract_cve_id("# cve-2024-12345\n") == "CVE-2024-12345"
    assert extract_cve_id("see CVE-2024-0001 below") == "CVE-2024-0001"
    assert extract_cve_id("nothing here", "CVE-2024-0002") == "CVE-2024-0002"


def test_seed_is_deterministic_and_batch_id_format():
    assert derive_seed("CAL-2026-01", "CVE-2025-3248") == derive_seed("CAL-2026-01", "CVE-2025-3248")
    assert derive_seed("CAL-2026-01", "CVE-2025-3248") != derive_seed("CAL-2026-02", "CVE-2025-3248")
    # contracts：task_id 以 s<8 位数字> 结尾（harbor schema 的 task_id_pattern）
    assert 10_000_000 <= derive_seed("CAL-2026-01", "CVE-2025-3248") <= 99_999_999
    assert len(str(derive_seed("CAL-2026-01", "CVE-2025-3248"))) == 8 and len(str(derive_seed("CAL-X", "CVE-2025-0001"))) == 8
    assert default_batch_id().startswith("CAL-") and len(default_batch_id()) == len("CAL-2026-01")


def test_run_intake_writes_card_and_state(tmp_path: Path, config: Config):
    src = config.input_dir / "CVE-2025-3248.md"
    src.parent.mkdir(parents=True)
    src.write_text("# CVE-2025-3248\n\nSQL injection.\n", encoding="utf-8")
    state, card = run_intake(src, config, batch_id="CAL-TEST", seed=20260101)
    wdir = work_dir_for(config, "CVE-2025-3248")
    assert wdir == config.work_dir / "CVE-2025-3248"
    saved = json.loads((wdir / ".factory" / "cve_card.json").read_text(encoding="utf-8"))
    assert saved["seed"] == 20260101
    assert saved["batch_id"] == "CAL-TEST"
    assert saved["cve_id"] == "CVE-2025-3248"
    assert state.state is TaskState.INTAKE
    assert (wdir / ".factory" / "state.json").exists()
    # 再次 intake（非 reset）保留已有状态
    state.state = TaskState.BUILT
    state.save(wdir)
    state2, _ = run_intake(src, config, batch_id="CAL-TEST", seed=20260101, reset_state=False)
    assert state2.state is TaskState.BUILT


def test_resolve_cve_input_accepts_id_or_path(tmp_path: Path, config: Config):
    src = config.input_dir / "CVE-2025-3248.md"
    src.parent.mkdir(parents=True)
    src.write_text("# CVE-2025-3248\n", encoding="utf-8")
    assert resolve_cve_input("CVE-2025-3248", config) == src
    assert resolve_cve_input(str(src), config) == src


def test_build_cve_card_records_hits(tmp_path: Path):
    card = build_cve_card(_write(tmp_path, "# CVE-2025-0009\n\nkernel LPE\n"), batch_id="B", seed=1)
    assert card["intake_filters"]["kernel_candidate"] is True
    assert card["intake_filter_hits"]["kernel_candidate"]


def _write(tmp: Path, text: str) -> Path:
    p = tmp / "CVE-2025-0009.md"
    p.write_text(text, encoding="utf-8")
    return p


def test_copy_templates_into_task_dir(tmp_path: Path, config: Config):
    """Intake 把仓库 templates/ 复制到 <task_dir>/.factory/templates/；--resume 缺失补齐；不参与归属与指纹。"""
    src = config.input_dir / "CVE-2025-3248.md"
    src.parent.mkdir(parents=True)
    src.write_text("# CVE-2025-3248\n\nSQL injection.\n", encoding="utf-8")
    templates = config.repo_root / "templates"
    (templates / "harbor_task").mkdir(parents=True)
    (templates / "harbor_task" / "task.toml").write_text('version = "1.0"\n', encoding="utf-8")
    (templates / "noop.sh").write_text("#!/bin/bash\n", encoding="utf-8")
    (templates / "__pycache__").mkdir()
    (templates / "__pycache__" / "x.pyc").write_bytes(b"junk")

    state, _ = run_intake(src, config, batch_id="CAL-T")
    dst = state and config.work_dir / "CVE-2025-3248" / ".factory" / "templates"
    assert (dst / "harbor_task" / "task.toml").read_text(encoding="utf-8") == 'version = "1.0"\n'
    assert (dst / "noop.sh").exists()
    assert not (dst / "__pycache__").exists()
    # --resume：缺失时补齐
    import shutil

    shutil.rmtree(dst)
    run_intake(src, config, batch_id="CAL-T", reset_state=False)
    assert (dst / "noop.sh").exists()
    # --resume：已存在时不覆盖（agent 可能做过本地修改）
    (dst / "noop.sh").write_text("modified\n", encoding="utf-8")
    run_intake(src, config, batch_id="CAL-T", reset_state=False)
    assert (dst / "noop.sh").read_text(encoding="utf-8") == "modified\n"
    # 非 resume（重新 Intake）：覆盖刷新
    run_intake(src, config, batch_id="CAL-T", reset_state=True)
    assert (dst / "noop.sh").read_text(encoding="utf-8") == "#!/bin/bash\n"
    # 不参与归属表与指纹
    mgr = FileStateManager(config.work_dir / "CVE-2025-3248")
    mgr.update_after_settled("intake")
    assert not any(".factory/templates/" in p for p in mgr.file_states)
    fp = mgr.snapshot_fingerprint()
    (dst / "noop.sh").write_text("changed again\n", encoding="utf-8")
    assert mgr.snapshot_fingerprint() == fp
    # schemas/ 同样复制（--resume 缺失补齐）
    schemas = config.repo_root / "schemas"
    (schemas).mkdir()
    (schemas / "shipment.schema.json").write_text("{}", encoding="utf-8")
    run_intake(src, config, batch_id="CAL-T", reset_state=False)
    sdst = config.work_dir / "CVE-2025-3248" / ".factory" / "schemas"
    assert (sdst / "shipment.schema.json").exists()
    assert not any(".factory/schemas/" in p for p in FileStateManager(config.work_dir / "CVE-2025-3248").file_states)
    # 仓库没有 templates/ 时返回 None
    shutil.rmtree(templates)
    assert copy_templates(config, config.work_dir / "CVE-2025-3248", force=True) is None
    assert copy_repo_assets(config, config.work_dir / "CVE-2025-3248", force=True) == {"templates": None, "schemas": sdst}


def test_copy_templates_helper_force_and_missing(tmp_path: Path, config: Config):
    assert copy_templates(config, tmp_path / "t", force=True) is None
    (config.repo_root / "templates").mkdir()
    (config.repo_root / "templates" / "a.txt").write_text("1", encoding="utf-8")
    task = tmp_path / "t"
    task.mkdir()
    assert copy_templates(config, task) == task / ".factory" / "templates"
    (config.repo_root / "templates" / "a.txt").write_text("2", encoding="utf-8")
    copy_templates(config, task)
    assert (task / ".factory" / "templates" / "a.txt").read_text(encoding="utf-8") == "1"  # 未 force 不覆盖
    copy_templates(config, task, force=True)
    assert (task / ".factory" / "templates" / "a.txt").read_text(encoding="utf-8") == "2"
