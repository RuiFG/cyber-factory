"""Stage 0 Intake：Markdown → cve_card.json 规范化与粗过滤标记。"""

from __future__ import annotations

import json
from pathlib import Path

from orchestrator.config import Config
from orchestrator.intake import (
    build_cve_card,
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
    assert 0 <= derive_seed("CAL-2026-01", "CVE-2025-3248") < 10_000_000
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
