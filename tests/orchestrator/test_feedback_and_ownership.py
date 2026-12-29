"""res.xml 解析（CDATA / 两种格式）、ownership.json 归属、pause 路由与反馈深度。"""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from orchestrator.feedback_processor import (
    RESULT_STATUS_CONTINUE,
    RESULT_STATUS_ERROR,
    RESULT_STATUS_PAUSE,
    FeedbackProcessor,
    FeedbackTracker,
)
from orchestrator.file_state_manager import FileStateManager, hash_file, iter_tracked_files
from orchestrator.models import AgentType


def test_parse_section7_format_with_cdata(tmp_path: Path):
    xml = """<?xml version="1.0"?>
<result>
  <status>pause</status>
  <message><![CDATA[需要 Builder 修正 <compose> & "quotes"]]></message>
  <target_file>environment/docker-compose.yaml</target_file>
  <reason><![CDATA[缺少 fixed profile；见 `docker compose --profile fixed up`]]></reason>
</result>"""
    p = FeedbackProcessor(tmp_path)
    r = p.parse_result_text("validator", xml)
    assert r.status == RESULT_STATUS_PAUSE
    assert r.target_file == "environment/docker-compose.yaml"
    assert "缺少 fixed profile" in r.reason
    assert "<compose> & \"quotes\"" in r.message
    assert r.primary_issue.name == "environment/docker-compose.yaml"


def test_parse_upstream_feedback_format_and_success_alias(tmp_path: Path):
    xml = """<result>
  <status>pause</status>
  <feedback>
    <file><name>Dockerfile</name><reason><![CDATA[alpine lacks gcc
for cryptography]]></reason></file>
    <file><name>docker-compose.yaml</name><reason>no healthcheck</reason></file>
  </feedback>
</result>"""
    p = FeedbackProcessor(tmp_path)
    r = p.parse_result_text("validator", xml)
    assert r.status == RESULT_STATUS_PAUSE
    assert [i.name for i in r.issues] == ["Dockerfile", "docker-compose.yaml"]
    assert "\n" in r.issues[0].reason  # CDATA 换行保留
    ok = p.parse_result_text("builder", "<result><status>success</status><message>done</message></result>")
    assert ok.status == RESULT_STATUS_CONTINUE


@pytest.mark.parametrize(
    "xml, issue",
    [
        ("<result><status>weird</status></result>", "invalid_status"),
        ("<result><status>pause</status><message>no target</message></result>", "invalid_xml_structure"),
        ("<foo><status>continue</status></foo>", "invalid_xml_structure"),
        ("<result><status>continue", "xml_parse_error"),
    ],
)
def test_parse_invalid_results_become_error(tmp_path: Path, xml: str, issue: str):
    r = FeedbackProcessor(tmp_path).parse_result_text("builder", xml)
    assert r.status == RESULT_STATUS_ERROR
    assert r.issues[0].name == issue


def test_missing_result_file_is_error(tmp_path: Path):
    r = FeedbackProcessor(tmp_path).parse_agent_result_xml(AgentType.BUILDER)
    assert r.status == RESULT_STATUS_ERROR
    assert r.issues[0].name == "missing_result_file"
    assert FeedbackProcessor(tmp_path).validate_xml_schema("builder")[0] is False


# ---------------------------------------------------------------- ownership
def _touch(root: Path, rel: str, text: str = "x") -> Path:
    """写文件（统一 LF）。与 OS / 文件系统时间戳精度无关：改写后显式把 mtime 拨快 1 秒，
    避免"同尺寸内容 + 同一时间戳刻度"被 hash_file 的 (path, size, mtime) 缓存误判为未修改。"""
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    existed = p.exists()
    p.write_text(text, encoding="utf-8", newline="\n")
    if existed:
        st = p.stat()
        os.utime(p, ns=(st.st_atime_ns, max(st.st_mtime_ns, int(time.time() * 1e9)) + 1_000_000_000))
    return p


def test_ownership_tracks_creator_and_modifier(tmp_path: Path):
    _touch(tmp_path, "environment/docker-compose.yaml", "v1")
    _touch(tmp_path, ".factory/agents/builder/transcript.jsonl")
    _touch(tmp_path, ".factory/research/task-deps/src/a.py")
    _touch(tmp_path, "tests/__pycache__/x.pyc")
    mgr = FileStateManager(tmp_path)
    changed = mgr.update_after_settled(AgentType.BUILDER)
    assert changed == ["environment/docker-compose.yaml"]
    assert mgr.find_owner("environment/docker-compose.yaml") is AgentType.BUILDER
    assert mgr.find_owner("docker-compose.yaml") is AgentType.BUILDER
    assert mgr.find_owner("environment/") is AgentType.BUILDER
    # Validator 修改了 compose：创建者不变，最后修改者更新
    _touch(tmp_path, "environment/docker-compose.yaml", "v2")
    changed = mgr.update_after_settled(AgentType.VALIDATOR)
    assert changed == ["environment/docker-compose.yaml"]
    st = mgr.find_state("environment/docker-compose.yaml")
    assert st.source_agent == "builder" and st.last_edit_agent == "validator"
    # Generator 新增 tests/
    _touch(tmp_path, "tests/check.py")
    mgr.update_after_settled(AgentType.GENERATOR)
    assert mgr.find_owner("tests/") is AgentType.GENERATOR
    assert mgr.find_owner("tests/check.py") is AgentType.GENERATOR
    # 排除项不跟踪；删除的文件移出
    assert not any("task-deps" in p or ".factory/agents" in p or "__pycache__" in p for p in mgr.file_states)
    (tmp_path / "tests" / "check.py").unlink()
    mgr.update_after_settled(AgentType.VALIDATOR)
    assert "tests/check.py" not in mgr.file_states
    saved = (tmp_path / ".factory" / "ownership.json").read_text(encoding="utf-8")
    assert '"source_agent": "builder"' in saved
    # 重新加载
    reloaded = FileStateManager.load(tmp_path)
    assert reloaded.find_owner("environment/docker-compose.yaml") is AgentType.BUILDER


def test_fingerprint_changes_only_when_tracked_content_changes(tmp_path: Path):
    _touch(tmp_path, "instruction.md", "a")
    mgr = FileStateManager(tmp_path)
    fp1 = mgr.snapshot_fingerprint()
    _touch(tmp_path, ".factory/gates/check_design.1.json", "gate output")
    assert mgr.snapshot_fingerprint() == fp1  # 门禁结果不参与指纹
    _touch(tmp_path, ".factory/agents/judger/plan.json", "{}")
    fp2 = mgr.snapshot_fingerprint()
    assert fp2 != fp1  # Judger 评审记录参与指纹（check_instruction_solvable 的输入）
    _touch(tmp_path, "instruction.md", "b")
    assert mgr.snapshot_fingerprint() != fp2
    assert hash_file(tmp_path / "instruction.md")


def test_iter_tracked_files_skips_excluded_dirs(tmp_path: Path):
    _touch(tmp_path, "a.txt")
    _touch(tmp_path, "__pycache__/a.pyc")
    _touch(tmp_path, ".factory/state.json")
    _touch(tmp_path, ".factory/design/design.json")
    names = sorted(p.relative_to(tmp_path).as_posix() for p in iter_tracked_files(tmp_path))
    assert names == [".factory/design/design.json", "a.txt"]


# ---------------------------------------------------------------- routing
def test_route_pause_to_creator_self_fix_and_depth(tmp_path: Path):
    _touch(tmp_path, "environment/docker-compose.yaml")
    _touch(tmp_path, "tests/check.py")
    mgr = FileStateManager(tmp_path)
    mgr.update_after_settled(AgentType.BUILDER)
    mgr.update_after_settled(AgentType.GENERATOR)
    p = FeedbackProcessor(tmp_path)

    r = p.parse_result_text("validator", "<result><status>pause</status><target_file>environment/docker-compose.yaml</target_file><reason><![CDATA[needs fixed profile]]></reason></result>")
    action = p.route_pause(r, AgentType.VALIDATOR, mgr)
    assert action.kind == "send_to_creator" and action.to_agent == "builder"
    assert "FEEDBACK from VALIDATOR" in action.message and "needs fixed profile" in action.message

    r2 = p.parse_result_text("builder", "<result><status>pause</status><target_file>environment/Dockerfile</target_file><reason>x</reason></result>")
    assert p.route_pause(r2, AgentType.BUILDER, mgr).kind == "self_fix"

    # ownership 查不到 → 静态规则兜底（instruction.md → designer）
    r3 = p.parse_result_text("judger", "<result><status>pause</status><target_file>instruction.md</target_file><reason>no entry</reason></result>")
    assert p.route_pause(r3, AgentType.JUDGER, mgr).to_agent == "designer"

    # 深度超限
    deep = p.route_pause(r, AgentType.VALIDATOR, mgr, depth=3, max_depth=3)
    assert deep.kind == "depth_exceeded"

    invalid = p.route_pause(p.parse_result_text("v", "<result><status>continue</status></result>"), AgentType.VALIDATOR, mgr)
    assert invalid.kind == "invalid"


def test_feedback_tracker_counts_and_resets():
    t = FeedbackTracker(max_depth=3)
    a = p_action("validator", "builder", "environment/docker-compose.yaml")
    assert t.record(a) == 1 and not t.exceeded()
    t.record(a)
    t.record(a)
    assert t.exceeded()
    assert t.counts == {"validator->builder:environment/docker-compose.yaml": 3}
    t2 = FeedbackTracker.from_dict(t.to_dict(), 3)
    assert t2.depth == 3 and t2.exceeded()
    t.reset()
    assert t.depth == 0


def p_action(f: str, to: str, target: str):
    from orchestrator.feedback_processor import RouteAction

    return RouteAction(kind="send_to_creator", from_agent=f, to_agent=to, target_file=target)


def test_format_messages():
    msg = FeedbackProcessor.format_gate_feedback("check_design", "- schema: missing canary", Path("/r.json"))
    assert msg.startswith("GATE FAILED: check_design") and "r.json" in msg
    resume = FeedbackProcessor.format_resume_message("builder", "environment/docker-compose.yaml")
    assert "builder" in resume.lower() and "environment/docker-compose.yaml" in resume
