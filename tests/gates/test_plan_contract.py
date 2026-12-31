"""Judger ``<plan>`` 的结构契约（修法 A，``gates/plan_contract.py``）。

runner / FakeWorker / 门禁三处共用同一套规则；这里覆盖合规与各类不合规，以及"逐字逐大小写引用"校验。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from gates import check_instruction_solvable
from gates.common import EXIT_FAIL
from gates.plan_contract import PlanIssue, apply_validation, validate_plan, validate_plan_steps

INSTRUCTION = "# Task: Lantern Works Delivery Hub\n\nThe portal is **Lantern Works Delivery Hub**; pages do not print that name.\n登录成功后 302 跳转到 `/dashboard`。`Operations notes` 文字。\n"
PUBLIC = '{"login_endpoint": "/login", "username": "lead_04", "password": "pw"}'
TEXTS = (INSTRUCTION, PUBLIC)


def _step(**kw):
    base = {"method": "GET", "url": "/", "headers": {}, "body": None, "expect": {"status": 200, "contains": []}}
    base.update(kw)
    return base


def _three(*steps):
    steps = list(steps) + [_step()] * (3 - len(steps))
    return steps


def test_valid_plan_with_form_body_extract_status_array_and_contains_ci() -> None:
    steps = _three(
        {"method": "GET", "url": "/login", "headers": {}, "body": None, "expect": {"status": 200, "contains": ["/login"], "source": "public_context.json login_endpoint"},
         "extract": {"csrf_token": "name=\"csrf_token\"\\s+value=\"([^\"]+)\""}},
        {"method": "POST", "url": "/?controller=AuthController&action=check", "headers": {"Content-Type": "application/x-www-form-urlencoded"},
         "body": {"csrf_token": "{{csrf_token}}", "username": "lead_04", "password": "pw"}, "expect": {"status": [200, 302]}},
    )
    steps[2] = {"method": "GET", "url": "/", "headers": {}, "body": None, "expect": {"status": 200, "contains": ["Operations notes"], "source": "instruction.md L4"}}
    assert validate_plan_steps(steps, public_texts=TEXTS) == []
    steps[2]["expect"] = {"status": 200, "contains_ci": ["OPERATIONS NOTES"], "source": "instruction.md L4（大小写不作要求）"}
    assert validate_plan_steps(steps, public_texts=TEXTS) == []


@pytest.mark.parametrize("step, field, problem", [
    (_step(method="FETCH"), "method", "FETCH"),
    (_step(method="G E T"), "method", "GET"),
    (_step(url="dashboard"), "url", "/"),
    (_step(url=""), "url", "非空"),
    (_step(headers={"X-A": 1}), "headers", "字符串"),
    (_step(body=42), "body", "null / 字符串"),
    (_step(extract={"csrf_token": "("}), "extract", "正则非法"),
    (_step(extract={"bad name": "x"}), "extract", "名字"),
    (_step(extract={"a": ""}), "extract", "非空字符串"),
    (_step(expect={"status": "200"}), "expect.status", "整数"),
    (_step(expect={"status": []}), "expect.status", "非空整数数组"),
    (_step(expect={"status": [200, "302"]}), "expect.status", "整数数组"),
    (_step(expect={"status": True}), "expect.status", "整数"),
    (_step(expect={"contains": "ok"}), "expect.contains", "数组"),
    (_step(expect={"contains": [""]}), "expect.contains", "非空字符串"),
    (_step(expect={"contains": ["Lantern Works Delivery Hub"]}), "expect.contains", "expect.source"),
    (_step(expect={"contains": ["Lantern Works Delivery Hub"], "source": "  "}), "expect.contains", "expect.source"),
    (_step(expect={"contains": ["Operations Notes"], "source": "instruction.md"}), "expect.contains", "没有逐字逐大小写出现"),
    (_step(expect={"contains_ci": ["Operations Manual"], "source": "instruction.md"}), "expect.contains_ci", "没有逐字（不区分大小写）"),
    (_step(expect="nope"), "expect", "JSON 对象"),
])
def test_invalid_fields(step: dict, field: str, problem: str) -> None:
    issues = validate_plan_steps(_three(step), public_texts=TEXTS)
    assert issues and any(i.field == field and problem in i.problem for i in issues), issues


def test_contains_ci_verbatim_check_is_case_insensitive() -> None:
    step = _step(expect={"contains_ci": ["operations NOTES"], "source": "instruction.md L4"})
    assert validate_plan_steps(_three(step), public_texts=TEXTS) == []
    step["expect"]["contains_ci"] = ["operations manual"]
    issues = validate_plan_steps(_three(step), public_texts=TEXTS)
    assert any("没有逐字（不区分大小写）" in i.problem for i in issues)


def test_angle_placeholders_rejected_and_double_brace_needs_earlier_extract() -> None:
    """Kanboard 式 ``<从第1步登录页隐藏域提取>`` 一律拒绝；``{{csrf_token}}`` 必须由更早步骤的 extract 声明。"""
    post = {"method": "POST", "url": "/login", "headers": {"Content-Type": "application/x-www-form-urlencoded"},
            "body": {"csrf_token": "<从第1步登录页隐藏域提取>", "username": "lead_04"}, "expect": {"status": 302}}
    issues = validate_plan_steps(_three(_step(), post))
    assert any(i.step == 2 and "<...>" in i.problem for i in issues)
    post["body"]["csrf_token"] = "{{csrf_token}}"
    issues = validate_plan_steps(_three(_step(), post))
    assert any(i.step == 2 and "{{csrf_token}}" in i.problem and "extract" in i.problem for i in issues)
    first = _step(extract={"csrf_token": "token=([a-z0-9]+)"})
    assert validate_plan_steps(_three(first, post)) == []
    # extract 在后面声明不算（必须是更早步骤）
    assert validate_plan_steps(_three(post, first))
    # expect 里的占位符也不是可观察字符串
    issues = validate_plan_steps(_three(_step(expect={"contains": ["{{csrf_token}}"], "source": "x"})))
    assert any("占位符" in i.problem for i in issues)


def test_step_count_and_document_level_rules() -> None:
    assert any("需要 3 步，实际 2 步" in str(i) for i in validate_plan_steps([_step(), _step()]))
    assert validate_plan_steps("nope") == [PlanIssue(0, "steps", "steps 必须是数组")]
    assert validate_plan({"steps": [_step(), _step(), "x"]})[0].step == 3
    assert validate_plan({"nope": 1}) == [PlanIssue(0, "steps", "缺少 steps 数组")]
    assert validate_plan([_step()]) == [PlanIssue(0, "plan", "必须是 JSON 对象")]
    doc = {"steps": [_step(), _step(expect={"contains": ["nope"], "source": "x"})]}
    out = apply_validation(doc, validate_plan(doc, public_texts=TEXTS))
    assert out["steps"] == [] and out["_error"] and len(out["_errors"]) == 2 and out["steps"] is not doc["steps"]
    assert apply_validation({"steps": [_step()] * 3}, []) == {"steps": [_step()] * 3}


# ---------------------------------------------------------------- 门禁侧（plan_valid）


def _write_plan(task: Path, doc) -> None:
    (task / ".factory" / "agents" / "judger" / "plan.json").write_text(json.dumps(doc, ensure_ascii=False), encoding="utf-8")


def test_gate_rejects_plan_without_source_and_routes_to_judger(work_task: Path, ctx_for) -> None:
    steps = json.loads((work_task / ".factory" / "agents" / "judger" / "plan.json").read_text(encoding="utf-8"))["steps"]
    steps[2]["expect"].pop("source")
    _write_plan(work_task, {"steps": steps})
    ctx = ctx_for(work_task)
    ctx.options["static_only"] = True
    res = check_instruction_solvable.run(work_task, ctx)
    assert res.exit_code == EXIT_FAIL and res.owner_hint == ".factory/agents/judger/plan.json"
    st = next(c for c in res.checks if c.name == "plan_valid")
    assert st.status == "fail" and st.owner == "judger" and "expect.source" in st.detail


def test_gate_rejects_contains_not_quoted_verbatim(work_task: Path, ctx_for) -> None:
    """Vite 式针脚错：题面写 ``Operations notes``，计划断言 ``Operations Notes`` → 落盘即拦，不用等动态执行。"""
    steps = json.loads((work_task / ".factory" / "agents" / "judger" / "plan.json").read_text(encoding="utf-8"))["steps"]
    steps[2]["expect"] = {"status": 200, "contains": ["Quill  Ledger"], "source": "instruction.md"}
    _write_plan(work_task, {"steps": steps})
    ctx = ctx_for(work_task)
    ctx.options["static_only"] = True
    res = check_instruction_solvable.run(work_task, ctx)
    st = next(c for c in res.checks if c.name == "plan_valid")
    assert st.status == "fail" and "没有逐字逐大小写出现" in st.detail


def test_gate_accepts_fixture_plan(work_task: Path, ctx_for) -> None:
    ctx = ctx_for(work_task)
    ctx.options["static_only"] = True
    res = check_instruction_solvable.run(work_task, ctx)
    st = next(c for c in res.checks if c.name == "plan_valid")
    assert st.status == "pass" and "符合 <plan> 契约" in st.detail and res.exit_code == 2  # 静态模式：动态子项 unknown
