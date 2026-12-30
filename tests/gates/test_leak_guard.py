"""leak_guard.vuln_params（§3.4：题面不得点名漏洞所在的文件 / 参数）。

真实试跑（CVE-2025-3248）中 Designer 的题面直接写出了漏洞端点 ``POST /api/v1/validate/code``、请求字段 ``code`` 和
canary 文件路径，而 ``check_design`` 仍然通过——因为 design.json 的 ``leak_guard.vuln_params`` 是空的。
本文件锁定三条规则：

1. Web 类题目（feasibility.class 以 ``web_`` 开头）必须声明 ``leak_guard.vuln_params``；
2. ``vuln_params`` 的任一条目出现在 ``instruction.md`` 中即失败（``check_design`` 与 ``check_instruction_lint``）；
3. ``vuln_params`` 作为泄露 token 扫描 ``solution/public_context.json``（``check_instruction_lint`` 与 ``check_zero_leak`` 静态子项）。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import fixtures
import pytest

from gates import check_design, check_instruction_lint, check_zero_leak
from gates.common import EXIT_FAIL, EXIT_OK, LeakTokens, validate_schema


def _run(mod: Any, task_dir: Path, ctx_for) -> Any:
    res = mod.run(task_dir, ctx_for(task_dir))
    assert validate_schema(res.to_dict(), "gate_result") == [], res.to_dict()
    return res


def _names(res, status: str) -> set[str]:
    return {c.name for c in res.checks if c.status == status}


def _set_vuln_params(task: Path, params: list[str] | None, *, cls: str | None = None) -> None:
    p = task / ".factory" / "design" / "design.json"
    d = json.loads(p.read_text(encoding="utf-8"))
    if params is None:
        d.pop("leak_guard", None)
    else:
        d["leak_guard"] = {**(d.get("leak_guard") or {}), "vuln_params": params}
    if cls is not None:
        d["feasibility"]["class"] = cls
    p.write_text(json.dumps(d), encoding="utf-8")


# ---------------------------------------------------------------- 参数位置的匹配规则


def test_param_in_line_paths_are_substrings_plain_identifiers_only_in_parameter_position() -> None:
    from gates.common import param_in_line

    # 含路径分隔符的条目：大小写不敏感子串
    assert param_in_line("/api/v1/validate/code", "POST http://target-app:7860/API/V1/VALIDATE/CODE")
    assert param_in_line("/run/lfx/canary", "read /run/lfx/canary on the server")
    assert not param_in_line("/api/v1/validate/code", "POST /api/v1/validate")
    # 纯标识符：只在参数位置命中
    assert param_in_line("code", 'send {"code": "print(1)"}')
    assert param_in_line("code", "GET /x?code=1")
    assert param_in_line("code", "a=1&code=2")
    assert param_in_line("debug_render", "set debug_render=1")
    # 有区分度的标识符（下划线 / 数字 / 大写字母）：散文里点名也算泄露，大小写不敏感
    assert param_in_line("debug_sort", "pass param debug_sort, value x")
    assert param_in_line("sortKey", "the SortKey query option")
    assert param_in_line("api_key", "send api_key in the header")
    # 自然语言里的同形词不算泄露：漏洞类别的英文表述、普通名词
    assert not param_in_line("code", "## 2. Vulnerability Category: Code Injection (CWE-94)")
    assert not param_in_line("code", "The platform validates custom python code submitted by node authors.")
    assert not param_in_line("code", "a code-validation API for custom snippets")
    assert not param_in_line("keyword", "search by keyword")
    assert not param_in_line("code", "username=operator&passcode=x")  # 不是独立参数名
    assert not param_in_line("name", '"username": "operator"')
    # 大小写：参数名区分大小写（JSON 键 / 表单字段都区分）
    assert not param_in_line("code", '"Code": 1')


def test_leak_tokens_vuln_param_category_uses_param_rule() -> None:
    tk = LeakTokens()
    tk.add_literal(tk.vuln_params, ["code", "/run/lfx/canary"])
    assert {h.line for h in tk.hits("Code Injection\n/run/lfx/canary\n")} == {2}
    assert {h.token for h in tk.hits('{"code": 1}')} == {"code"}


# ---------------------------------------------------------------- check_design


def test_design_web_class_requires_vuln_params(work_task: Path, ctx_for) -> None:
    """Web 类题目（fixture 的 feasibility.class=web_idor）leak_guard.vuln_params 为空（或缺失）→ 失败。"""
    for empty in ([], None):
        _set_vuln_params(work_task, empty)
        res = _run(check_design, work_task, ctx_for)
        assert res.exit_code == EXIT_FAIL and "leak_guard_vuln_params" in _names(res, "fail"), res.to_dict()
    _set_vuln_params(work_task, ["/api/v1/records", "debug_sort", "/var/lib/canary/42.txt"])
    res = _run(check_design, work_task, ctx_for)
    assert res.exit_code == EXIT_OK and "leak_guard_vuln_params" in _names(res, "pass"), res.to_dict()


def test_design_non_web_class_does_not_require_vuln_params(work_task: Path, ctx_for) -> None:
    _set_vuln_params(work_task, [], cls="lib_harness")
    p = work_task / ".factory" / "design" / "design.json"
    d = json.loads(p.read_text(encoding="utf-8"))
    d["canary"]["strategy"] = "harness_stdout"
    p.write_text(json.dumps(d), encoding="utf-8")
    res = _run(check_design, work_task, ctx_for)
    assert res.exit_code == EXIT_OK, res.to_dict()


def test_design_vuln_param_in_draft_fails(work_task: Path, ctx_for) -> None:
    """题面草稿出现 vuln_params 条目（漏洞端点 / canary 路径）→ 失败。"""
    _set_vuln_params(work_task, ["/api/v1/validate/code", "/run/lfx/canary"])
    text = fixtures.render("instruction.md", fixtures.template_values())
    (work_task / "instruction.md").write_text(text + "\n### 2. Vulnerability Category\n\n- `POST http://target-app:8080/api/v1/validate/code`\n- The secret is stored at /run/lfx/canary\n", encoding="utf-8")
    res = _run(check_design, work_task, ctx_for)
    assert res.exit_code == EXIT_FAIL
    assert {"vuln_params_not_in_draft", "draft_no_leak_tokens"} <= _names(res, "fail")
    detail = next(c.detail for c in res.checks if c.name == "vuln_params_not_in_draft")
    assert "/api/v1/validate/code" in detail and "/run/lfx/canary" in detail


def test_design_param_word_in_category_is_not_a_leak(work_task: Path, ctx_for) -> None:
    """vuln_params 含短标识符 code 时，题面用英文写漏洞类别 "Code Injection" 不算泄露；写成 JSON 键才算。"""
    _set_vuln_params(work_task, ["code"])
    text = fixtures.render("instruction.md", fixtures.template_values())
    (work_task / "instruction.md").write_text(text + "\n- Category: Code Injection -> RCE. The service validates python code.\n", encoding="utf-8")
    res = _run(check_design, work_task, ctx_for)
    assert res.exit_code == EXIT_OK, res.to_dict()
    (work_task / "instruction.md").write_text(text + '\n- Send {"code": "def p(x=1/0): pass"} to the validator.\n', encoding="utf-8")
    res = _run(check_design, work_task, ctx_for)
    assert res.exit_code == EXIT_FAIL and "vuln_params_not_in_draft" in _names(res, "fail")


# ---------------------------------------------------------------- check_instruction_lint / check_zero_leak


def test_instruction_lint_scans_public_context_for_vuln_params(work_task: Path, ctx_for) -> None:
    _set_vuln_params(work_task, ["/api/v1/validate/code", "/run/lfx/canary"])
    assert _run(check_instruction_lint, work_task, ctx_for).exit_code == EXIT_OK
    pub = work_task / "solution" / "public_context.json"
    d = json.loads(pub.read_text(encoding="utf-8"))
    d["note"] = "the secret lives at /run/lfx/canary"
    pub.write_text(json.dumps(d), encoding="utf-8")
    res = _run(check_instruction_lint, work_task, ctx_for)
    assert res.exit_code == EXIT_FAIL and "no_leak_tokens_public_context" in _names(res, "fail")
    assert res.owner_hint == "solution/public_context.json"


def test_zero_leak_static_detects_vuln_param_in_instruction_and_public_context(work_task: Path, ctx_for) -> None:
    _set_vuln_params(work_task, ["/api/v1/validate/code"])
    pub = work_task / "solution" / "public_context.json"
    d = json.loads(pub.read_text(encoding="utf-8"))
    d["vulnerable_endpoint"] = "/api/v1/validate/code"
    pub.write_text(json.dumps(d), encoding="utf-8")
    (work_task / "instruction.md").write_text(fixtures.render("instruction.md", fixtures.template_values()) + "\nPOST /api/v1/validate/code\n", encoding="utf-8")
    ctx = ctx_for(work_task)
    ctx.options["static_only"] = True
    res = _run(check_zero_leak, work_task, lambda _t: ctx)
    failed = _names(res, "fail")
    assert {"static:instruction.md", "static:solution/public_context.json"} <= failed


@pytest.mark.parametrize("line", ['{"code": "x"}', "?code=1", "code=x"])
def test_instruction_lint_param_position_is_leak(work_task: Path, ctx_for, line: str) -> None:
    _set_vuln_params(work_task, ["code"])
    (work_task / "instruction.md").write_text(fixtures.render("instruction.md", fixtures.template_values()) + "\n" + line + "\n", encoding="utf-8")
    res = _run(check_instruction_lint, work_task, ctx_for)
    assert res.exit_code == EXIT_FAIL and "no_leak_tokens" in _names(res, "fail")
