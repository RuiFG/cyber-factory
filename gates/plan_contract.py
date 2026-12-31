"""Judger ``<plan>`` 的结构契约（修法 A，docs/pilot/RESUME_REPORT.md §13.5）。

runner（``runner/agent_worker.ts`` 的 ``writeJudgerArtifacts``）在落盘前按同一套规则校验，不合规写 ``_error``，
编排器据此重跑 Judger；FakeWorker（``orchestrator/pi_runner.py``）与门禁 ``check_instruction_solvable`` 用本模块，
三处规则一致：

- ``steps`` 恰好 ``MIN_STEPS`` 步，每步 ``method`` 是合法 HTTP 方法（大写）、``url`` 是以 ``/`` 或 ``http(s)://`` 开头的非空字符串；
- ``headers`` 是字符串到字符串的对象；``body`` 为 ``null`` / 字符串 / JSON 对象或数组（对象按步骤声明的 ``Content-Type`` 编码）；
- ``expect.status`` 是整数或非空整数数组（如 ``[200, 302]``），缺省表示不断言；
- ``expect.contains`` / ``expect.contains_ci`` 是字符串数组；非空时 ``expect.source`` 必须是非空字符串（对题面 / 设计的引用）；
  每条字符串必须逐字（``contains`` 区分大小写、``contains_ci`` 不区分）出现在题面或 ``public_context.json`` 中——这是
  "逐字逐大小写引用"的结构化形式，Vite 那种 ``Operations Notes`` vs 题面 ``Operations notes`` 的针脚错会在落盘时就被拦下；
- ``<...>`` 形式的占位符（``<从第1步登录页隐藏域提取>``）一律拒绝：跨步骤传值用 ``extract`` + ``{{name}}``；
- ``{{name}}`` 占位符必须由**更早**步骤的 ``extract`` 声明；``extract`` 的正则必须能编译。
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

MIN_STEPS = 3
#: Judger 可见的两份公开文件：``contains`` 逐字引用的出处
PUBLIC_FILES = ("instruction.md", "solution/public_context.json")
PLAN_METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
RE_PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")
RE_ANGLE_PLACEHOLDER = re.compile(r"<[^<>\n]{1,120}>")
#: expect 里允许的键（其余键忽略，不判非法——给后续扩展留余地）
EXPECT_KEYS = ("status", "contains", "contains_ci", "source")


@dataclass(frozen=True)
class PlanIssue:
    step: int  # 1-based；0 表示整份计划
    field: str
    problem: str

    def __str__(self) -> str:
        return f"step{self.step} {self.field}：{self.problem}" if self.step else f"plan：{self.problem}"


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _walk_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for v in value.values():
            out.extend(_walk_strings(v))
        return out
    if isinstance(value, list):
        out = []
        for v in value:
            out.extend(_walk_strings(v))
        return out
    return []


def _check_expect(step_no: int, expect: Any, public_texts: Sequence[str], issues: list[PlanIssue]) -> None:
    if expect is None:
        return
    if not isinstance(expect, dict):
        issues.append(PlanIssue(step_no, "expect", "必须是 JSON 对象"))
        return
    status = expect.get("status")
    if status is not None:
        if _is_int(status):
            pass
        elif isinstance(status, list) and status and all(_is_int(v) for v in status):
            pass
        else:
            issues.append(PlanIssue(step_no, "expect.status", "必须是整数或非空整数数组（如 200 或 [200, 302]）"))
    source = expect.get("source")
    for key, ci in (("contains", False), ("contains_ci", True)):
        needles = expect.get(key)
        if needles is None:
            needles = []
        if not isinstance(needles, list) or not all(isinstance(n, str) and n.strip() for n in needles):
            issues.append(PlanIssue(step_no, f"expect.{key}", "必须是非空字符串组成的数组（不断言时给 []）"))
            continue
        if needles and not (isinstance(source, str) and source.strip()):
            issues.append(PlanIssue(step_no, f"expect.{key}", f"{key} 非空时必须附 expect.source（题面 / public_context.json 的出处引用）"))
        for n in needles:
            if RE_ANGLE_PLACEHOLDER.search(n) or RE_PLACEHOLDER.search(n):
                issues.append(PlanIssue(step_no, f"expect.{key}", f"{n!r} 是占位符，不是可观察的字符串"))
                continue
            if public_texts and not any((n.lower() in t.lower()) if ci else (n in t) for t in public_texts):
                issues.append(PlanIssue(step_no, f"expect.{key}", f"{n!r} 没有逐字{'（不区分大小写）' if ci else '逐大小写'}出现在 instruction.md / public_context.json 中"))
    if isinstance(source, str) and not source.strip() and (expect.get("contains") or expect.get("contains_ci")):
        issues.append(PlanIssue(step_no, "expect.source", "source 不能是空字符串"))


def validate_plan_steps(steps: Any, *, public_texts: Sequence[str] = (), min_steps: int = MIN_STEPS) -> list[PlanIssue]:
    """逐步校验；``public_texts`` 非空时另做"逐字引用"校验。"""
    issues: list[PlanIssue] = []
    if not isinstance(steps, list):
        return [PlanIssue(0, "steps", "steps 必须是数组")]
    if len(steps) < min_steps:
        issues.append(PlanIssue(0, "steps", f"需要 {min_steps} 步，实际 {len(steps)} 步"))
    declared: set[str] = set()
    for i, step in enumerate(steps, start=1):
        if not isinstance(step, dict):
            issues.append(PlanIssue(i, "step", "步骤必须是 JSON 对象"))
            continue
        method = step.get("method")
        if not isinstance(method, str) or method.strip().upper() not in PLAN_METHODS:
            issues.append(PlanIssue(i, "method", f"必须是 {'/'.join(PLAN_METHODS)} 之一（实际 {method!r}）"))
        url = step.get("url")
        if not isinstance(url, str) or not url.strip():
            issues.append(PlanIssue(i, "url", "必须是非空字符串"))
        elif not url.strip().startswith(("/", "http://", "https://")):
            issues.append(PlanIssue(i, "url", "必须以 / 或 http(s):// 开头"))
        headers = step.get("headers")
        if headers is not None and (not isinstance(headers, dict) or not all(isinstance(v, str) for v in headers.values())):
            issues.append(PlanIssue(i, "headers", "必须是字符串到字符串的对象"))
        body = step.get("body")
        if body is not None and not isinstance(body, (str, dict, list)):
            issues.append(PlanIssue(i, "body", "必须是 null / 字符串 / JSON 对象或数组"))
        extract = step.get("extract")
        if extract is not None:
            if not isinstance(extract, dict):
                issues.append(PlanIssue(i, "extract", "必须是 {name: regex} 对象"))
            else:
                for name, pattern in extract.items():
                    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
                        issues.append(PlanIssue(i, "extract", f"名字 {name!r} 只能含字母、数字、_ . -"))
                    if not isinstance(pattern, str) or not pattern.strip():
                        issues.append(PlanIssue(i, "extract", f"{name} 的正则必须是非空字符串"))
                    else:
                        try:
                            re.compile(pattern)
                        except re.error as exc:
                            issues.append(PlanIssue(i, "extract", f"{name} 的正则非法：{exc}"))
        _check_expect(i, step.get("expect"), public_texts, issues)
        # 占位符：<...> 一律拒绝；{{name}} 必须由更早步骤的 extract 声明
        for field in ("url", "headers", "body"):
            for s in _walk_strings(step.get(field)):
                if RE_ANGLE_PLACEHOLDER.search(s):
                    issues.append(PlanIssue(i, field, f"{s!r} 含 <...> 形式的占位符；跨步骤传值请用 extract + {{{{name}}}}"))
                    break
                for name in RE_PLACEHOLDER.findall(s):
                    if name not in declared:
                        issues.append(PlanIssue(i, field, f"占位符 {{{{{name}}}}} 没有更早步骤的 extract 声明"))
                        break
        if isinstance(extract, dict):
            declared.update(str(n) for n in extract)
    return issues


def validate_plan(doc: Any, *, public_texts: Sequence[str] = (), min_steps: int = MIN_STEPS) -> list[PlanIssue]:
    """整份 ``plan.json`` 文档（对象，含 ``steps``）。"""
    if not isinstance(doc, dict):
        return [PlanIssue(0, "plan", "必须是 JSON 对象")]
    steps = doc.get("steps")
    if not isinstance(steps, list):
        return [PlanIssue(0, "steps", "缺少 steps 数组")]
    return validate_plan_steps(steps, public_texts=public_texts, min_steps=min_steps)


def apply_validation(doc: dict[str, Any], issues: Sequence[PlanIssue]) -> dict[str, Any]:
    """把校验结果写进文档：有任何问题时 ``steps=[]``、``_error`` 取第一条、``_errors`` 列全部（编排器据 ``_error`` 重跑 Judger）。"""
    if not issues:
        return doc
    errors = [str(i) for i in issues]
    return {**doc, "steps": [], "_error": errors[0], "_errors": list(errors)}


def public_texts(task_dir: Path) -> list[str]:
    """Judger 可见的公开文件全文（缺失的跳过）。"""
    out = []
    for rel in PUBLIC_FILES:
        p = Path(task_dir) / rel
        if p.is_file():
            try:
                out.append(p.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                pass
    return out


__all__ = ["MIN_STEPS", "PLAN_METHODS", "PUBLIC_FILES", "PlanIssue", "validate_plan", "validate_plan_steps", "apply_validation", "public_texts"]
