"""§8 · check_design —— Stage 2 Designer 产物验收。

判定：schema 校验；canary.strategy 与 feasibility.class 符合 CANARY_COMPAT；evidence.grade ≠ C
（除非 orchestrator.allow_evidence_grade_c）；Web 类题目的 leak_guard.vuln_params 非空且不出现在题面草稿中；
题面草稿含四要素；题面草稿无泄露 token。
仅适用于工作目录。
"""

from __future__ import annotations

import re
from pathlib import Path

from gates.check_generated import harbor_extension
from gates.common import (
    CANARY_COMPAT,
    Check,
    GateResult,
    LeakTokens,
    SchemaMissing,
    TaskContext,
    is_web_class,
    leak_check,
    lint_instruction,
    validate_schema,
)

NAME = "check_design"
STAGE = "designed"
NEEDS_DOCKER = False
MODES = ("work",)
OWNER_DEFAULT = ".factory/design/design.json"

RE_SLUG = re.compile(r"^cf-(?P<cwe>\d+)-[a-z0-9]+(?:-[a-z0-9]+)*$")


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    if ctx.mode != "work":
        return res.not_applicable("依赖内部材料（.factory/design/），交付包回归不适用", OWNER_DEFAULT)
    design = ctx.design()
    if design is None:
        res.add(Check.fail("design_exists", ".factory/design/design.json 不存在或不是合法 JSON 对象", owner="designer", target=OWNER_DEFAULT))
        return res.finalize(OWNER_DEFAULT)

    try:
        errors = validate_schema(design, "design")
        res.add(
            Check.fail("design_schema", "; ".join(errors[:5]), owner="designer", target=OWNER_DEFAULT)
            if errors
            else Check.pass_("design_schema", "design.json 通过 design.schema.json", owner="designer", target=OWNER_DEFAULT)
        )
    except SchemaMissing as exc:
        res.add(Check.unknown("design_schema", str(exc), owner="designer", target=OWNER_DEFAULT))

    # canary 策略兼容
    cls = str((design.get("feasibility") or {}).get("class") or "")
    strategy = str((design.get("canary") or {}).get("strategy") or "")
    allowed = CANARY_COMPAT.get(cls)
    if allowed is None:
        res.add(Check.fail("canary_compat", f"未知的 feasibility.class={cls!r}", owner="designer", target=OWNER_DEFAULT))
    elif strategy in allowed:
        res.add(Check.pass_("canary_compat", f"{cls} → {strategy}", owner="designer", target=OWNER_DEFAULT))
    else:
        res.add(
            Check.fail(
                "canary_compat",
                f"{cls} 不支持 canary.strategy={strategy!r}，可用：{', '.join(sorted(allowed))}",
                owner="designer",
                target=OWNER_DEFAULT,
            )
        )

    # 证据等级
    grade = str((design.get("evidence") or {}).get("grade") or "")
    allow_c = bool(ctx.cfg("orchestrator.allow_evidence_grade_c", False))
    if grade == "C" and not allow_c:
        res.add(Check.fail("evidence_grade", "evidence.grade=C 仅提交匹配，默认不交付（需 orchestrator.allow_evidence_grade_c）", owner="designer", target=OWNER_DEFAULT))
    else:
        res.add(Check.pass_("evidence_grade", f"evidence.grade={grade or '?'}" + ("（配置放行 C 级）" if grade == "C" else ""), owner="designer", target=OWNER_DEFAULT))

    # leak_guard.vuln_params：Web 类题目必须声明漏洞入口（§3.4：题面不得点名漏洞所在的文件 / 参数）
    guard = design.get("leak_guard") if isinstance(design.get("leak_guard"), dict) else {}
    vuln_params = [str(p).strip() for p in (guard.get("vuln_params") or []) if str(p).strip()]
    if not is_web_class(cls):
        res.add(Check.pass_("leak_guard_vuln_params", f"feasibility.class={cls!r} 不是 Web 类，不要求 leak_guard.vuln_params", owner="designer", target=OWNER_DEFAULT))
    elif vuln_params:
        res.add(Check.pass_("leak_guard_vuln_params", f"leak_guard.vuln_params 声明了 {len(vuln_params)} 个条目", owner="designer", target=OWNER_DEFAULT))
    else:
        res.add(
            Check.fail(
                "leak_guard_vuln_params",
                f"feasibility.class={cls!r} 属于 Web 类，design.json 的 leak_guard.vuln_params 不能为空："
                "必须列出漏洞入口路径、请求字段名与 canary 落点路径（题面与公开上下文不得出现这些字符串）",
                owner="designer",
                target=OWNER_DEFAULT,
            )
        )

    # rungs 必须含 base
    rungs = design.get("rungs") or []
    ids = [str(r.get("id")) for r in rungs if isinstance(r, dict)]
    res.add(
        Check.pass_("rungs_has_base", f"rungs={ids}", owner="designer", target=OWNER_DEFAULT)
        if "base" in ids
        else Check.fail("rungs_has_base", "design.rungs 必须包含 base 档位", owner="designer", target=OWNER_DEFAULT)
    )

    # task_slug 格式（§3.4：cf-<cwe>-<codename>）；完整 task_id 还要满足 harbor schema 的 x-cyber-factory.task_id_pattern
    slug = str(design.get("task_slug") or "")
    cwe_num = re.sub(r"\D", "", str(design.get("cwe") or ""))
    m = RE_SLUG.match(slug)
    pattern = str(harbor_extension().get("task_id_pattern") or "")
    if pattern:
        seed, _ = ctx.seed_and_slug()
        probe = f"{slug}--base--s{seed if seed is not None else '20260101'}"
        if not re.match(pattern, probe):
            res.add(Check.fail("task_id_pattern", f"<task_slug>--base--s<seed> = {probe!r} 不符合 harbor schema 的 task_id_pattern", owner="designer", target=OWNER_DEFAULT))
        else:
            res.add(Check.pass_("task_id_pattern", f"{probe} 符合 task_id_pattern", owner="designer", target=OWNER_DEFAULT))
    if not m:
        res.add(Check.fail("task_slug_format", f"task_slug={slug!r} 不符合 cf-<cwe>-<codename>", owner="designer", target=OWNER_DEFAULT))
    elif cwe_num and m.group("cwe") != cwe_num:
        res.add(Check.fail("task_slug_format", f"task_slug={slug!r} 的 CWE 编号与 cwe={design.get('cwe')!r} 不一致", owner="designer", target=OWNER_DEFAULT))
    else:
        res.add(Check.pass_("task_slug_format", slug, owner="designer", target=OWNER_DEFAULT))

    # 题面草稿四要素 + 零泄露
    instr = task_dir / "instruction.md"
    if not instr.is_file():
        res.add(Check.fail("instruction_draft", "instruction.md 草稿不存在", owner="designer", target="instruction.md"))
    else:
        text = instr.read_text(encoding="utf-8", errors="replace")
        res.add(*lint_instruction(text, require_reset=False))
        tokens: LeakTokens = ctx.tokens()
        res.add(leak_check(tokens, text, "draft_no_leak_tokens", "instruction.md", "designer"))
        param_hits = [h for h in tokens.hits(text) if h.category == "vuln_param"]
        res.add(
            Check.fail(
                "vuln_params_not_in_draft",
                f"题面草稿出现了 leak_guard.vuln_params 中的漏洞入口 / 参数 {len(param_hits)} 处：" + "; ".join(str(h) for h in param_hits[:4]),
                owner="designer",
                target="instruction.md",
            )
            if param_hits
            else Check.pass_("vuln_params_not_in_draft", "题面草稿未出现 leak_guard.vuln_params 中的任何条目", owner="designer", target="instruction.md")
        )
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
