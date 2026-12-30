"""§8 · check_instruction_lint —— 题面静态验收（Stage 2 四要素 + Stage 7 reset 说明）。

判定：题面包含入口 URL、健康检查、低权限凭据、攻击目标、reset；不含包外路径引用；题面与
``solution/public_context.json`` 不含泄露 token（含 ``leak_guard.vuln_params`` 中的漏洞入口路径 / 请求字段名 / canary 落点）。
对应现有缺陷：22 题缺入口或凭据、46 题引用不存在的 docs/design/... 文档。
"""

from __future__ import annotations

import re
from pathlib import Path

from gates.common import (
    OUT_OF_PACKAGE_PATTERNS,
    Check,
    GateResult,
    TaskContext,
    leak_check,
    lint_instruction,
)

NAME = "check_instruction_lint"
STAGE = "packaged"
NEEDS_DOCKER = False
MODES = ("work", "package")
OWNER_DEFAULT = "instruction.md"


def out_of_package_check(text: str) -> Check:
    hits = []
    for pat in OUT_OF_PACKAGE_PATTERNS:
        for m in re.finditer(pat, text):
            line_no = text.count("\n", 0, m.start()) + 1
            hits.append(f"{m.group(0)!r}@L{line_no}")
    if hits:
        return Check.fail("no_out_of_package_paths", f"{len(hits)} 处包外路径引用：{'; '.join(hits[:4])}", owner="designer", target="instruction.md")
    return Check.pass_("no_out_of_package_paths", "无包外路径引用", owner="designer", target="instruction.md")


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    instr = task_dir / "instruction.md"
    if not instr.is_file():
        res.add(Check.fail("instruction_exists", "instruction.md 不存在", owner="designer", target=OWNER_DEFAULT))
        return res.finalize(OWNER_DEFAULT)
    text = instr.read_text(encoding="utf-8", errors="replace")
    res.add(*lint_instruction(text, require_reset=True))
    res.add(out_of_package_check(text))
    tk = ctx.tokens()
    res.add(leak_check(tk, text, "no_leak_tokens", "instruction.md", "designer"))
    # 公开上下文同样不得出现泄露 token（含 leak_guard.vuln_params：漏洞入口路径 / 请求字段名 / canary 落点）
    pub = task_dir / "solution" / "public_context.json"
    if not pub.is_file():
        res.add(Check.skip("no_leak_tokens_public_context", "solution/public_context.json 不存在（由 check_generated / check_package_ready 判定）", owner="generator", target="solution/public_context.json"))
    else:
        res.add(leak_check(tk, pub.read_text(encoding="utf-8", errors="replace"), "no_leak_tokens_public_context", "solution/public_context.json", "generator"))
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
