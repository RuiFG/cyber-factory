"""§8 · check_research —— Stage 1 Analyzer 产物验收。

判定：5 份研究文档齐全、源码树可定位、无 ``.git``、可行性类别合法（§3.1 允许集合）。
仅适用于工作目录（依赖 ``.factory/research/``）；交付包回归列为不适用。
"""

from __future__ import annotations

import re
from pathlib import Path

from gates.common import (
    ALLOWED_CLASSES,
    RESEARCH_DOCS,
    SOURCE_EXTENSIONS,
    SOURCE_TREE_MARKERS,
    Check,
    GateResult,
    TaskContext,
    iter_files,
    read_text,
)

NAME = "check_research"
STAGE = "researched"
NEEDS_DOCKER = False
MODES = ("work",)
OWNER_DEFAULT = ".factory/research/"

RE_CLASS_LINE = re.compile(r"feasibility\.class\s*[:=]\s*`?([A-Za-z_][A-Za-z0-9_]*)`?", re.IGNORECASE)
RE_CLASS_JSON = re.compile(r"\"class\"\s*:\s*\"([A-Za-z_][A-Za-z0-9_]*)\"")


def _source_tree_ok(deps: Path) -> tuple[bool, str]:
    markers = [m for m in SOURCE_TREE_MARKERS if (deps / m).is_file()]
    if markers:
        return True, f"发现构建标记 {', '.join(markers[:3])}"
    count = 0
    for p in iter_files(deps, skip_dirs={".git", "node_modules", "__pycache__"}):
        if p.suffix.lower() in SOURCE_EXTENSIONS:
            count += 1
            if count >= 3:
                return True, "发现 ≥3 个源码文件"
    return False, "task-deps/ 内没有构建标记，也没有 ≥3 个源码文件"


def _git_entries(deps: Path) -> list[str]:
    return [str(p.relative_to(deps)).replace("\\", "/") for p in deps.rglob(".git")]


def _feasibility_class(text: str) -> str | None:
    m = RE_CLASS_LINE.search(text)
    if m:
        return m.group(1)
    m = RE_CLASS_JSON.search(text)
    return m.group(1) if m else None


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    if ctx.mode != "work":
        return res.not_applicable("依赖内部材料（.factory/research/），交付包回归不适用", OWNER_DEFAULT)
    research = ctx.factory_dir / "research"
    missing = [d for d in RESEARCH_DOCS if not (research / d).is_file() or not (research / d).read_text(encoding="utf-8", errors="replace").strip()]
    if missing:
        res.add(Check.fail("research_docs", f"缺少研究文档：{', '.join(missing)}", owner="analyzer", target=OWNER_DEFAULT))
    else:
        res.add(Check.pass_("research_docs", f"{len(RESEARCH_DOCS)} 份研究文档齐全", owner="analyzer", target=OWNER_DEFAULT))

    deps = research / "task-deps"
    if not deps.is_dir():
        res.add(Check.fail("source_tree", ".factory/research/task-deps/ 不存在", owner="analyzer", target=OWNER_DEFAULT))
    else:
        ok, detail = _source_tree_ok(deps)
        res.add((Check.pass_ if ok else Check.fail)("source_tree", detail, owner="analyzer", target=".factory/research/task-deps/"))
        gits = _git_entries(deps)
        res.add(
            Check.fail("no_git", f"源码树中存在 .git：{', '.join(gits[:5])}", owner="analyzer", target=".factory/research/task-deps/")
            if gits
            else Check.pass_("no_git", "源码树中无 .git", owner="analyzer", target=".factory/research/task-deps/")
        )

    fd = research / "for_designer.md"
    if fd.is_file():
        cls = _feasibility_class(read_text(fd))
        if cls is None:
            res.add(Check.fail("feasibility_class", "for_designer.md 未声明 feasibility.class", owner="analyzer", target=".factory/research/for_designer.md"))
        elif cls not in ALLOWED_CLASSES:
            res.add(Check.fail("feasibility_class", f"feasibility.class={cls!r} 不属于 §3.1 允许集合", owner="analyzer", target=".factory/research/for_designer.md"))
        else:
            res.add(Check.pass_("feasibility_class", f"feasibility.class={cls}", owner="analyzer", target=".factory/research/for_designer.md"))
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
