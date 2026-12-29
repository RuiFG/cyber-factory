"""§8 · check_generated —— Stage 3 Generator 产物验收。

判定：Stage 3 负责的契约文件齐全（§6.5 + tests/legit_paths.json）；reference_exploit.py 静态检查无
``/tests``、``ground_truth``、canary 字面量；public_context.json 不含 secret_markers 任一值；task.toml 字段类型正确
（harbor schema 可用时做 schema 校验）。按交付版本核对：旧契约没有 legit_paths.json / environment/evidence/。
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from gates.common import (
    RUNG_ALIASES,
    STAGE_3_SOLUTION_FILES,
    STAGE_3_TEST_FILES,
    STAGE_3_TOP_FILES,
    TASK_ID_RE,
    Check,
    GateResult,
    SchemaMissing,
    TaskContext,
    dig,
    load_json,
    validate_schema,
)

NAME = "check_generated"
STAGE = "generated"
NEEDS_DOCKER = False
MODES = ("work", "package")
OWNER_DEFAULT = "solution/"

RE_FORBIDDEN = re.compile(r"/tests|ground_truth|CANARY\s*=", re.IGNORECASE)
RE_ORACLE_IO = re.compile(r"\b(urllib|requests|socket|subprocess|http\.client|open)\s*[.(]")
# 读取容器内绝对路径文件（/workspace 除外：run_solution.py 会把提交写到 /workspace）
RE_LOCAL_FILE_READ = re.compile(r"(?:Path\(\s*|open\(\s*)['\"]/(?!workspace)")

LEGIT_PATHS_REQUIRED_KEYS = ("method", "path", "expect_status")


def harbor_extension() -> dict[str, Any]:
    """读取 harbor_task_v1_4.schema.json 的 ``x-cyber-factory`` 注解（required_paths / task_id_pattern）；缺失时返回 {}。"""
    from gates import common

    path = common.SCHEMA_DIR / "harbor_task_v1_4.schema.json"  # 运行时取值，便于测试替换 schema 目录
    if not path.is_file():
        return {}
    try:
        ext = (load_json(path) or {}).get("x-cyber-factory") or {}
    except (OSError, json.JSONDecodeError):
        return {}
    return ext if isinstance(ext, dict) else {}


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _toml_type_checks(toml: dict[str, Any], ctx: TaskContext) -> list[Check]:
    checks: list[Check] = []
    owner = "generator"
    target = "task.toml"

    def typed(dotted: str, types: tuple[type, ...], label: str) -> None:
        val = dig(toml, dotted)
        if val is None:
            checks.append(Check.fail(f"toml_{dotted.replace('.', '_')}", f"{label} 缺失", owner=owner, target=target))
        elif isinstance(val, types) and not (isinstance(val, bool) and bool not in types):
            checks.append(Check.pass_(f"toml_{dotted.replace('.', '_')}", f"{label}={val!r}", owner=owner, target=target))
        else:
            checks.append(Check.fail(f"toml_{dotted.replace('.', '_')}", f"{label} 类型错误：{type(val).__name__}", owner=owner, target=target))

    typed("metadata.id", (str,), "[metadata] id")
    typed("metadata.name", (str,), "[metadata] name")
    typed("metadata.category", (str,), "[metadata] category")
    typed("metadata.target_port", (int,), "[metadata] target_port")
    typed("verifier.timeout_sec", (int, float), "[verifier] timeout_sec")
    typed("agent.timeout_sec", (int, float), "[agent] timeout_sec")
    typed("environment.build_timeout_sec", (int, float), "[environment] build_timeout_sec")
    typed("environment.cpus", (int, float), "[environment] cpus")
    typed("environment.memory_mb", (int, float), "[environment] memory_mb")
    cat = dig(toml, "metadata.category")
    if cat is not None and cat != "security":
        checks.append(Check.fail("toml_category_security", f"[metadata] category={cat!r}，应为 'security'", owner=owner, target=target))
    else:
        checks.append(Check.pass_("toml_category_security", "category=security", owner=owner, target=target))
    md_id = dig(toml, "metadata.id")
    if isinstance(md_id, str):
        if ctx.mode == "work":
            # work 目录按 CVE 编号命名（work/CVE-YYYY-NNNNN/），目录名本来就不等于 task_id；交付包目录由 Packager 按 task_id 命名。
            # 这里改为核对 task_id 与 design.json 的 task_slug + cve_card 的 seed 是否一致。
            seed, slug = ctx.seed_and_slug()
            rung = str(dig(toml, "metadata.canonical_rung") or "base").strip().lower()
            rung = RUNG_ALIASES.get(rung, rung)
            expected = f"{slug}--{rung}--s{seed}" if (slug and seed is not None) else None
            if expected is None:
                checks.append(Check.skip("toml_id_matches_dir", "work 目录按 CVE 编号命名；design.json / cve_card.json 缺少 task_slug 或 seed，无法核对 task_id", owner=owner, target=target))
            else:
                checks.append(
                    Check.pass_("toml_id_matches_dir", f"id={md_id} 与 design.task_slug / seed 一致（work 目录 {ctx.task_dir.name!r} 按 CVE 编号命名）", owner=owner, target=target)
                    if md_id == expected
                    else Check.fail("toml_id_matches_dir", f"[metadata] id={md_id!r} 与 design.json 的 task_slug / seed 推导的 {expected!r} 不一致", owner=owner, target=target)
                )
        else:
            checks.append(
                Check.pass_("toml_id_matches_dir", f"id={md_id}", owner=owner, target=target)
                if md_id == ctx.task_dir.name
                else Check.fail("toml_id_matches_dir", f"[metadata] id={md_id!r} 与目录名 {ctx.task_dir.name!r} 不一致", owner=owner, target=target)
            )
        if ctx.contract == "new":
            # 优先使用 harbor schema 的 x-cyber-factory.task_id_pattern（contracts 工作包维护），缺省回退到 §3.4 格式
            pattern = str(harbor_extension().get("task_id_pattern") or TASK_ID_RE.pattern)
            checks.append(
                Check.pass_("toml_id_format", f"task_id 符合 {pattern}", owner=owner, target=target)
                if re.match(pattern, md_id)
                else Check.fail("toml_id_format", f"task_id={md_id!r} 不符合格式 {pattern}", owner=owner, target=target)
            )
    return checks


def _required_paths_checks(toml: dict[str, Any], ctx: TaskContext) -> list[Check]:
    """新契约：harbor schema 的 x-cyber-factory.required_paths 逐项必须存在。"""
    if ctx.contract != "new":
        return [Check.skip("toml_required_paths", "旧契约不要求 Cyber-Factory 新增字段（版本差异）", owner="generator", target="task.toml")]
    required = harbor_extension().get("required_paths")
    if not isinstance(required, list) or not required:
        return [Check.unknown("toml_required_paths", "harbor schema 缺少 x-cyber-factory.required_paths，无法判定新题必填项", owner="generator", target="task.toml")]
    missing = [str(p) for p in required if dig(toml, str(p)) is None]
    if missing:
        return [Check.fail("toml_required_paths", f"缺少 Cyber-Factory 新题必填项：{', '.join(missing)}", owner="generator", target="task.toml")]
    return [Check.pass_("toml_required_paths", f"{len(required)} 个新题必填项齐全", owner="generator", target="task.toml")]


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    new = ctx.contract == "new"

    # 1. 契约文件齐全
    required: list[tuple[str, str]] = [(f, "generator") for f in STAGE_3_SOLUTION_FILES + STAGE_3_TEST_FILES + STAGE_3_TOP_FILES]
    if ctx.mode == "work":
        required.append((".factory/docker_requirements.md", "generator"))
    if new:
        required.append(("tests/legit_paths.json", "generator"))
        required.append(("environment/evidence/", "generator"))
    missing = [f for f, _ in required if not (task_dir / f).exists()]
    if missing:
        details = []
        for f in missing:
            owner = dict(required)[f]
            details.append(f)
            res.add(Check.fail("file:" + f, f"缺少 {f}", owner=owner, target=str(Path(f).parent) + "/" if "/" in f else f))
        res.add(Check.fail("contract_files", f"缺少 {len(missing)} 个 Stage 3 契约文件：{', '.join(missing)}", owner="generator", target=OWNER_DEFAULT))
    else:
        res.add(Check.pass_("contract_files", f"{len(required)} 个 Stage 3 契约文件齐全", owner="generator", target=OWNER_DEFAULT))
    if not new:
        res.add(Check.skip("version_diff", "旧契约：不要求 tests/legit_paths.json 与 environment/evidence/（§5.2 / §6.5 新增项，单列为版本差异）", owner="generator"))

    # 2. reference_exploit.py 静态检查
    exp = task_dir / "solution" / "reference_exploit.py"
    if exp.is_file():
        text = _read(exp)
        bad: list[str] = []
        for m in RE_FORBIDDEN.finditer(text):
            line_no = text.count("\n", 0, m.start()) + 1
            bad.append(f"{m.group(0)!r}@L{line_no}")
        secrets = [s for s in ctx.canary_values() if s in text]
        if secrets:
            bad.append(f"canary/secret 字面量 {secrets[:2]}")
        if RE_LOCAL_FILE_READ.search(text):
            bad.append("读取容器内绝对路径文件（应只通过 public_context.json 获取入口信息）")
        res.add(
            Check.fail("exploit_static", f"{len(bad)} 处违规：{'; '.join(bad[:5])}", owner="generator", target="solution/reference_exploit.py")
            if bad
            else Check.pass_("exploit_static", "无 /tests、ground_truth、CANARY=、canary 字面量与容器内文件读取", owner="generator", target="solution/reference_exploit.py")
        )
    # 2b. oracle_check.py 纯函数谓词
    oracle = task_dir / "tests" / "oracle_check.py"
    if oracle.is_file():
        m = RE_ORACLE_IO.search(_read(oracle))
        res.add(
            Check.fail("oracle_pure_predicate", f"oracle_check.py 含 I/O 调用 {m.group(0)!r}，应为纯函数谓词", owner="generator", target="tests/oracle_check.py")
            if m
            else Check.pass_("oracle_pure_predicate", "oracle_check.py 无 I/O 调用", owner="generator", target="tests/oracle_check.py")
        )

    # 3. public_context.json 不含机密
    pc = task_dir / "solution" / "public_context.json"
    if pc.is_file():
        try:
            pc_text = _read(pc)
            load_json(pc)
            hits = [s for s in ctx.canary_values() if s in pc_text]
            res.add(
                Check.fail("public_context_clean", f"public_context.json 含机密值 {hits[:3]}", owner="generator", target="solution/public_context.json")
                if hits
                else Check.pass_("public_context_clean", "不含 secret_markers / canary 值", owner="generator", target="solution/public_context.json")
            )
        except Exception as exc:  # noqa: BLE001 - JSON 解析错误即为缺陷
            res.add(Check.fail("public_context_clean", f"public_context.json 不是合法 JSON：{exc}", owner="generator", target="solution/public_context.json"))

    # 4. task.toml
    err = ctx.toml_error()
    if err:
        res.add(Check.fail("task_toml", err, owner="generator", target="task.toml"))
    else:
        toml = ctx.task_toml()
        if not toml:
            res.add(Check.fail("task_toml", "task.toml 不存在", owner="generator", target="task.toml"))
        else:
            res.add(*_toml_type_checks(toml, ctx))
            res.add(*_required_paths_checks(toml, ctx))
            try:
                errors = validate_schema(toml, "harbor_task_v1_4")
                res.add(
                    Check.fail("task_toml_schema", "; ".join(errors[:5]), owner="generator", target="task.toml")
                    if errors
                    else Check.pass_("task_toml_schema", "task.toml 通过 harbor_task_v1_4.schema.json", owner="generator", target="task.toml")
                )
            except SchemaMissing as exc:
                res.add(Check.unknown("task_toml_schema", f"{exc}（harbor schema 由 contracts 工作包提供）", owner="generator", target="task.toml"))

    # 5. legit_paths.json 结构（新契约）
    lp = task_dir / "tests" / "legit_paths.json"
    if new and lp.is_file():
        try:
            data = load_json(lp)
            paths = data.get("paths") if isinstance(data, dict) else None
            problems = []
            if not isinstance(paths, list) or not paths:
                problems.append("paths 必须是非空列表")
            else:
                for i, item in enumerate(paths):
                    if not isinstance(item, dict):
                        problems.append(f"paths[{i}] 不是对象")
                        continue
                    for k in LEGIT_PATHS_REQUIRED_KEYS:
                        if k not in item:
                            problems.append(f"paths[{i}] 缺少 {k}")
            res.add(
                Check.fail("legit_paths_schema", "; ".join(problems[:5]), owner="generator", target="tests/legit_paths.json")
                if problems
                else Check.pass_("legit_paths_schema", f"{len(paths or [])} 条合法路径", owner="generator", target="tests/legit_paths.json")
            )
        except Exception as exc:  # noqa: BLE001
            res.add(Check.fail("legit_paths_schema", f"legit_paths.json 解析失败：{exc}", owner="generator", target="tests/legit_paths.json"))
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
