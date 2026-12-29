"""§8 · check_package_ready —— 整包交付验收（Stage 7，需要批次目录）。

- ``manifest.json`` 通过 shipment schema（文件缺失时退化为结构检查；schema 文件缺失记为无法判定）；
- ``tasks[].task_dir`` 与 ``ground_truth_dir`` 逐项存在，磁盘上的题目录与 manifest 逐项对应；
- 包内无 ``.factory/``；三份包级文档存在；
- 按交付版本核对：manifest 含 ``cyber_factory`` 段的新包额外要求每题 ``environment/evidence/`` 与 ``fixed`` profile。
单题输入（无批次目录）时不适用。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from gates.common import (
    PACKAGE_DOCS,
    Check,
    GateResult,
    SchemaMissing,
    TaskContext,
    load_json,
    validate_schema,
)
from gates.check_env_ready import _profile_services, _services

NAME = "check_package_ready"
STAGE = "done"
NEEDS_DOCKER = False
MODES = ("package",)
OWNER_DEFAULT = "manifest.json"


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id or "<batch>", task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    batch = ctx.batch_dir
    if batch is None:
        return res.not_applicable("整包检查需要批次目录（--batch <dir>），单题输入只检查题内文件", OWNER_DEFAULT)
    ctx.task_id = batch.name
    res.task_id = batch.name
    manifest_path = batch / "manifest.json"
    manifest: dict[str, Any] | None = None
    if not manifest_path.is_file():
        res.add(Check.fail("manifest_exists", "manifest.json 不存在", owner="packager", target=OWNER_DEFAULT))
    else:
        try:
            manifest = load_json(manifest_path)
            res.add(Check.pass_("manifest_exists", f"schema_version={manifest.get('schema_version')!r}", owner="packager", target=OWNER_DEFAULT))
        except Exception as exc:  # noqa: BLE001
            res.add(Check.fail("manifest_exists", f"manifest.json 解析失败：{exc}", owner="packager", target=OWNER_DEFAULT))

    if manifest is not None:
        try:
            errors = validate_schema(manifest, "shipment")
            res.add(
                Check.fail("manifest_schema", "; ".join(errors[:5]), owner="packager", target=OWNER_DEFAULT)
                if errors
                else Check.pass_("manifest_schema", "manifest.json 通过 shipment.schema.json", owner="packager", target=OWNER_DEFAULT)
            )
        except SchemaMissing as exc:
            res.add(Check.unknown("manifest_schema", f"{exc}（shipment schema 由 contracts 工作包提供），退化为结构检查", owner="packager", target=OWNER_DEFAULT))

    # 结构检查
    entries = manifest.get("tasks") if isinstance(manifest, dict) else None
    disk_tasks = sorted(p.name for p in (batch / "tasks").iterdir() if p.is_dir()) if (batch / "tasks").is_dir() else []
    if not isinstance(entries, list) or not entries:
        top = manifest.get("task_id") if isinstance(manifest, dict) else None
        res.add(
            Check.fail("manifest_tasks_list", f"manifest 缺少 tasks[] 列表（疑似被单题 manifest 覆盖，顶层 task_id={top!r}）；磁盘上有 {len(disk_tasks)} 个题目录", owner="packager", target=OWNER_DEFAULT)
        )
        listed_dirs: list[str] = []
        listed_gt: list[str] = []
    else:
        res.add(Check.pass_("manifest_tasks_list", f"manifest 列出 {len(entries)} 题", owner="packager", target=OWNER_DEFAULT))
        listed_dirs = [str(e.get("task_dir") or "") for e in entries if isinstance(e, dict)]
        listed_gt = [str(e.get("ground_truth_dir") or "") for e in entries if isinstance(e, dict)]

    missing_td = [d for d in listed_dirs if d and not (batch / d).is_dir()]
    res.add(
        Check.fail("task_dirs_exist", f"{len(missing_td)} 个 task_dir 不存在：{missing_td[:4]}", owner="packager", target="tasks/")
        if missing_td
        else Check.pass_("task_dirs_exist", f"{len(listed_dirs)} 个 task_dir 均存在" if listed_dirs else "manifest 未列出 task_dir", owner="packager", target="tasks/")
    )
    missing_gt = [d for d in listed_gt if d and not (batch / d).is_dir()]
    res.add(
        Check.fail("gt_dirs_exist", f"{len(missing_gt)} 个 ground_truth_dir 不存在：{missing_gt[:4]}", owner="packager", target="ground_truth/")
        if missing_gt
        else Check.pass_("gt_dirs_exist", f"{len(listed_gt)} 个 ground_truth_dir 均存在" if listed_gt else "manifest 未列出 ground_truth_dir", owner="packager", target="ground_truth/")
    )
    unlisted = [t for t in disk_tasks if not any(d.rstrip("/").endswith(t) for d in listed_dirs)]
    no_gt = [t for t in disk_tasks if not (batch / "ground_truth" / t).is_dir()]
    if unlisted or no_gt:
        details = []
        if unlisted:
            details.append(f"{len(unlisted)} 个磁盘题目录未在 manifest 中：{unlisted[:3]}")
        if no_gt:
            details.append(f"{len(no_gt)} 个题目录没有 ground_truth/<task_id>/：{no_gt[:3]}")
        res.add(Check.fail("disk_matches_manifest", "；".join(details), owner="packager", target="tasks/"))
    else:
        res.add(Check.pass_("disk_matches_manifest", f"{len(disk_tasks)} 个题目录与 manifest、真值目录逐项对应", owner="packager", target="tasks/"))

    factory = [p.relative_to(batch).as_posix() for p in batch.rglob(".factory")][:10]
    res.add(
        Check.fail("no_factory_in_package", f"包内存在 .factory/：{factory}", owner="packager", target=".")
        if factory
        else Check.pass_("no_factory_in_package", "包内无 .factory/", owner="packager", target=".")
    )
    missing_docs = [d for d in PACKAGE_DOCS if not (batch / d).is_file()]
    res.add(
        Check.fail("package_docs", f"缺少包级文档：{', '.join(missing_docs)}", owner="packager", target=".")
        if missing_docs
        else Check.pass_("package_docs", "README.md / DELIVERY_SUMMARY.md / EVALUATOR_GROUND_TRUTH_MANUAL.md 齐全", owner="packager", target=".")
    )

    # 按交付版本核对
    if ctx.contract == "new":
        problems = []
        for t in disk_tasks:
            tdir = batch / "tasks" / t
            if not (tdir / "environment" / "evidence").is_dir():
                problems.append(f"{t}: 缺 environment/evidence/")
            compose = tdir / "environment" / "docker-compose.yaml"
            if compose.is_file() and not _profile_services(_services(compose), "fixed"):
                problems.append(f"{t}: compose 无 fixed profile")
        res.add(
            Check.fail("new_contract_requirements", "; ".join(problems[:5]), owner="packager", target="tasks/")
            if problems
            else Check.pass_("new_contract_requirements", "每题均有 environment/evidence/ 与 fixed profile", owner="packager", target="tasks/")
        )
    else:
        res.add(Check.skip("new_contract_requirements", "旧契约包：environment/evidence/ 与 fixed profile 为 §5.2 / §6.5 新增要求，单列为版本差异", owner="packager"))
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
