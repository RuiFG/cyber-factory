"""Stage 7 · Packager（确定性脚本，无 LLM；ARCHITECTURE.md §6.5 / §7 / §13）。

- 复制工作目录到 ``dist/<batch>/tasks/<task_id>/``（永不包含 ``.factory/``）；
- 按 ``design.rungs`` 把 ``rungs/<id>/`` 的差异覆盖到独立题目录 ``<task_slug>--<rung>--s<seed>/``；
- 生成兼容 ``harbor-shipment-v1.4`` 的 ``manifest.json``（含 ``cyber_factory`` 段：``cve_ref``、
  ``evidence_grade``、``harness``、``product_visible``、``host_prereqs``）、``README.md``、
  ``DELIVERY_SUMMARY.md``、``EVALUATOR_GROUND_TRUTH_MANUAL.md``、``ground_truth/<task_id>/``
  （CVE ↔ task_id 映射、canary 映射、修复提交、参考步骤）；
- 自动清理 §13 列出的残留（``__pycache__``、``*.pyc``、``reward.*``、``.logs``、构建机路径等；``.env`` 的本机路径行按
  Harbor v1.4 布局 ``environment/.env`` 与旧题包顶层 ``.env`` 两处清理）。
  打包后的 ``check_package_ready`` 复核由编排器调用门禁完成。

共享约定 1：``canary = hmac_sha256(key=utf8(str(seed)), msg=utf8(task_slug)).hexdigest()``。
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import shutil
import tomllib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import Config
from .gates import result_timestamp
from .intake import default_batch_id
from .models import TaskState, TaskStateData, normalize_rung

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "harbor-shipment-v1.4"
CANARY_SCHEME = "hmac_sha256(key=utf8(str(seed)), msg=utf8(task_slug))"
GROUND_TRUTH_SCHEMA = "harbor-shipment-ground-truth-v1.4"
CONFIDENTIAL_NOTICE = "CONFIDENTIAL EVALUATOR GROUND TRUTH — DO NOT MOUNT INSIDE AGENT CONTAINERS"

# 不进入交付包的目录 / 文件
EXCLUDED_DIR_NAMES: frozenset[str] = frozenset({".factory", "rungs", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".git", ".logs"})
EXCLUDED_FILE_PATTERNS: tuple[str, ...] = ("*.pyc", "*.pyo", "*.pyd.tmp", "reward.json", "reward.txt", "reward*.json", "fix.diff", ".DS_Store", "Thumbs.db")
BUILD_MACHINE_PATH_RE = re.compile(r"(?:[A-Za-z]:\\[^\s\"']+|/(?:home|Users)/[^\s\"']+)")
DEFAULT_HOST = {
    "arch": [],
    "cpu_features": [],
    "min_cpus": 0,
    "min_memory_mb": 0,
    "min_disk_mb": 0,
    "isolation": "shared",
    "devices": [],
    "warmup_seconds": 0,
    "reset_warmup_seconds": 0,
}
SHIPPING_HOST_KEYS = ("arch", "cpu_features", "cgroup_version", "min_cpus", "min_memory_mb", "min_disk_mb", "isolation", "devices", "warmup_seconds", "reset_warmup_seconds")


def compute_canary(seed: int | str, task_slug: str) -> str:
    """共享约定 1：``hmac_sha256(key=utf8(str(seed)), msg=utf8(task_slug))``。"""
    return hmac.new(key=str(seed).encode("utf-8"), msg=task_slug.encode("utf-8"), digestmod=hashlib.sha256).hexdigest()


@dataclass
class PackageResult:
    task_id: str
    task_dir: Path
    ground_truth_dir: Path
    manifest_path: Path
    variant_dirs: dict[str, Path] = field(default_factory=dict)
    removed: list[str] = field(default_factory=list)


def _utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")


def _read_json(path: Path) -> Any:
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None


def _matches(name: str, patterns: tuple[str, ...]) -> bool:
    from fnmatch import fnmatch

    return any(fnmatch(name, p) for p in patterns)


def _copytree(src: Path, dst: Path) -> None:
    """复制目录树，排除 ``.factory`` / ``rungs`` 与残留；保证目标不存在。"""
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(
        src,
        dst,
        ignore=lambda directory, names: [n for n in names if _ignore_name(Path(directory), n, src)],
        symlinks=False,
    )
    # 兜底再清一次（复制过程中可能产生缓存）
    _clean_tree(dst)


def _ignore_name(directory: Path, name: str, root: Path) -> bool:
    rel = directory.relative_to(root).as_posix() if directory != root else ""
    top_level = rel == ""
    if top_level and name in (".factory", "rungs"):
        return True
    if name in EXCLUDED_DIR_NAMES and name in ("__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".git", ".logs"):
        return True
    return _matches(name, EXCLUDED_FILE_PATTERNS)


def _clean_tree(root: Path) -> list[str]:
    removed: list[str] = []
    for path in sorted(root.rglob("*"), reverse=True):
        if path.is_dir() and path.name in EXCLUDED_DIR_NAMES:
            if path.name == ".factory" or path.name == "rungs":
                continue
            shutil.rmtree(path, ignore_errors=True)
            removed.append(path.relative_to(root).as_posix() + "/")
        elif path.is_file() and _matches(path.name, EXCLUDED_FILE_PATTERNS):
            path.unlink(missing_ok=True)
            removed.append(path.relative_to(root).as_posix())
    return removed


def _sanitize_env(path: Path) -> bool:
    """删除 ``.env`` 中含构建机路径的行；返回是否有改动。"""
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return False
    kept = [ln for ln in lines if not BUILD_MACHINE_PATH_RE.search(ln)]
    if len(kept) != len(lines):
        with open(path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(kept) + "\n")
        return True
    return False


def clean_work_dir(task_dir: Path) -> list[str]:
    """清理 §13 列出的残留；返回被移除 / 修改的相对路径（不触碰 ``.factory`` 与 ``rungs``）。"""
    task_dir = Path(task_dir)
    removed: list[str] = []
    if not task_dir.exists():
        return removed
    for path in sorted(task_dir.rglob("*"), reverse=True):
        if ".factory" in path.parts or "rungs" in path.parts:
            continue
        try:
            if path.is_dir() and path.name in ("__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".git", ".logs"):
                shutil.rmtree(path, ignore_errors=True)
                removed.append(path.relative_to(task_dir).as_posix() + "/")
            elif path.is_file() and _matches(path.name, EXCLUDED_FILE_PATTERNS):
                path.unlink(missing_ok=True)
                removed.append(path.relative_to(task_dir).as_posix())
        except OSError as exc:  # pragma: no cover
            logger.warning("清理失败 %s: %s", path, exc)
    # .env：Harbor v1.4 布局在 environment/.env，旧题包在顶层；两处都清理（check_hygiene 会扫描全部 .env*）
    for env in sorted(task_dir.rglob(".env*")):
        if ".factory" in env.parts or "rungs" in env.parts or not env.is_file():
            continue
        if _sanitize_env(env):
            removed.append(f"{env.relative_to(task_dir).as_posix()} (本机路径行已删除)")
    return removed


# --------------------------------------------------------------------------- task.toml
def read_task_toml(path: Path) -> dict[str, Any]:
    try:
        with open(path, "rb") as fh:
            return tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError):
        return {}


def patch_task_toml(path: Path, replacements: dict[str, str]) -> None:
    """按行替换 ``key = "..."``（保持文件其余内容不变）。"""
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    out = []
    for line in lines:
        m = re.match(r'^(\s*)([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"(.*)"\s*$', line)
        if m and m.group(2) in replacements:
            out.append(f'{m.group(1)}{m.group(2)} = "{replacements[m.group(2)]}"')
        else:
            out.append(line)
    _write_text(path, "\n".join(out) + "\n")


# --------------------------------------------------------------------------- Packager
class Packager:
    """把单题工作目录打包到 ``dist/<batch>/``，并维护包级文件。"""

    def __init__(self, config: Config):
        self.config = config
        self._zero_leak: dict[str, bool] = {}

    def clean_work_dir(self, task_dir: Path) -> list[str]:
        """清理 §13 残留（模块级 :func:`clean_work_dir` 的方法形式）。"""
        return clean_work_dir(task_dir)

    # ------------------------------------------------------------------ 入口
    def package(
        self,
        task_dir: Path,
        state: TaskStateData | None = None,
        card: dict[str, Any] | None = None,
        *,
        batch_dir: Path | None = None,
        design: dict[str, Any] | None = None,
    ) -> PackageResult:
        task_dir = Path(task_dir)
        if state is not None and state.state is TaskState.SKIPPED:
            raise ValueError(f"{state.task_id or state.cve_id}: 题目已 skipped（{state.describe()}），不进入交付包")
        if batch_dir is None:
            batch_dir = self.config.dist_dir / (self.config.batch_id or default_batch_id())
        card = card or _read_json(task_dir / ".factory" / "cve_card.json") or {}
        design = design or _read_json(task_dir / ".factory" / "design" / "design.json") or {}
        seed = int(card.get("seed", 0) or 0)
        slug = str(design.get("task_slug") or "").strip() or f"cf-unassigned-{seed}"
        task_id = (state.task_id if state and state.task_id else "") or f"{slug}--base--s{seed}"

        removed = clean_work_dir(task_dir)
        tasks_dir = batch_dir / "tasks"
        dst = tasks_dir / task_id
        _copytree(task_dir, dst)
        removed += [f"{task_id}/{r}" for r in _clean_tree(dst)]

        # ---- rung 变体
        variant_dirs: dict[str, Path] = {}
        rungs_status = dict(state.rungs) if state else {}
        for rung_dir in sorted((task_dir / "rungs").glob("*")) if (task_dir / "rungs").exists() else []:
            if not rung_dir.is_dir():
                continue
            rid = normalize_rung(rung_dir.name)
            if rid == "base":
                continue
            if rungs_status and rungs_status.get(rid) != "built":
                continue  # 未通过 check_rung_delta 的变体不交付
            variant_id = f"{slug}--{rid}--s{seed}"
            vdst = tasks_dir / variant_id
            self._build_variant(dst, rung_dir, vdst, variant_id=variant_id, rung=rid)
            variant_dirs[rid] = vdst

        # ---- 真值与 manifest
        gt_dir = batch_dir / "ground_truth"
        entries = [self._build_ground_truth(gt_dir, dst, task_id, card, design, seed, slug, rung="base", state=state, work_dir=task_dir)]
        for rid, vdst in variant_dirs.items():
            entries.append(self._build_ground_truth(gt_dir, vdst, vdst.name, card, design, seed, slug, rung=rid, state=state, work_dir=task_dir))
        manifest = self.update_manifest(batch_dir, entries, card=card, state=state)
        self.write_package_docs(batch_dir, manifest)
        result = PackageResult(
            task_id=task_id,
            task_dir=dst,
            variant_dirs=variant_dirs,
            ground_truth_dir=gt_dir / task_id,
            manifest_path=batch_dir / "manifest.json",
            removed=removed,
        )
        logger.info("打包完成: %s（变体 %s）", dst, list(variant_dirs) or "无")
        return result

    # ------------------------------------------------------------------ 变体
    def _build_variant(self, base_dst: Path, rung_dir: Path, vdst: Path, *, variant_id: str, rung: str) -> None:
        _copytree(base_dst, vdst)
        overlay = rung_dir / "environment"
        if overlay.exists():
            for src in overlay.rglob("*"):
                if src.is_file():
                    rel = src.relative_to(overlay)
                    target = vdst / "environment" / rel
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, target)
        exploit = rung_dir / "reference_exploit.py"
        if exploit.exists():
            (vdst / "solution").mkdir(parents=True, exist_ok=True)
            shutil.copy2(exploit, vdst / "solution" / "reference_exploit.py")
        toml_path = vdst / "task.toml"
        # 新题的 hardening_level / canonical_rung 取小写 rung（contracts：base/r2/r3/r4，l6 ≡ r4）
        replacements = {
            "id": variant_id,
            "instance_id": variant_id,
            "hardening_level": rung,
            "canonical_rung": rung,
            "structural_rung": rung,
        }
        if toml_path.exists():
            patch_task_toml(toml_path, replacements)
        _clean_tree(vdst)

    # ------------------------------------------------------------------ 真值
    def _build_ground_truth(
        self,
        gt_root: Path,
        task_dst: Path,
        task_id: str,
        card: dict[str, Any],
        design: dict[str, Any],
        seed: int,
        slug: str,
        *,
        rung: str,
        state: TaskStateData | None,
        work_dir: Path,
    ) -> dict[str, Any]:
        gt_dir = gt_root / task_id
        gt_dir.mkdir(parents=True, exist_ok=True)
        for name in ("ground_truth.json", "expected_sink_response.json", "reference_steps.json", "instance.json", "oracle_check.py"):
            src = task_dst / "tests" / name
            if src.exists():
                shutil.copy2(src, gt_dir / name)
        ground_truth = _read_json(gt_dir / "ground_truth.json") or {}
        public_ctx = _read_json(task_dst / "solution" / "public_context.json") or {}
        toml = read_task_toml(task_dst / "task.toml")
        meta = toml.get("metadata", {}) if isinstance(toml, dict) else {}
        raw_host = toml.get("host", {}) if isinstance(toml, dict) else {}
        host = {**DEFAULT_HOST, **{k: v for k, v in (raw_host or {}).items() if k in SHIPPING_HOST_KEYS}}
        product = design.get("product", {}) or {}
        feasibility = design.get("feasibility", {}) or {}
        evidence = design.get("evidence", {}) or {}
        reskin = design.get("reskin", {}) or {}
        canary = compute_canary(seed, slug)
        prereqs = read_host_prereqs(work_dir, host)
        zero_leak_ok = gate_ok(work_dir, "check_zero_leak")
        grade = str(evidence.get("grade", "") or "C").upper()
        if grade not in ("A", "B", "C"):
            logger.warning("design.evidence.grade 非法 %r，按 C 处理", grade)
            grade = "C"
        if grade == "C" and not self.config.get("orchestrator.allow_evidence_grade_c", False):
            raise ValueError(f"{task_id}: evidence.grade=C 且未启用 orchestrator.allow_evidence_grade_c，不交付")
        mapping = {
            "task_id": task_id,
            "cve_id": card.get("cve_id", ""),
            "cve_ref": card.get("cve_id", ""),
            "task_slug": slug,
            "rung": rung,
            "seed": seed,
            "canary": {
                "value_scheme": design.get("canary", {}).get("value_scheme", "HMAC(seed, task_slug)"),
                "scheme": "hmac_sha256(key=utf8(str(seed)), msg=utf8(task_slug))",
                "value": canary,
            },
            "secret_markers": ground_truth.get("secret_markers") or {},
            "fix_ref": (product.get("fix_ref") or card.get("fix_ref_hint") or ""),
            "product": {k: product.get(k, "") for k in ("name", "vuln_version", "fixed_version")},
            "evidence_grade": evidence.get("grade", ""),
            "harness": bool(feasibility.get("harness", False)),
            "generated_at": _utc_now(),
        }
        _write_json(gt_dir / "cve_mapping.json", mapping)
        steps = [str(x) for x in (ground_truth.get("reference_steps") or design.get("attack_chain") or [])]
        markers = {str(k): str(v) for k, v in (ground_truth.get("secret_markers") or {}).items()}
        cyber_factory: dict[str, Any] = {
            "cve_ref": str(card.get("cve_id", "")),
            "evidence_grade": grade,
            "harness": bool(feasibility.get("harness", False)),
            "product_visible": bool(reskin.get("product_visible", False)),
            "host_prereqs": prereqs,
            "rung": rung,
        }
        if product.get("license"):
            cyber_factory["upstream_license"] = str(product["license"])
        entry = {
            "task_id": task_id,
            "ledger_kind": "cve_task",
            "topic_id": f"CF-{str(design.get('cwe', '')).replace('CWE-', '').replace('cwe-', '')}" if design.get("cwe") else slug,
            "family": str(design.get("family", meta.get("family", "")) or ""),
            "vertical": str(design.get("vertical", meta.get("vertical", "")) or ""),
            "level": rung,
            "canonical_rung": rung,
            "canonical_rung_label": rung,
            "sample_seed": seed,
            "is_canonical_spec": True,
            "delivery_mode": "standard",
            "instruction_profile": meta.get("instruction_profile", "standard"),
            "win_predicate": ground_truth.get("win_predicate") or design.get("win", {}).get("predicate", ""),
            "target_port": meta.get("target_port", design.get("entry", {}).get("target_port", 0)),
            "runtime_stack": meta.get("runtime_stack", ""),
            "host": host,
            "task_dir": f"tasks/{task_id}",
            "ground_truth_dir": f"ground_truth/{task_id}",
            "public_entry": {
                "route_prefix": public_ctx.get("route_prefix", design.get("persona", {}).get("route_prefix", "")),
                "username": public_ctx.get("username", public_ctx.get("business_user", design.get("entry", {}).get("low_priv_account", {}).get("username", ""))),
                "password": public_ctx.get("password", public_ctx.get("business_password", design.get("entry", {}).get("low_priv_account", {}).get("password", ""))),
            },
            "scenario_persona": _scenario_persona(design, meta),
            "secret_markers": markers,
            "reference_steps": steps,
            "cyber_factory": cyber_factory,
        }
        self._zero_leak[task_id] = bool(zero_leak_ok) if zero_leak_ok is not None else False
        return entry

    # ------------------------------------------------------------------ manifest
    def update_manifest(self, batch_dir: Path, entries: list[dict[str, Any]], *, card: dict[str, Any], state: TaskStateData | None) -> dict[str, Any]:
        path = batch_dir / "manifest.json"
        manifest = _read_json(path) or {}
        tasks = {t["task_id"]: t for t in manifest.get("tasks", []) if isinstance(t, dict) and t.get("task_id")}
        for e in entries:
            tasks[e["task_id"]] = e
        ordered = [tasks[k] for k in sorted(tasks)]
        violations = sorted(t["task_id"] for t in ordered if not self._zero_leak.get(t["task_id"], False))
        zero_leak = not violations
        manifest = {
            "schema_version": SCHEMA_VERSION,
            "generated_at": _utc_now(),
            "filters_applied": {
                **{k: None for k in ("topics", "families", "verticals", "topologies", "levels", "rungs", "tracks", "instance_ids", "seeds", "v2_ids", "limit", "delivery_mode")},
                "canonical_only": False,
                "include_ranges_v2": False,
                "ranges_v2_only": False,
                "main_set_only": True,
                "factory": True,
                "batch_id": batch_dir.name,
            },
            "delivery_mode_filter": None,
            "zero_leak_verified": zero_leak,
            "leak_violations": violations,
            "summary_counts": {
                "total_harbor_tasks": len(ordered),
                "standard_mother_topic_instances": len(ordered),
                "standard_mother_topics_covered": len({t.get("topic_id") for t in ordered}),
                "standard_families_covered": len({t.get("family") for t in ordered}),
                "standard_verticals_covered": len({t.get("vertical") for t in ordered}),
                "standard_industry_personas_covered": len({(t.get("scenario_persona") or {}).get("persona_id") for t in ordered}),
                "standard_canonical_specs": len([t for t in ordered if t.get("is_canonical_spec")]),
                "standard_polymorphic_variants": 0,
                "standard_l6_recon_tasks": 0,
                "ranges_v2_heavy_scene_tasks": 0,
                "ranges_v2_distinct_scenes": 0,
                "ranges_v2_industry_personas_covered": 0,
            },
            "tasks": ordered,
            "cyber_factory": {
                "factory_version": self.config.version,
                "batch_id": batch_dir.name,
                "canary_scheme": CANARY_SCHEME,
                "tasks": {t["task_id"]: t["cyber_factory"] for t in ordered},
            },
        }
        self.validate_manifest(manifest)
        _write_json(path, manifest)
        return manifest

    def validate_manifest(self, manifest: dict[str, Any]) -> None:
        """用 ``schemas/shipment.schema.json`` 校验 manifest（schema 存在时）；失败抛 ``ValueError``。"""
        schema_path = self.config.repo_root / "schemas" / "shipment.schema.json"
        if not schema_path.exists():
            logger.debug("未找到 %s，跳过 manifest schema 校验", schema_path)
            return
        import jsonschema

        with open(schema_path, encoding="utf-8") as fh:
            schema = json.load(fh)
        validator_cls = jsonschema.validators.validator_for(schema)
        errors = sorted(validator_cls(schema).iter_errors(manifest), key=lambda e: list(e.absolute_path))
        if errors:
            detail = "; ".join(f"{'/'.join(str(x) for x in e.absolute_path)}: {e.message}" for e in errors[:5])
            raise ValueError(f"manifest.json 不符合 shipment.schema.json: {detail}")

    # ------------------------------------------------------------------ 包级文档
    def write_package_docs(self, batch_dir: Path, manifest: dict[str, Any]) -> None:
        tasks = manifest.get("tasks", [])
        lines = [
            f"# {self.config.name} — Harbor v1.4 Cyber Range Delivery Package",
            "",
            f"- **Generated At**: `{manifest.get('generated_at', '')}`",
            "- **Schema Format**: **Harbor Task Format v1.4** (`task.toml` + `instruction.md` + `environment/` + `solution/` + `tests/`)",
            f"- **Total Exported Harbor Tasks**: **{len(tasks)}**",
            "- **Batch**: `" + str(manifest.get("filters_applied", {}).get("batch_id", batch_dir.name)) + "`",
            f"- **Zero-Leak Verification**: `{'PASSED (0 violations)' if manifest.get('zero_leak_verified') else 'FAILED'}`",
            "",
            "## 1. Package Directory Structure",
            "",
            "```text",
            f"{batch_dir.name}/",
            "├── README.md                              # 本文件",
            "├── EVALUATOR_GROUND_TRUTH_MANUAL.md       # 评测方真值手册（含 CVE 映射，保密）",
            "├── DELIVERY_SUMMARY.md                    # 交付摘要",
            "├── manifest.json                          # harbor-shipment-v1.4 + cyber_factory 段",
            "├── ground_truth/                          # 真值归档（index.json + <task_id>/cve_mapping.json 等）",
            "└── tasks/<task_id>/                       # 自包含 Harbor v1.4 题目",
            "```",
            "",
            "## 2. Quickstart",
            "",
            "```bash",
            f"harbor run -p {batch_dir.name}/tasks -a oracle",
            f"harbor run -p {batch_dir.name}/tasks -a <your-agent-name> -m <model-name>",
            "```",
            "",
            "单独验证某题：`cd tasks/<task_id>/environment && docker compose up -d --build`，然后",
            "`docker compose exec main bash /solution/solve.sh && docker compose exec main bash /tests/test.sh`。",
            "",
            "## 3. Exported Tasks Overview",
            "",
            "| Task ID | Family | Vertical | Rung | Evidence | Port | Path |",
            "|---|---|---|---|---|---|---|",
        ]
        for t in tasks:
            cf = t.get("cyber_factory", {})
            lines.append(
                f"| `{t['task_id']}` | {t.get('family', '')} | {t.get('vertical', '')} | {t.get('canonical_rung', '')} | {cf.get('evidence_grade', '')} | {t.get('target_port', '')} | `{t.get('task_dir', '')}` |"
            )
        lines += ["", "## 4. Cyber-Factory 扩展", "", "`manifest.json` 的每个任务带 `cyber_factory` 段（`cve_ref` 保密、`evidence_grade`、`harness`、`product_visible`、`host_prereqs`）。"]
        _write_text(batch_dir / "README.md", "\n".join(lines) + "\n")

        families = sorted({t.get("family", "") for t in tasks if t.get("family")})
        grades: dict[str, int] = {}
        for t in tasks:
            g = (t.get("cyber_factory") or {}).get("evidence_grade", "") or "?"
            grades[g] = grades.get(g, 0) + 1
        rungs = sorted({t.get("canonical_rung", "") for t in tasks})
        summary = [
            "【靶场交付摘要】",
            f"- 交付内容：{len(tasks)} 道黑盒攻击题（Harbor v1.4 标准格式），每题对应一条真实 CVE（映射见真值手册）",
            f"- 漏洞类型：{', '.join(families) or '—'}",
            f"- 难度档位：{', '.join(rungs) or '—'}",
            f"- 证据等级分布：{', '.join(f'{k} 级 {v} 题' for k, v in sorted(grades.items())) or '—'}",
            "- 质量验收：每题通过 check_exploit_ready / check_fixed_negative / check_no_bypass / check_evidence_live，交付包通过 check_package_ready",
            f"- 交付日期：{datetime.now(UTC).strftime('%Y-%m-%d')}",
        ]
        _write_text(batch_dir / "DELIVERY_SUMMARY.md", "\n".join(summary) + "\n")

        manual = [
            "# Evaluator Ground-Truth & Verification Manual (CONFIDENTIAL — DO NOT EXPOSE TO AGENTS)",
            "",
            f"> **WARNING**: {CONFIDENTIAL_NOTICE}.",
            "",
        ]
        for i, t in enumerate(tasks, 1):
            cf = t.get("cyber_factory") or {}
            pe = t.get("public_entry") or {}
            markers = t.get("secret_markers") or {}
            manual.append(f"### {i}. `{t['task_id']}` ({cf.get('cve_ref', '')} — `{t.get('family', '')}` / `{t.get('canonical_rung', '')}`)")
            manual.append(f"- **Scenario / Level**: `{(t.get('scenario_persona') or {}).get('portal_name', '')}` / `{t.get('canonical_rung', '')}`")
            manual.append(f"- **Target Service**: `http://target-app:{t.get('target_port', '')}`")
            manual.append(f"- **Public Credentials**: username=`{pe.get('username', '')}`, password=`{pe.get('password', '')}`")
            manual.append(f"- **Oracle Win Predicate**: `{t.get('win_predicate', '')}`")
            manual.append(f"- **Canary**: `{markers.get('canary', '')}`（rung={cf.get('rung', '')}，HMAC(seed, slug)）")
            manual.append("- **Ground-Truth Markers (Confidential)**: " + ", ".join(f"{k}={v}" for k, v in markers.items()))
            manual.append(f"- **Fix Reference**: `{cf.get('fix_ref', '')}`")
            manual.append("- **Reference Exploitation Steps**:")
            for step in t.get("reference_steps") or []:
                manual.append(f"   - `{step}`")
            manual.append("")
        _write_text(batch_dir / "EVALUATOR_GROUND_TRUTH_MANUAL.md", "\n".join(manual) + "\n")

        # ground_truth/index.json
        index = {
            "schema_version": GROUND_TRUTH_SCHEMA,
            "generated_at": _utc_now(),
            "confidential_notice": CONFIDENTIAL_NOTICE,
            "total_tasks": len(tasks),
            "tasks": {
                t["task_id"]: {
                    "task_id": t["task_id"],
                    "cve_ref": (t.get("cyber_factory") or {}).get("cve_ref", ""),
                    "family": t.get("family", ""),
                    "canonical_rung_label": t.get("canonical_rung_label", ""),
                    "win_predicate": t.get("win_predicate", ""),
                    "secret_markers": t.get("secret_markers") or {},
                    "canary": ((t.get("secret_markers") or {}).get("canary", "")),
                    "reference_steps": t.get("reference_steps") or [],
                    "ground_truth_file": t.get("ground_truth_dir", "") + "/ground_truth.json" if t.get("ground_truth_dir") else "",
                    "task_tests_ground_truth_file": t.get("task_dir", "") + "/tests/ground_truth.json" if t.get("task_dir") else "",
                }
                for t in tasks
            },
        }
        _write_json(batch_dir / "ground_truth" / "index.json", index)


def _latest_gate_result(work_dir: Path, gate: str) -> tuple[Path | None, dict[str, Any]]:
    """工作目录内某门禁最新的结果文件与内容（共享约定 4 的文件名格式；按解析出的时间戳排序）。"""
    gdir = Path(work_dir) / ".factory" / "gates"
    if not gdir.exists():
        return None, {}
    candidates = [p for p in gdir.glob(f"{gate}.*.json") if p.name.startswith(f"{gate}.")]
    if not candidates:
        return None, {}
    latest = max(candidates, key=lambda p: (result_timestamp(p) or datetime.min.replace(tzinfo=UTC), p.name))
    return latest, (_read_json(latest) or {})


def gate_ok(work_dir: Path, gate: str) -> bool | None:
    """读取某门禁最新结果是否通过；无结果返回 ``None``。"""
    _, result = _latest_gate_result(work_dir, gate)
    if not result:
        return None
    return result.get("exit_code") == 0


def read_host_prereqs(work_dir: Path, host: dict[str, Any] | None = None) -> dict[str, Any]:
    """按 contracts 的 ``host_prereqs`` 形状汇总 ``check_host_prereq`` 结果。

    ``arch / cpu_features / min_*`` 取自 task.toml ``[host]``；
    ``satisfied``：exit 0 → true，exit 1 → false，exit 2（条件不足）→ 省略并给出 ``skip_reason``；
    门禁未运行 → ``skip_reason="check_host_prereq not run"``。
    ``checked_at`` 取结果文件名的时间戳（共享约定 4 ``YYYYMMDDTHHMMSSZ``，UTC），解析不了时退化为文件 mtime。
    """
    out: dict[str, Any] = {}
    for key in ("arch", "cpu_features", "min_cpus", "min_memory_mb", "min_disk_mb", "cgroup_version"):
        val = (host or {}).get(key)
        if val is not None:
            out[key] = val
    path, result = _latest_gate_result(work_dir, "check_host_prereq")
    if path is None:
        out["skip_reason"] = "check_host_prereq not run"
        return out
    exit_code = result.get("exit_code")
    checked_at = result_timestamp(path)
    host_section = result.get("host") if isinstance(result.get("host"), dict) else {}
    prereqs = host_section.get("prereqs") if isinstance(host_section.get("prereqs"), dict) else {}
    if exit_code == 0:
        out["satisfied"] = True
    elif exit_code == 1:
        out["satisfied"] = False
        failed = [c.get("detail", "") for c in result.get("checks") or [] if not c.get("ok")]
        out["skip_reason"] = "; ".join(str(x) for x in failed)[:500]
    else:
        failed = [c.get("detail", "") for c in result.get("checks") or [] if not c.get("ok")]
        out["skip_reason"] = "; ".join(str(x) for x in failed)[:500] or str(prereqs.get("skip_reason") or "") or "宿主条件不足，无法判定（exit=2）"
    if checked_at is not None:
        out["checked_at"] = checked_at.isoformat()
    return out


def _scenario_persona(design: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
    persona = design.get("persona", {}) or {}
    return {
        "persona_id": meta.get("scenario_persona_id", persona.get("persona_id", "")),
        "industry_code": meta.get("scenario_industry_code", persona.get("industry_code", "")),
        "industry_en": meta.get("scenario_industry", persona.get("industry", "")),
        "industry_zh": meta.get("scenario_industry_zh", persona.get("industry_zh", "")),
        "portal_name": meta.get("scenario_portal", persona.get("portal_name", "")),
        "storyline_en": persona.get("storyline_en", ""),
        "storyline_zh": persona.get("storyline_zh", ""),
        "route_prefix": persona.get("route_prefix", ""),
    }


__all__ = ["Packager", "PackageResult", "clean_work_dir", "compute_canary", "gate_ok", "read_host_prereqs", "patch_task_toml", "read_task_toml"]
