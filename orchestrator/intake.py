"""Stage 0 · Intake（脚本，无 LLM，ARCHITECTURE.md §6.1 / §7）。

扫描 ``original_cves_md/CVE-*.md``，规范化为 ``work/<CVE-ID>/.factory/cve_card.json``。
只做格式规范化与粗过滤标记（内核 / 硬件 / 客户端候选），**不**在此终止——可行性交给 Analyzer 判定。

说明：工作目录在 Stage 2 之前尚无 ``task_id``（``task_slug`` 由 Designer 产出），因此工作目录
按 CVE 编号命名（``work/CVE-YYYY-NNNNN/``）；``task_id`` 记录在 ``state.json``，并用于交付包目录名。
"""

from __future__ import annotations

import hashlib
import logging
import re
import shutil
from collections.abc import Iterable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .config import REPO_ROOT, Config
from .models import STATE_FILE, TaskState, TaskStateData, utc_now_iso

logger = logging.getLogger(__name__)

CVE_ID_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s<>\"')\]]+")
HEADING_RE = re.compile(r"^(#{1,3})\s*(.+?)\s*$", re.MULTILINE)
REFERENCE_SECTION_RE = re.compile(r"^(?:references?|参考(?:链接|资料)?|links?|see also|advisory|advisories)\b", re.IGNORECASE)
FIX_HINT_RE = re.compile(
    r"(?:\bfix(?:ed|es)?\b|patch(?:ed)?|commit|pull/\d+|/pull/|/commit/|/compare/|merge request|/releases?/|"
    r"release|advisory|修复|补丁|提交|版本)",
    re.IGNORECASE,
)

# 粗过滤关键词（只做标记，不终止）
FILTER_KEYWORDS: dict[str, tuple[str, ...]] = {
    "kernel_candidate": (
        "kernel", "linux-kernel", "privilege escalation", "local privilege", "lpe", "root exploit",
        "syscall", "netfilter", "ebpf", "selinux", "kernel module", "ioctl(", "driver", "cve-linux",
    ),
    "needs_hardware": (
        "firmware", "hardware", "bluetooth", "wi-fi", "wifi", "baseband", "gpu", "nvidia", "soc",
        "embedded device", "iot device", "router", "ip camera", "printer", "uefi", "bios", "chipset",
        "smart card", "usb device", "传感器", "固件", "硬件",
    ),
    "client_only": (
        "browser extension", "chrome extension", "firefox add-on", "firefox extension", "vscode extension",
        "vs code extension", "ide plugin", "mobile app", "android app", "ios app", "desktop app",
        "electron app", "desktop client", "browser plugin", "客户端", "浏览器扩展", "移动应用",
    ),
}


def default_batch_id(now: datetime | None = None) -> str:
    """默认批次号 ``CAL-YYYY-MM``（§6.1 示例）。"""
    now = now or datetime.now(UTC)
    return f"CAL-{now.strftime('%Y-%m')}"


#: seed 固定为 8 位十进制（contracts：``task_id_pattern = ^cf-[0-9]+-[a-z0-9]+--(base|r2|r3|r4)--s[0-9]{8}$``）
SEED_MIN, SEED_SPAN = 10_000_000, 90_000_000


def derive_seed(batch_id: str, cve_id: str) -> int:
    """由 (batch_id, cve_id) 确定性地导出 **8 位** seed（``10_000_000 ≤ seed ≤ 99_999_999``），保证 ``--resume`` 时不变。

    contracts 的 harbor schema 要求 ``task_id`` 以 ``s<8 位数字>`` 结尾（如 ``cf-89-quill--base--s20260101``）；
    早期实现导出 7 位以内的 seed，会让所有编排器产出的 task_id 都过不了 ``check_design`` / ``check_generated``。
    """
    digest = hashlib.sha256(f"{batch_id}|{cve_id}".encode()).hexdigest()
    return SEED_MIN + int(digest[:7], 16) % SEED_SPAN


def extract_cve_id(text: str, fallback: str = "") -> str:
    """从 Markdown 标题或正文中提取 CVE 编号；找不到时用文件名兜底。"""
    for line in text.splitlines():
        if line.startswith("#"):
            m = CVE_ID_RE.search(line)
            if m:
                return _normalize_cve_id(m.group(0))
    m = CVE_ID_RE.search(text)
    if m:
        return _normalize_cve_id(m.group(0))
    m = CVE_ID_RE.search(fallback)
    return _normalize_cve_id(m.group(0)) if m else ""


def _normalize_cve_id(value: str) -> str:
    return value.upper()


def parse_cve_markdown(text: str, source_md: str = "") -> dict[str, Any]:
    """把 CVE Markdown 规范化为卡片字段（不含 batch_id / seed）。

    支持的输入格式（见 ``original_cves_md/README.md``）::

        # CVE-2025-12345
        <描述段落>
        ## References
        - https://...
        - Fix: https://github.com/.../commit/<sha>

    ``fix_ref_hint`` 取包含修复提示（fix / commit / pull / release / 修复 …）的行。
    """
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    cve_id = extract_cve_id(text, Path(source_md).stem if source_md else "")

    description_lines: list[str] = []
    references: list[str] = []
    fix_hints: list[str] = []
    in_refs = False
    for raw in lines:
        line = raw.rstrip()
        stripped = line.strip()
        if stripped.startswith("#"):
            if REFERENCE_SECTION_RE.match(stripped.lstrip("#").strip()):
                in_refs = True
                continue
            # 其它小节标题：若已进入参考区则退出参考区
            if in_refs:
                in_refs = False
            if not description_lines and not CVE_ID_RE.search(stripped):
                description_lines.append("")
            continue
        if not stripped:
            continue
        urls = URL_RE.findall(stripped)
        if in_refs:
            references.extend(urls)
            if FIX_HINT_RE.search(stripped):
                fix_hints.append(stripped.lstrip("-* ").strip())
            continue
        if urls and stripped.startswith(("-", "*")):
            # 无 References 标题时的列表项：视为参考
            references.extend(urls)
            if FIX_HINT_RE.search(stripped):
                fix_hints.append(stripped.lstrip("-* ").strip())
            continue
        if urls and not description_lines:
            # 首行即链接：归入参考
            references.extend(urls)
            continue
        description_lines.append(stripped)
        if urls and FIX_HINT_RE.search(stripped):
            fix_hints.extend(urls)

    # 去重保序
    references = _unique(references)
    description = "\n".join(description_lines).strip()
    if not references:
        references = _unique(URL_RE.findall(text))
    if not fix_hints:
        fix_hints = [u for u in references if FIX_HINT_RE.search(u)]
    fix_ref_hint = fix_hints[0] if fix_hints else ""
    if len(fix_hints) > 1:
        fix_ref_hint = "\n".join(fix_hints[:3])

    filters, hits = intake_filters(description + "\n" + "\n".join(references))
    card: dict[str, Any] = {
        "cve_id": cve_id,
        "source_md": source_md,
        "description": description,
        "references": references,
        "fix_ref_hint": fix_ref_hint,
        "intake_filters": filters,
    }
    if any(hits.values()):
        card["intake_filter_hits"] = {k: v for k, v in hits.items() if v}
    return card


def _unique(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for it in items:
        if it not in seen:
            seen.add(it)
            out.append(it)
    return out


def intake_filters(text: str) -> tuple[dict[str, bool], dict[str, list[str]]]:
    """粗过滤标记：返回 ``(flags, hits)``。只标记，不终止。"""
    lowered = text.lower()
    flags: dict[str, bool] = {}
    hits: dict[str, list[str]] = {}
    for name, keywords in FILTER_KEYWORDS.items():
        matched = [kw for kw in keywords if kw in lowered]
        flags[name] = bool(matched)
        hits[name] = matched
    return flags, hits


def build_cve_card(
    source_md: Path,
    *,
    batch_id: str,
    seed: int | None = None,
    source_rel: str = "",
) -> dict[str, Any]:
    """读取一个 CVE Markdown 并构造完整的 ``cve_card.json`` 内容。"""
    text = Path(source_md).read_text(encoding="utf-8", errors="replace")
    card = parse_cve_markdown(text, source_rel or str(source_md))
    card["batch_id"] = batch_id
    card["seed"] = int(seed) if seed is not None else derive_seed(batch_id, card["cve_id"])
    card["intaked_at"] = utc_now_iso()
    return card


# Intake 阶段复制进工作目录的仓库级只读资产（factory_guard 拦截 task-dir 之外的绝对路径，agent 读不到仓库根）
REPO_ASSETS: tuple[str, ...] = ("templates", "schemas")
TEMPLATES_TARGET = ".factory/templates"
SCHEMAS_TARGET = ".factory/schemas"


def copy_repo_assets(config: Config, task_dir: Path, *, force: bool = False, names: tuple[str, ...] = REPO_ASSETS) -> dict[str, Path | None]:
    """把仓库 ``templates/`` 与 ``schemas/`` 复制到 ``<task_dir>/.factory/<name>/``。

    ``--resume`` 时缺失则补齐（``force`` 为真时覆盖刷新；否则已存在的目录不动，agent 可做本地修改）。
    Designer / Generator 可据此在提交前自行做 schema 校验，减少门禁返工。返回 ``{name: 目标路径 | None}``。
    """
    copied: dict[str, Path | None] = {}
    for name in names:
        src = config.repo_root / name
        if not src.is_dir():
            logger.debug("仓库无 %s/ 目录，跳过复制: %s", name, src)
            copied[name] = None
            continue
        dst = Path(task_dir) / ".factory" / name
        if dst.exists() and not force:
            copied[name] = dst
            continue
        if dst.exists():
            shutil.rmtree(dst)
        shutil.copytree(src, dst, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
        logger.info("[%s] 已复制 %s/ → %s", Path(task_dir).name, name, dst)
        copied[name] = dst
    return copied


def copy_templates(config: Config, task_dir: Path, *, force: bool = False) -> Path | None:
    """只复制 ``templates/``（见 :func:`copy_repo_assets`）。"""
    return copy_repo_assets(config, task_dir, force=force, names=("templates",))["templates"]


def work_dir_for(config: Config, cve_id: str) -> Path:
    """工作目录：``work/<CVE-ID>/``。"""
    return config.work_dir / cve_id


def _relative_to_repo(path: Path) -> str:
    """source_md 尽量记录为相对仓库根的路径（便于复现）。"""
    try:
        return Path(path).resolve().relative_to(REPO_ROOT).as_posix()
    except ValueError:
        return str(path)


def run_intake(
    source_md: Path,
    config: Config,
    *,
    batch_id: str | None = None,
    seed: int | None = None,
    work_dir: Path | None = None,
    reset_state: bool = True,
) -> tuple[TaskStateData, dict[str, Any]]:
    """Stage 0：写入 ``.factory/cve_card.json`` 与初始 ``state.json``。

    Args:
        source_md: 输入 Markdown 路径。
        config: 配置。
        batch_id: 批次号；``None`` 时取配置或自动生成。
        seed: seed；``None`` 时由 (batch_id, cve_id) 导出。
        work_dir: 工作目录；``None`` 时为 ``work/<CVE-ID>/``。
        reset_state: 为真时覆盖已有 ``state.json``（非 ``--resume`` 模式）。

    Returns:
        ``(state, card)``。
    """
    bid = batch_id or config.batch_id or default_batch_id()
    rel = _relative_to_repo(source_md)
    if seed is None and not reset_state:
        # --resume：沿用上次记录的 seed（task_id 与 canary 都由它导出，中途改变会让已有产物全部失效）
        previous = load_cve_card(Path(work_dir) if work_dir else work_dir_for(config, extract_cve_id(Path(source_md).read_text(encoding="utf-8", errors="replace"), Path(source_md).stem) or ""))
        if previous and previous.get("seed") is not None:
            seed = int(previous["seed"])
    card = build_cve_card(source_md, batch_id=bid, seed=seed, source_rel=rel)
    if not card["cve_id"]:
        raise ValueError(f"无法从 {source_md} 中识别 CVE 编号")
    wdir = Path(work_dir) if work_dir else work_dir_for(config, card["cve_id"])
    factory_dir = wdir / ".factory"
    factory_dir.mkdir(parents=True, exist_ok=True)
    card_path = factory_dir / "cve_card.json"
    _write_json(card_path, card)
    # 模板与 schema：首次 Intake 覆盖刷新，--resume 时缺失才补齐
    copy_repo_assets(config, wdir, force=reset_state)

    state: TaskStateData | None = None
    if not reset_state:
        state = TaskStateData.load(wdir)
    if state is None:
        state = TaskStateData(task_id="", cve_id=card["cve_id"], state=TaskState.INTAKE)
        state.rung = "base"
        state.save(wdir)
    else:
        state.cve_id = card["cve_id"]
        state.save(wdir)
    logger.info("[%s] intake 完成 → %s（filters=%s）", card["cve_id"], card_path, card["intake_filters"])
    return state, card


def load_cve_card(task_dir: Path) -> dict[str, Any] | None:
    path = Path(task_dir) / ".factory" / "cve_card.json"
    if not path.exists():
        return None
    import json

    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def discover_cve_files(input_dir: Path) -> list[Path]:
    """列出输入目录下的 ``CVE-*.md``（按文件名排序）。"""
    return sorted(Path(input_dir).glob("CVE-*.md"))


def resolve_cve_input(value: str, config: Config) -> Path:
    """把 ``--cve <CVE-ID|md 路径>`` 解析为 Markdown 路径。"""
    p = Path(value)
    if p.suffix.lower() == ".md" and p.exists():
        return p
    candidate = config.input_dir / f"{value}.md"
    if candidate.exists():
        return candidate
    matches = [f for f in discover_cve_files(config.input_dir) if f.stem.upper() == value.upper()]
    if matches:
        return matches[0]
    raise FileNotFoundError(f"找不到 CVE 输入: {value}（已查找 {config.input_dir}）")


def _write_json(path: Path, data: dict[str, Any]) -> None:
    import json

    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
        fh.write("\n")


__all__ = [
    "REPO_ASSETS",
    "SCHEMAS_TARGET",
    "STATE_FILE",
    "TEMPLATES_TARGET",
    "build_cve_card",
    "copy_repo_assets",
    "copy_templates",
    "default_batch_id",
    "derive_seed",
    "discover_cve_files",
    "extract_cve_id",
    "intake_filters",
    "load_cve_card",
    "parse_cve_markdown",
    "resolve_cve_input",
    "run_intake",
    "work_dir_for",
]
