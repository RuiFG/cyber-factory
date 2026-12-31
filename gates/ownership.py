"""``.factory/ownership.json`` 的只读解析：文件 → 创建者 agent，以及"对外响应里的命中路径 → 题目目录里的文件"的映射。

供 ``check_zero_leak``（命中文件按创建者路由）与 ``check_instruction_solvable``（失败步骤按 surface / 归属路由）共用。
work 模式才存在 ``ownership.json``；package 模式与旧结果一律回退到门禁自带的缺省 owner。
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from gates.common import TaskContext, is_text_file

#: 解析 served_root / overlay 文件时不进入的目录（依赖、缓存、版本库）
SKIP_DIRS = ("node_modules", ".git", "__pycache__", ".venv", "venv", "dist", "build")


@dataclass(frozen=True)
class FileOwner:
    rel: str
    source_agent: str
    last_edit_agent: str


def load_ownership(task_dir: Path) -> dict[str, dict[str, Any]]:
    """``ownership.json`` 的 ``files`` 映射（相对路径 → 归属记录）；缺失或无法解析时返回空字典。"""
    path = task_dir / ".factory" / "ownership.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    files = data.get("files") if isinstance(data, dict) else None
    return dict(files) if isinstance(files, dict) else {}


def owner_of(ownership: dict[str, dict[str, Any]], rel: Path | str) -> FileOwner | None:
    """某个相对路径的创建者（``source_agent``）；归表里没有这个文件时返回 ``None``。"""
    key = str(rel).replace("\\", "/")
    rec = ownership.get(key)
    if isinstance(rec, dict) and rec.get("source_agent"):
        return FileOwner(key, str(rec["source_agent"]), str(rec.get("last_edit_agent") or rec["source_agent"]))
    return None


def ownership_owner(ctx: TaskContext, rel: Path | str) -> str | None:
    """``TaskContext`` 版：work 模式按 ownership.json 取创建者；其它情况 ``None``。"""
    if ctx.mode != "work":
        return None
    fo = owner_of(load_ownership(ctx.task_dir), rel)
    return fo.source_agent if fo else None


def served_root_dir(ctx: TaskContext) -> Path | None:
    """``design.reskin.served_root``（相对题目目录）解析后的目录；未声明、越界或不存在时返回 ``None``。"""
    design = ctx.design()
    if not design:
        return None
    reskin = design.get("reskin")
    raw = reskin.get("served_root") if isinstance(reskin, dict) else None
    if not isinstance(raw, str) or not raw.strip():
        return None
    candidate = (ctx.task_dir / raw.strip()).resolve()
    try:
        candidate.relative_to(ctx.task_dir.resolve())
    except ValueError:
        return None
    return candidate if candidate.is_dir() else None


def _walk_files(root: Path, *, max_files: int) -> list[Path]:
    out: list[Path] = []
    for p in sorted(root.rglob("*")):
        if any(part in SKIP_DIRS for part in p.relative_to(root).parts[:-1]):
            continue
        if p.is_file():
            out.append(p)
            if len(out) >= max_files:
                break
    return out


def served_file_for_path(ctx: TaskContext, url_path: str, *, derived: bool = False) -> Path | None:
    """对外响应的 URL 路径对应的题目目录文件（用于按创建者路由）。

    1. 声明了 ``served_root``：``served_root/<path>``；
    2. overlay：``environment/target-app/overlay/<path>``（overlay 里的文件会被 COPY 进镜像）；
    3. 仅对门禁派生基线的文件型路径（``/README.md`` / ``/OPERATIONS.md`` 这类带扩展名的文档名）：在
       ``environment/target-app/`` 下按相对路径后缀查找唯一匹配（排除 node_modules 等），这样 Designer 尚未声明
       ``served_root`` 时也能把 ``/OPERATIONS.md`` 映射回 ``environment/target-app/src/OPERATIONS.md``。
    API 路径（``/api/version``）不会被映射到源码文件——它们不是文件。
    """
    rel = "/" + str(url_path or "").split("?", 1)[0].lstrip("/")
    task_dir = ctx.task_dir
    root = served_root_dir(ctx)
    if root is not None:
        cand = (root / rel.lstrip("/")).resolve()
        try:
            cand.relative_to(root)
        except ValueError:
            cand = None  # type: ignore[assignment]
        if cand is not None and cand.is_file():
            return cand
    overlay = task_dir / "environment" / "target-app" / "overlay"
    cand = overlay / rel.lstrip("/")
    if cand.is_file():
        return cand
    if not derived or "." not in rel.rsplit("/", 1)[-1]:
        return None
    app = task_dir / "environment" / "target-app"
    if not app.is_dir():
        return None
    suffix = rel.lstrip("/")
    matches = [p for p in _walk_files(app, max_files=20000) if p.relative_to(app).as_posix().endswith("/" + suffix)
               or p.relative_to(app).as_posix() == suffix]
    return matches[0] if len(matches) == 1 else None


def owner_for_response_path(ctx: TaskContext, url_path: str, *, derived: bool = False) -> FileOwner | None:
    """响应路径能映射到题目文件且文件在归表里时，返回其创建者；否则 ``None``（调用方回退到缺省 owner）。"""
    if ctx.mode != "work":
        return None
    path = served_file_for_path(ctx, url_path, derived=derived)
    if path is None:
        return None
    try:
        rel = path.resolve().relative_to(ctx.task_dir.resolve()).as_posix()
    except ValueError:
        return None
    return owner_of(load_ownership(ctx.task_dir), rel)


def top_level_text_files(root: Path, limit: int = 20) -> list[Path]:
    """served_root 顶层的文本文件（不递归），按文件名排序，最多 ``limit`` 个。"""
    if not root.is_dir():
        return []
    files = [p for p in sorted(root.iterdir()) if p.is_file() and is_text_file(p)]
    return files[:limit]


__all__ = [
    "SKIP_DIRS",
    "FileOwner",
    "load_ownership",
    "owner_of",
    "ownership_owner",
    "served_root_dir",
    "served_file_for_path",
    "owner_for_response_path",
    "top_level_text_files",
]
