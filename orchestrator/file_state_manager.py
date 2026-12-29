"""文件归属表（适配自上游 ``reference/cve-factory/orchestrator/file_state_manager.py``，MIT）。

``.factory/ownership.json``：工作目录内文件 → 创建者 agent（``source_agent``）与最后修改者
（``last_edit_agent``）。编排器在每轮 ``settled`` 之后调用 :meth:`FileStateManager.update_after_settled`，
根据新增 / 修改的文件更新归属；``pause`` 反馈据此找到 ``target_file`` 的创建者（§10 反馈路由）。

与上游的差异：

- 状态文件改为 ``.factory/ownership.json``（上游为 ``.agent_state/file_states.json``）；
- 跟踪范围从上游的 4 个文件 + 2 个目录扩展为**整个工作目录**（排除 ``.factory/agents``、
  ``.factory/gates``、``task-deps/`` 源码树、缓存目录等），用内容哈希而非 mtime 判断修改；
- ``AgentType`` 使用本地定义（:mod:`orchestrator.models`）；
- 新增 :meth:`FileStateManager.snapshot_fingerprint`，为 ``--resume`` 提供阶段文件哈希快照；
- 去掉上游的语法校验与 ``.logs/`` 备份（门禁脚本已覆盖）。
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import AgentType, utc_now_iso

logger = logging.getLogger(__name__)

OWNERSHIP_FILE = ".factory/ownership.json"

# 不跟踪的路径（相对工作目录，使用正斜杠；目录以 "/" 结尾表示前缀）
EXCLUDED_PATHS: tuple[str, ...] = (
    ".factory/agents/",
    ".factory/gates/",
    ".factory/templates/",  # 仓库模板 / schema 的只读副本（Intake 复制），不参与归属与指纹
    ".factory/schemas/",
    ".factory/ownership.json",
    ".factory/state.json",
    ".factory/research/task-deps/",
    "task-deps/",
    "__pycache__/",
    ".git/",
    "node_modules/",
    ".pytest_cache/",
    ".mypy_cache/",
    ".ruff_cache/",
    "rungs/",  # 变体目录单独由 rung 归属规则处理（Hardener）
)
EXCLUDED_SUFFIXES: tuple[str, ...] = (".pyc", ".pyo", ".swp", ".tmp")

# 参与指纹但不算归属的文件（ Judger 评审记录等）
FINGERPRINT_EXTRA_GLOBS: tuple[str, ...] = (".factory/agents/*/plan.json",)

_HASH_CACHE: dict[tuple[str, int, int, int, int], str] = {}


def _is_excluded(rel: str) -> bool:
    if rel.endswith(EXCLUDED_SUFFIXES):
        return True
    for ex in EXCLUDED_PATHS:
        if ex.endswith("/"):
            if rel.startswith(ex):
                return True
        elif rel == ex:
            return True
    return False


def hash_file(path: Path) -> str:
    """文件内容 SHA-256（按 (path, size, mtime) 缓存，避免重复计算）。"""
    try:
        st = path.stat()
    except OSError:
        return ""
    # 键含 ctime 与 inode：同尺寸改写若落在同一个 mtime 刻度内，inode / ctime 变化仍能使命中失效
    key = (str(path), st.st_size, st.st_mtime_ns, getattr(st, "st_ctime_ns", 0), getattr(st, "st_ino", 0))
    cached = _HASH_CACHE.get(key)
    if cached:
        return cached
    h = hashlib.sha256()
    try:
        with open(path, "rb") as fh:
            for chunk in iter(lambda: fh.read(1 << 20), b""):
                h.update(chunk)
    except OSError as exc:
        logger.debug("读取文件失败 %s: %s", path, exc)
        return ""
    digest = h.hexdigest()
    _HASH_CACHE[key] = digest
    return digest


def iter_tracked_files(working_dir: Path) -> Iterable[Path]:
    """遍历工作目录内需要跟踪的文件。"""
    working_dir = Path(working_dir)
    if not working_dir.exists():
        return
    for root, dirs, files in os.walk(working_dir):
        root_rel = Path(root).relative_to(working_dir).as_posix()
        # 原地裁剪目录列表，避免进入被排除目录
        dirs[:] = sorted(d for d in dirs if not _is_excluded(f"{root_rel}/{d}/" if root_rel != "." else f"{d}/"))
        for name in sorted(files):
            rel = f"{root_rel}/{name}" if root_rel != "." else name
            if _is_excluded(rel):
                continue
            yield Path(root) / name


@dataclass
class FileModification:
    """一次文件修改事件。"""

    agent: str
    time: str
    action: str  # created | modified | deleted


@dataclass
class FileState:
    """一个文件的完整归属状态。"""

    source_agent: str  # 创建者
    last_edit_agent: str
    created_time: str
    last_edit_time: str
    modifications: list[FileModification] = field(default_factory=list)
    sha256: str = ""
    size: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_agent": self.source_agent,
            "last_edit_agent": self.last_edit_agent,
            "created_time": self.created_time,
            "last_edit_time": self.last_edit_time,
            "sha256": self.sha256,
            "size": self.size,
            "modifications": [
                {"agent": m.agent, "time": m.time, "action": m.action} for m in self.modifications
            ],
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> FileState:
        return cls(
            source_agent=str(d["source_agent"]),
            last_edit_agent=str(d.get("last_edit_agent", d["source_agent"])),
            created_time=str(d.get("created_time", "")),
            last_edit_time=str(d.get("last_edit_time", "")),
            modifications=[
                FileModification(agent=str(m.get("agent", "")), time=str(m.get("time", "")), action=str(m.get("action", "modified")))
                for m in d.get("modifications", [])
                if isinstance(m, dict)
            ],
            sha256=str(d.get("sha256", "")),
            size=int(d.get("size", 0)),
        )


class FileStateManager:
    """维护 ``ownership.json``。"""

    STATE_VERSION = 1

    def __init__(self, working_dir: Path, state_file: Path | None = None):
        self.working_dir = Path(working_dir)
        self.state_file = Path(state_file) if state_file else self.working_dir / OWNERSHIP_FILE
        self.file_states: dict[str, FileState] = {}
        self._load()

    # ------------------------------------------------------------------ 持久化
    def _load(self) -> None:
        if not self.state_file.exists():
            return
        try:
            with open(self.state_file, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("读取 ownership.json 失败 %s: %s", self.state_file, exc)
            return
        files = data.get("files", data) if isinstance(data, dict) else {}
        for path, state_data in files.items():
            if isinstance(state_data, dict) and "source_agent" in state_data:
                self.file_states[str(path)] = FileState.from_dict(state_data)

    def save(self) -> Path:
        payload = {
            "version": self.STATE_VERSION,
            "updated_at": utc_now_iso(),
            "files": {path: st.to_dict() for path, st in sorted(self.file_states.items())},
        }
        self.state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.state_file.with_suffix(".json.tmp")
        with open(tmp, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(payload, fh, ensure_ascii=False, indent=2)
            fh.write("\n")
        tmp.replace(self.state_file)
        return self.state_file

    # ------------------------------------------------------------------ 更新
    def update_after_settled(self, agent: AgentType | str) -> list[str]:
        """某 agent 一轮 ``settled`` 后扫描工作目录，更新归属。

        新增文件 → 创建者为该 agent；内容哈希变化的文件 → ``last_edit_agent`` 更新（创建者不变）；
        已删除的文件从归属表移除。返回本次新增或修改的相对路径。
        """
        agent_name = agent.value if isinstance(agent, AgentType) else str(agent)
        now = utc_now_iso()
        changed: list[str] = []
        seen: set[str] = set()
        for path in iter_tracked_files(self.working_dir):
            rel = path.relative_to(self.working_dir).as_posix()
            seen.add(rel)
            digest = hash_file(path)
            try:
                size = path.stat().st_size
            except OSError:
                continue
            state = self.file_states.get(rel)
            if state is None:
                self.file_states[rel] = FileState(
                    source_agent=agent_name,
                    last_edit_agent=agent_name,
                    created_time=now,
                    last_edit_time=now,
                    modifications=[FileModification(agent=agent_name, time=now, action="created")],
                    sha256=digest,
                    size=size,
                )
                changed.append(rel)
            elif digest != state.sha256 or size != state.size:
                state.last_edit_agent = agent_name
                state.last_edit_time = now
                state.sha256 = digest
                state.size = size
                state.modifications.append(FileModification(agent=agent_name, time=now, action="modified"))
                changed.append(rel)
        for rel in list(self.file_states):
            if rel not in seen:
                st = self.file_states.pop(rel)
                logger.debug("文件已删除，移出归属表: %s（原创建者 %s）", rel, st.source_agent)
        if changed:
            logger.info("[%s] 归属更新 %d 个文件: %s", self.working_dir.name, len(changed), ", ".join(changed[:10]))
        self.save()
        return changed

    # ------------------------------------------------------------------ 查询
    @staticmethod
    def _norm(name: str) -> str:
        name = str(name).strip().replace("\\", "/")
        while name.startswith("./"):
            name = name[2:]
        return name

    def find_state(self, file_name: str) -> FileState | None:
        name = self._norm(file_name)
        if not name:
            return None
        if name in self.file_states:
            return self.file_states[name]
        # 后缀匹配：owner_hint 可能省略目录（如 "Dockerfile"）或带目录（如 "environment/Dockerfile"）
        for path, state in self.file_states.items():
            if path.endswith("/" + name) or name.endswith("/" + path):
                return state
        # 目录前缀：取该目录下多数文件的创建者
        owner = self._majority_owner(name)
        if owner:
            for state in self.file_states.values():
                if state.source_agent == owner:
                    return state
        return None

    def _majority_owner(self, prefix: str) -> str | None:
        prefix = prefix if prefix.endswith("/") else prefix + "/"
        counts: dict[str, int] = {}
        for path, state in self.file_states.items():
            if path.startswith(prefix):
                counts[state.source_agent] = counts.get(state.source_agent, 0) + 1
        if not counts:
            return None
        return max(counts.items(), key=lambda kv: kv[1])[0]

    def find_owner(self, file_name: str) -> AgentType | None:
        """找到文件（或目录前缀 / 后缀匹配的文件）的创建者；找不到返回 ``None``。"""
        state = self.find_state(file_name)
        if state is None:
            return None
        try:
            return AgentType(state.source_agent)
        except ValueError:
            return None

    def get_agent_files(self, agent: AgentType | str) -> list[str]:
        agent_name = agent.value if isinstance(agent, AgentType) else str(agent)
        return [path for path, st in self.file_states.items() if st.source_agent == agent_name]

    def owners(self) -> dict[str, str]:
        """精简视图：文件 → 创建者（供报告与调试）。"""
        return {path: st.source_agent for path, st in sorted(self.file_states.items())}

    # ------------------------------------------------------------------ 指纹
    def snapshot_fingerprint(self) -> str:
        """工作目录关键文件的内容哈希快照（用于 ``--resume`` 复用门禁结果）。

        覆盖所有被跟踪文件以及 ``.factory/agents/*/plan.json``；文件未变则指纹不变。
        """
        h = hashlib.sha256()
        entries: list[tuple[str, str]] = []
        for path in iter_tracked_files(self.working_dir):
            rel = path.relative_to(self.working_dir).as_posix()
            entries.append((rel, hash_file(path)))
        for pattern in FINGERPRINT_EXTRA_GLOBS:
            for path in sorted(self.working_dir.glob(pattern)):
                rel = path.relative_to(self.working_dir).as_posix()
                entries.append((rel, hash_file(path)))
        for rel, digest in sorted(entries):
            h.update(rel.encode("utf-8"))
            h.update(b"\0")
            h.update(digest.encode("ascii"))
            h.update(b"\n")
        return h.hexdigest()

    # ------------------------------------------------------------------ 兼容
    def export_summary(self) -> dict[str, Any]:
        summary: dict[str, Any] = {"total_files": len(self.file_states), "agents": {}, "files": {}}
        for path, state in self.file_states.items():
            agent = state.source_agent
            bucket = summary["agents"].setdefault(agent, {"created_files": 0, "modified_files": 0})
            bucket["created_files"] += 1
            for mod in state.modifications:
                if mod.action == "modified" and mod.agent != agent:
                    other = summary["agents"].setdefault(mod.agent, {"created_files": 0, "modified_files": 0})
                    other["modified_files"] += 1
            summary["files"][path] = {
                "source_agent": state.source_agent,
                "last_edit_agent": state.last_edit_agent,
                "modifications_count": len(state.modifications),
            }
        return summary

    @classmethod
    def load(cls, working_dir: Path, state_file: Path | None = None) -> FileStateManager:
        return cls(working_dir, state_file)

    def validate_file_syntax(self, file_path: str) -> tuple[bool, str | None]:  # pragma: no cover - 兼容保留
        full = self.working_dir / file_path
        if not full.exists():
            return False, f"File does not exist: {file_path}"
        return True, None
