"""宿主事实采集（§13：宿主不满足前置条件时 manifest 标 SKIP 并写明前置条件）。

``check_host_prereq`` 返回退出码 2（无法判定）时，编排器用这里的事实说明"为什么跳过"：
cgroup 版本、CPU 数、内存、Docker 运行时信息，以及 task.toml ``[host]`` 的要求与门禁给出的未满足项。
全部为尽力而为：任何一项探测失败都记为 ``None`` 并注明来源，不会抛出。
"""

from __future__ import annotations

import json
import os
import platform
from pathlib import Path
from typing import Any

from .packager import read_task_toml

HOST_REQUIREMENT_KEYS = ("arch", "cpu_features", "cgroup_version", "min_cpus", "min_memory_mb", "min_disk_mb", "isolation", "devices")


def _cgroup_version_from_fs() -> str | None:
    """宿主文件系统判断 cgroup 版本（仅 Linux 宿主有效；Windows / macOS 返回 None）。"""
    try:
        if Path("/sys/fs/cgroup/cgroup.controllers").exists():
            return "v2"
        if Path("/sys/fs/cgroup/freezer").exists() or Path("/sys/fs/cgroup/memory").exists():
            return "v1"
    except OSError:
        pass
    return None


def _memory_mb() -> int | None:
    try:
        import psutil  # type: ignore[import-not-found]

        return int(psutil.virtual_memory().total // (1024 * 1024))
    except Exception:
        pass
    try:
        with open("/proc/meminfo", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except OSError:
        pass
    return None


def _docker_facts(raw: str) -> dict[str, Any] | None:
    """解析 ``docker info --format '{{json .}}'``。"""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    facts: dict[str, Any] = {}
    for key in ("ServerVersion", "NCPU", "MemTotal", "CgroupVersion", "CgroupDriver", "Architecture", "OSType", "KernelVersion", "OperatingSystem"):
        if key in data:
            facts[key] = data[key]
    if isinstance(facts.get("MemTotal"), (int, float)):
        facts["MemTotalMB"] = int(facts["MemTotal"] // (1024 * 1024))
    version = str(facts.get("CgroupVersion") or "")
    if version in ("1", "2"):
        facts["cgroup_version"] = f"v{version}"
    return facts


async def collect_host_facts(run_command: Any) -> dict[str, Any]:
    """采集宿主事实。``run_command`` 为 :meth:`ScriptExecutor.run_command` 签名的协程。"""
    facts: dict[str, Any] = {
        "os": platform.platform(),
        "python": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "memory_mb": _memory_mb(),
        "cgroup_version": _cgroup_version_from_fs(),
        "cpu_features": None,  # 由 check_host_prereq 的 checks 给出（门禁负责探测）
        "docker": None,
    }
    try:
        result = await run_command(["docker", "info", "--format", "{{json .}}"], timeout=30, label="docker-info")
    except Exception as exc:  # pragma: no cover - 探测失败不阻塞
        facts["docker"] = {"error": str(exc)}
        return facts
    if result.get("success"):
        parsed = _docker_facts(result.get("stdout", ""))
        if parsed:
            facts["docker"] = parsed
            # 容器实际运行在 Docker 宿主（Docker Desktop 为 Linux VM）上，cgroup 版本以 Docker 报告为准
            if parsed.get("cgroup_version"):
                facts["cgroup_version"] = parsed["cgroup_version"]
            if parsed.get("NCPU") is not None:
                facts["docker_cpu_count"] = parsed["NCPU"]
            if parsed.get("MemTotalMB") is not None:
                facts["docker_memory_mb"] = parsed["MemTotalMB"]
    else:
        facts["docker"] = {"error": (result.get("stderr") or result.get("error") or "docker info failed")[-300:]}
    return facts


def read_host_requirements(task_dir: Path) -> dict[str, Any]:
    """task.toml ``[host]`` 中的前置条件（只取契约定义的键）。"""
    toml = read_task_toml(Path(task_dir) / "task.toml")
    host = toml.get("host", {}) if isinstance(toml, dict) else {}
    return {k: host[k] for k in HOST_REQUIREMENT_KEYS if isinstance(host, dict) and k in host}


def unmet_requirements(checks: list[dict[str, Any]] | None, requirements: dict[str, Any]) -> list[dict[str, Any]]:
    """把门禁 checks 中未通过 / 无法判定的项整理为"所需前置条件"清单。"""
    items: list[dict[str, Any]] = []
    for c in checks or []:
        if not isinstance(c, dict) or c.get("ok"):
            continue
        items.append({"check": c.get("name", ""), "required": c.get("required", c.get("expected", "")), "detail": c.get("detail", "")})
    if not items:
        req_lines = [f"{k}={v}" for k, v in requirements.items() if v not in (None, [], 0, "")]
        items.append({"check": "check_host_prereq", "required": "; ".join(req_lines) or "(task.toml [host] 未声明)", "detail": "宿主条件不足，无法判定"})
    return items


__all__ = ["HOST_REQUIREMENT_KEYS", "collect_host_facts", "read_host_requirements", "unmet_requirements"]
