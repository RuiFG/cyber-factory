"""§8 · check_host_prereq —— 宿主前置条件探测。

探测 cgroup 版本、CPU 特性、核数、内存，对照 ``task.toml [host]``（arch / cpu_features / min_cpus / min_memory_mb /
min_disk_mb / 可选 cgroup_version）。条件不足时退出码 2 + skip_reason（§13：manifest 标 SKIP，不计入失败），
探测到的 ``host`` 事实写入结果 JSON 供 Packager 使用。
"""

from __future__ import annotations

import shutil
import time
from pathlib import Path
from typing import Any

from gates.common import Check, GateResult, TaskContext, dig, feature_supported, host_facts

NAME = "check_host_prereq"
STAGE = "built"
NEEDS_DOCKER = False
MODES = ("work", "package")
OWNER_DEFAULT = "task.toml"

ARCH_ALIASES = {"amd64": "x86_64", "x64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}


def _norm_arch(value: Any) -> str:
    return ARCH_ALIASES.get(str(value or "").lower(), str(value or "").lower())


def _norm_cgroup(value: Any) -> str | None:
    s = str(value or "").strip().lower()
    if s in ("1", "v1"):
        return "v1"
    if s in ("2", "v2"):
        return "v2"
    return None


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    host: dict[str, Any] = dig(ctx.task_toml(), "host", {}) or {}
    if not isinstance(host, dict):
        host = {}
    facts = host_facts()
    facts["task_host_requirements"] = host
    res.host = facts
    for note in facts.get("probe_notes", []):
        ctx.log(f"[probe] {note}")
    if "host" not in ctx.task_toml():
        res.add(Check.fail("host_section", "task.toml 缺少 [host] 段：宿主前置条件应显式声明而不是静默失败", owner="generator", target=OWNER_DEFAULT))

    # cgroup 版本
    want_cg = _norm_cgroup(host.get("cgroup_version") or host.get("cgroup"))
    have_cg = facts.get("cgroup_version")
    if want_cg is None:
        res.add(Check.pass_("cgroup_version", f"未要求 cgroup 版本（探测到 {have_cg or '未知'}）", owner="packager", target=OWNER_DEFAULT))
    elif have_cg is None:
        res.add(Check.unknown("cgroup_version", "无法探测 cgroup 版本（Docker 不可用或 docker info 失败）", owner="packager", target=OWNER_DEFAULT))
    elif have_cg == want_cg:
        res.add(Check.pass_("cgroup_version", f"cgroup {have_cg} 满足要求 {want_cg}", owner="packager", target=OWNER_DEFAULT))
    else:
        res.add(Check.unknown("cgroup_version", f"宿主不满足：要求 cgroup {want_cg}，实际 {have_cg}（SKIP）", owner="packager", target=OWNER_DEFAULT))

    # CPU 特性
    feats = host.get("cpu_features") or []
    if isinstance(feats, str):
        feats = [feats]
    feats = [str(f) for f in feats if str(f).strip()]
    if not feats:
        res.add(Check.pass_("cpu_features", f"未要求 CPU 特性（探测到 {len(facts.get('cpu_features') or [])} 个 flag）", owner="packager", target=OWNER_DEFAULT))
    else:
        results = {f: feature_supported(facts, f) for f in feats}
        missing = [f for f, ok in results.items() if ok is False]
        unknown = [f for f, ok in results.items() if ok is None]
        if missing:
            res.add(Check.unknown("cpu_features", f"宿主不满足：缺少 CPU 特性 {missing}（SKIP）", owner="packager", target=OWNER_DEFAULT))
        elif unknown:
            res.add(Check.unknown("cpu_features", f"无法判定 CPU 特性 {unknown}（/proc/cpuinfo 不可读）", owner="packager", target=OWNER_DEFAULT))
        else:
            res.add(Check.pass_("cpu_features", f"CPU 特性 {feats} 均支持", owner="packager", target=OWNER_DEFAULT))

    # 核数 / 内存 / 磁盘
    def _num(value: Any) -> float:
        try:
            return float(value or 0)
        except (TypeError, ValueError):
            return 0.0

    min_cpus = _num(host.get("min_cpus"))
    have_cpus = facts.get("container_cpus") or facts.get("host_cpus")
    if min_cpus <= 0:
        res.add(Check.pass_("min_cpus", f"未要求核数（容器可见 {have_cpus}）", owner="packager", target=OWNER_DEFAULT))
    elif have_cpus is None:
        res.add(Check.unknown("min_cpus", "无法探测核数", owner="packager", target=OWNER_DEFAULT))
    elif float(have_cpus) >= min_cpus:
        res.add(Check.pass_("min_cpus", f"核数 {have_cpus} ≥ {int(min_cpus)}", owner="packager", target=OWNER_DEFAULT))
    else:
        res.add(Check.unknown("min_cpus", f"宿主不满足：要求 {int(min_cpus)} 核，实际 {have_cpus}（SKIP）", owner="packager", target=OWNER_DEFAULT))

    min_mem = _num(host.get("min_memory_mb"))
    have_mem = facts.get("container_memory_mb") or facts.get("host_memory_mb")
    if min_mem <= 0:
        res.add(Check.pass_("min_memory_mb", f"未要求内存（容器可见 {have_mem} MB）", owner="packager", target=OWNER_DEFAULT))
    elif have_mem is None:
        res.add(Check.unknown("min_memory_mb", "无法探测内存", owner="packager", target=OWNER_DEFAULT))
    elif float(have_mem) >= min_mem:
        res.add(Check.pass_("min_memory_mb", f"内存 {have_mem} MB ≥ {int(min_mem)} MB", owner="packager", target=OWNER_DEFAULT))
    else:
        res.add(Check.unknown("min_memory_mb", f"宿主不满足：要求 {int(min_mem)} MB，实际 {have_mem} MB（SKIP）", owner="packager", target=OWNER_DEFAULT))

    min_disk = _num(host.get("min_disk_mb"))
    free_mb = shutil.disk_usage(task_dir).free / (1024 * 1024)
    if min_disk <= 0:
        res.add(Check.pass_("min_disk_mb", f"未要求磁盘（可用 {int(free_mb)} MB）", owner="packager", target=OWNER_DEFAULT))
    elif free_mb >= min_disk:
        res.add(Check.pass_("min_disk_mb", f"磁盘可用 {int(free_mb)} MB ≥ {int(min_disk)} MB", owner="packager", target=OWNER_DEFAULT))
    else:
        res.add(Check.unknown("min_disk_mb", f"宿主不满足：要求 {int(min_disk)} MB，可用 {int(free_mb)} MB（SKIP）", owner="packager", target=OWNER_DEFAULT))

    arch = host.get("arch") or []
    if isinstance(arch, str):
        arch = [arch]
    arch = [_norm_arch(a) for a in arch if str(a).strip()]
    have_arch = _norm_arch(facts.get("docker_arch") or facts.get("machine"))
    if not arch:
        res.add(Check.pass_("arch", f"未要求架构（容器 {have_arch}）", owner="packager", target=OWNER_DEFAULT))
    elif have_arch in arch:
        res.add(Check.pass_("arch", f"架构 {have_arch} 满足 {arch}", owner="packager", target=OWNER_DEFAULT))
    else:
        res.add(Check.unknown("arch", f"宿主不满足：要求 {arch}，实际 {have_arch}（SKIP）", owner="packager", target=OWNER_DEFAULT))

    misc = {k: host.get(k) for k in ("isolation", "devices", "warmup_seconds", "reset_warmup_seconds") if k in host}
    res.add(Check.pass_("host_misc", f"记录：{misc}" if misc else "task.toml 未声明 isolation / devices", owner="packager", target=OWNER_DEFAULT))

    # 供 Packager 写入 manifest 的 cyber_factory.tasks[].host_prereqs（schemas/shipment.schema.json）
    res.finalize(OWNER_DEFAULT)
    unmet = [c.detail for c in res.checks if c.status == "unknown"]
    res.host = {
        **facts,
        "prereqs": {
            "arch": host.get("arch", []),
            "cpu_features": host.get("cpu_features", []),
            "cgroup_version": _norm_cgroup(host.get("cgroup_version")) or host.get("cgroup_version"),
            "min_cpus": int(min_cpus),
            "min_memory_mb": int(min_mem),
            "min_disk_mb": int(min_disk),
            "satisfied": not unmet,
            "skip_reason": "; ".join(unmet) if unmet else None,
            "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        },
    }
    return res


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
