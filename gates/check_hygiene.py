"""§8 · check_hygiene —— 交付残留扫描。

无 ``__pycache__``、``*.pyc``、``reward.json`` / ``reward.txt``、``.logs``、构建机路径（如 ``E:\\wanzhen\\...``）、
``.env`` 中的本机路径。扫描范围为题目录中会进入交付包的全部文件（排除 ``.factory/`` 与 ``.git/``）。
"""

from __future__ import annotations

import re
from pathlib import Path

from gates.common import BUILD_PATH_PATTERNS, Check, GateResult, TaskContext, iter_files, read_text

NAME = "check_hygiene"
STAGE = "packaged"
NEEDS_DOCKER = False
MODES = ("work", "package")
OWNER_DEFAULT = "tests/"

SKIP_DIRS = {".git", ".factory", "node_modules", ".venv"}
RE_BUILD_PATH = re.compile("|".join(BUILD_PATH_PATTERNS))
REWARD_NAMES = {"reward.json", "reward.txt"}
LOGS_NAMES = {".logs"}


def _hits(files: list[Path], root: Path) -> list[str]:
    return [p.relative_to(root).as_posix() for p in files]


def _text_hits(root: Path, names: set[str] | None) -> tuple[list[str], list[str]]:
    """返回 (命中文件, 样例)。names 为空 → 全部文本文件；否则只看指定文件名 / 前缀。"""
    found: list[str] = []
    samples: list[str] = []
    for p in iter_files(root, skip_dirs=SKIP_DIRS):
        if names is not None:
            if not (p.name in names or any(p.name.startswith(n) for n in names)):
                continue
        elif not (p.suffix.lower() in {".py", ".sh", ".json", ".toml", ".md", ".yaml", ".yml", ".txt", ".cfg", ".ini", ".sql", ".js", ".ts", ".env"}
                  or p.name in {"Dockerfile", ".env", "Makefile"} or p.name.startswith(".env")):
            continue
        if p.stat().st_size > 10_000_000:
            continue
        text = read_text(p, limit=4_000_000)
        for idx, line in enumerate(text.splitlines(), start=1):
            if RE_BUILD_PATH.search(line):
                found.append(f"{p.relative_to(root).as_posix()}:{idx}")
                samples.append(line.strip()[:120])
                break
    return found, samples


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    files = list(iter_files(task_dir, skip_dirs=SKIP_DIRS))
    root = task_dir

    cache = [p for p in files if p.suffix.lower() in {".pyc", ".pyo"} or "__pycache__" in p.parts]
    res.add(
        Check.fail("cache_files", f"发现 {len(cache)} 个缓存文件：{_hits(cache, root)[:4]}", owner="packager", target="tests/")
        if cache
        else Check.pass_("cache_files", "无 __pycache__ / *.pyc", owner="packager", target="tests/")
    )
    rewards = [p for p in files if p.name in REWARD_NAMES]
    res.add(
        Check.fail("reward_files", f"发现判分残留：{_hits(rewards, root)[:4]}", owner="packager", target="tests/")
        if rewards
        else Check.pass_("reward_files", "无 reward.json / reward.txt", owner="packager", target="tests/")
    )
    logs = [p for p in task_dir.rglob("*") if p.name in LOGS_NAMES and ".factory" not in p.parts]
    res.add(
        Check.fail("logs_residue", f"发现 .logs：{_hits(logs, root)[:4]}", owner="packager", target=".")
        if logs
        else Check.pass_("logs_residue", "无 .logs 目录", owner="packager", target=".")
    )
    found, samples = _text_hits(root, None)
    res.add(
        Check.fail("build_paths", f"{len(found)} 个文件含构建机路径：{found[:4]} 例：{samples[:1]}", owner="packager", target=found[0].split(":")[0] if found else "tests/")
        if found
        else Check.pass_("build_paths", "文本文件中无构建机路径", owner="packager", target=".")
    )
    env_found, env_samples = _text_hits(root, {".env"})
    res.add(
        Check.fail("env_local_paths", f".env 含本机路径：{env_found[:3]} 例：{env_samples[:1]}", owner="builder", target="environment/.env")
        if env_found
        else Check.pass_("env_local_paths", ".env 中无本机路径", owner="builder", target="environment/.env")
    )
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
