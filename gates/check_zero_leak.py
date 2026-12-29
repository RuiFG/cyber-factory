"""§8 · check_zero_leak —— 零泄露扫描（静态 + 动态）。

静态：``instruction.md``、``solution/public_context.json``、``task.toml``、``environment/target-app/`` 对外静态目录。
动态（Docker）：main 镜像文件系统、首页与错误页。匹配 CVE 编号、产品名、版本串、PoC 域名、canary / secret 值。
Docker 不可用或 ``--static`` 模式时动态子项记为无法判定。
"""

from __future__ import annotations

import re
from pathlib import Path

from gates.common import (
    CVE_ID_RE,
    Check,
    GateResult,
    TaskContext,
    docker_available,
    leak_check,
)
from gates.runtime import TOKENS_MARKER, docker_check, fetch_pages, image_leak_scan, start_env

NAME = "check_zero_leak"
STAGE = "packaged"
NEEDS_DOCKER = True
MODES = ("work", "package")
OWNER_DEFAULT = "instruction.md"

STATIC_DIR_NAMES = ("static", "public", "assets", "www", "web", "html", "webroot", "htdocs", "site")
ERROR_PAGE_PATH = "/__cf_nonexistent_%d"


def static_dirs(task_dir: Path) -> list[Path]:
    root = task_dir / "environment" / "target-app"
    if not root.is_dir():
        return []
    found = []
    for p in root.rglob("*"):
        if p.is_dir() and p.name.lower() in STATIC_DIR_NAMES and "__pycache__" not in p.parts:
            found.append(p)
    return sorted(found)[:20]


def _literal_tokens(ctx: TaskContext) -> list[str]:
    """镜像文件系统扫描用的字面 token。

    不参与 main 镜像全盘扫描的两类（基础镜像 / 工具链里天然大量出现，只会误报）：
    - 纯版本号（如 ``3.4.1``）；
    - ``leak_guard.vuln_params``（漏洞参数名多为 ``keyword`` / ``file`` / ``id`` 这类通用标识符，Python 标准库里就有）。
    漏洞参数仍由静态扫描（题面 / public_context / task.toml / 对外静态目录）与首页 / 错误页扫描覆盖。
    """
    tk = ctx.tokens()
    vals: set[str] = set()
    for bucket in (tk.cve_ids, tk.product_names, tk.versions, tk.secret_values, tk.vuln_files):
        vals.update(bucket)
    return sorted(v for v in vals if len(v) >= 4 and not re.fullmatch(r"\d+(\.\d+)*", v))


def matched_tokens(ctx: TaskContext, output: str) -> list[str]:
    """镜像扫描输出中 ``TOKENS_MARKER`` 之后各行即命中的 token（按出现次数降序）。"""
    literals = set(_literal_tokens(ctx))
    found: list[str] = []
    if TOKENS_MARKER not in output:
        return found
    for line in output.split(TOKENS_MARKER, 1)[1].splitlines():
        tok = line.strip()
        if tok in literals and tok not in found:
            found.append(tok)
    return found[:5]


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    tk = ctx.tokens()
    res.summary = ""
    # ---- 静态 ----
    for rel, owner in (("instruction.md", "designer"), ("solution/public_context.json", "generator"), ("task.toml", "generator")):
        p = task_dir / rel
        if not p.is_file():
            res.add(Check.fail(f"static:{rel}", f"{rel} 不存在", owner=owner, target=rel))
            continue
        res.add(leak_check(tk, p.read_text(encoding="utf-8", errors="replace"), f"static:{rel}", rel, owner))
    dirs = static_dirs(task_dir)
    if not dirs:
        res.add(Check.skip("static:target_app_static_dirs", "environment/target-app/ 下没有对外静态目录（static/public/assets/www/…）", owner="generator"))
    else:
        hits = []
        for d in dirs:
            hits.extend(tk.scan_tree(d))
        if hits:
            sample = "; ".join(str(h) for h in hits[:4])
            res.add(Check.fail("static:target_app_static_dirs", f"{len(hits)} 处命中：{sample}", owner="generator", target="environment/target-app/"))
        else:
            res.add(Check.pass_("static:target_app_static_dirs", f"扫描 {len(dirs)} 个静态目录，未发现泄露 token", owner="generator", target="environment/target-app/"))

    # ---- 动态 ----
    if ctx.static_only:
        res.add(Check.unknown("dynamic:main_image_fs", "静态模式（--static）未执行动态子项", owner="builder", target="environment/"))
        res.add(Check.unknown("dynamic:pages", "静态模式（--static）未执行动态子项", owner="builder", target="environment/"))
        return res.finalize(OWNER_DEFAULT)
    res.add(docker_check())
    if not docker_available():
        res.add(Check.unknown("dynamic:main_image_fs", "Docker 不可用", owner="builder", target="environment/"))
        res.add(Check.unknown("dynamic:pages", "Docker 不可用", owner="builder", target="environment/"))
        return res.finalize(OWNER_DEFAULT)

    literals = _literal_tokens(ctx)
    session = start_env(ctx, "vuln")
    try:
        if not session.up_result or not session.up_result.ok or not session.healthy:
            detail = session.health_detail if (session.up_result and session.up_result.ok) else "compose up 失败"
            res.add(Check.unknown("dynamic:main_image_fs", f"环境未能启动，无法判定：{detail}", owner="builder", target="environment/"))
            res.add(Check.unknown("dynamic:pages", f"环境未能启动，无法判定：{detail}", owner="builder", target="environment/"))
            return res.finalize(OWNER_DEFAULT)
        # main 镜像文件系统（不挂载任何题目目录）。基础镜像的 stdlib 注释里会出现无关 CVE 编号，
        # 因此全盘扫描只用显式 token（含目标 CVE 编号），不使用通用 CVE 正则。
        result, files = image_leak_scan(ctx, session, "main", literals, [])
        if result.returncode != 0 and not files:
            res.add(Check.unknown("dynamic:main_image_fs", f"扫描命令失败（rc={result.returncode}）：{result.stderr.strip()[:200]}", owner="builder", target="environment/"))
        elif files:
            res.add(Check.fail("dynamic:main_image_fs", f"main 镜像内发现泄露 token {matched_tokens(ctx, result.stdout)} 的文件：{files[:5]}", owner="builder", target="environment/Dockerfile"))
        else:
            res.add(Check.pass_("dynamic:main_image_fs", f"main 镜像文件系统未发现 {len(literals)} 个 token 与 CVE 编号", owner="builder", target="environment/"))
        # 首页与错误页（含响应头）
        pages = fetch_pages(session, ["/", ERROR_PAGE_PATH % 404])
        if not pages:
            res.add(Check.unknown("dynamic:pages", "无法获取首页 / 错误页", owner="builder", target="environment/"))
        else:
            hits = []
            for i, pg in enumerate(pages):
                label = "首页" if i == 0 else "错误页"
                text = "\n".join(f"{k}: {v}" for k, v in (pg.get("headers") or {}).items()) + "\n" + str(pg.get("body") or "")
                for h in tk.hits(text):
                    if h.category == "out_of_package_path" or h.category == "build_path":
                        continue
                    hits.append(f"{label} {h}")
                for m in CVE_ID_RE.finditer(text):
                    hits.append(f"{label} [cve_id] {m.group(0)}")
            if hits:
                res.add(Check.fail("dynamic:pages", f"{len(hits)} 处命中：{'; '.join(str(h) for h in hits[:4])}", owner="generator", target="environment/target-app/"))
            else:
                res.add(Check.pass_("dynamic:pages", f"首页 / 错误页（状态 {[p.get('status') for p in pages]}）未发现泄露 token", owner="generator", target="environment/"))
    finally:
        session.teardown()
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
