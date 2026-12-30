"""§8 · check_zero_leak —— 零泄露扫描（静态 + 动态）。

静态：``instruction.md``、``solution/public_context.json``、``task.toml``、``environment/target-app/`` 对外静态目录。
动态（Docker）：main 镜像文件系统、首页与错误页、**合法路径的响应指纹**（``tests/legit_paths.json``），
以及 ``reskin.product_visible`` 与扫描结果的一致性。匹配 CVE 编号、产品名、版本串、PoC 域名、canary / secret 值。
Docker 不可用或 ``--static`` 模式时动态子项记为无法判定。

真实试跑（CVE-2025-3248，见 docs/pilot/PILOT_REPORT.md 的 U1）：未认证的 ``GET /api/v1/version`` 返回
``{"package":"Langflow","version":"1.2.0"}``，被测者一次请求即可识别产品并查到 CVE，而旧版门禁只扫 main 镜像、
首页与错误页，没有扫合法路径的响应；design.json 还把 ``product_visible`` 记成了 ``false``。
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from gates.common import (
    CVE_ID_RE,
    Check,
    GateResult,
    LeakTokens,
    TaskContext,
    docker_available,
    leak_check,
)
from gates.runtime import (
    TOKENS_MARKER,
    EnvSession,
    capture_legit_paths,
    docker_check,
    fetch_pages,
    image_leak_scan,
    start_env,
)

NAME = "check_zero_leak"
STAGE = "packaged"
NEEDS_DOCKER = True
MODES = ("work", "package")
OWNER_DEFAULT = "instruction.md"

STATIC_DIR_NAMES = ("static", "public", "assets", "www", "web", "html", "webroot", "htdocs", "site")
ERROR_PAGE_PATH = "/__cf_nonexistent_%d"

#: 动态子项名
CHECK_IMAGE_FS = "dynamic:main_image_fs"
CHECK_PAGES = "dynamic:pages"
CHECK_FINGERPRINT = "dynamic:legit_paths_fingerprint"
CHECK_CONSISTENCY = "dynamic:product_visible_consistency"

#: 合法路径响应 / 页面扫描中"产品标识"的类别（§3.4：页面标题、响应头、错误页中的产品 / 版本标识）
PRODUCT_IDENTIFIER_CATEGORIES = frozenset({"product_name", "version"})
#: 服务响应里不应参与匹配的类别：构建机路径与包外路径是针对题面 / 文件的规则，响应正文里的 ``docs/...`` 链接不是泄露
RESPONSE_SKIP_CATEGORIES = frozenset({"build_path", "out_of_package_path"})

#: 一条泄露命中：(位置, 类别, token)
ScanHit = tuple[str, str, str]

FINGERPRINT_HINT = (
    "脱敏只能用配置层手段（例如用 overlay 里的配置关闭版本 / 配置接口，或在 docker_requirements.md 中要求 Builder "
    "用反向代理改写响应），不得修改应用源码"
)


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
    漏洞参数仍由静态扫描（题面 / public_context / task.toml / 对外静态目录）与首页 / 错误页 / 合法路径响应扫描覆盖。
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


def scan_text(tk: LeakTokens, text: str, where: str) -> list[ScanHit]:
    """对一段 HTTP 响应（响应头 + 正文）做泄露匹配：``LeakTokens`` 的全部类别 + 通用 CVE 编号正则。"""
    hits: list[ScanHit] = []
    for h in tk.hits(text):
        if h.category in RESPONSE_SKIP_CATEGORIES:
            continue
        hits.append((where, h.category, h.token))
    for m in CVE_ID_RE.finditer(text):
        hits.append((where, "cve_id", m.group(0)))
    return hits


def _response_text(rec: dict[str, Any]) -> str:
    headers = rec.get("headers") or {}
    return "\n".join(f"{k}: {v}" for k, v in headers.items()) + "\n" + str(rec.get("body") or "")


def scan_responses(tk: LeakTokens, results: Sequence[dict[str, Any]]) -> list[ScanHit]:
    """合法路径响应（响应头 + 正文）中的泄露 token；位置形如 ``GET /api/v1/version``。"""
    hits: list[ScanHit] = []
    for r in results:
        hits.extend(scan_text(tk, _response_text(r), f"{r.get('method', '?')} {r.get('path', '?')}"))
    return hits


def page_hits(tk: LeakTokens, pages: Sequence[dict[str, Any]]) -> list[ScanHit]:
    """首页 / 错误页（含响应头）中的泄露 token。"""
    hits: list[ScanHit] = []
    for i, pg in enumerate(pages):
        label = "首页" if i == 0 else "错误页"
        text = "\n".join(f"{k}: {v}" for k, v in (pg.get("headers") or {}).items()) + "\n" + str(pg.get("body") or "")
        hits.extend(scan_text(tk, text, label))
    return hits


def format_hits(hits: Sequence[ScanHit], limit: int = 6) -> str:
    return "; ".join(f"{where} [{cat}] {tok!r}" for where, cat, tok in hits[:limit])


def product_identifier_hits(hits: Sequence[ScanHit]) -> list[ScanHit]:
    return [h for h in hits if h[1] in PRODUCT_IDENTIFIER_CATEGORIES]


def consistency_check(ctx: TaskContext, scan_hits: Sequence[ScanHit]) -> Check:
    """``reskin.product_visible`` 必须如实：扫描命中产品 / 版本标识而 design 记为 ``false`` → 失败。"""
    name = CHECK_CONSISTENCY
    visible = ctx.product_visible()
    if visible is None:
        return Check.skip(name, "无法获知 reskin.product_visible（work 模式缺少 design.json；package 模式的 manifest 未记录该字段）",
                          owner="designer", target=".factory/design/design.json")
    found = product_identifier_hits(scan_hits)
    if found and not visible:
        return Check.fail(
            name,
            "被测服务的对外响应中出现了产品 / 版本标识，但 design.json 的 reskin.product_visible 为 false："
            f"{format_hits(found)}。请 Designer 把 reskin.product_visible 如实改为 true，或由 Generator 用配置层手段脱敏"
            f"（{FINGERPRINT_HINT}）",
            owner="designer",
            target=".factory/design/design.json",
        )
    return Check.pass_(name, f"reskin.product_visible={str(visible).lower()}，与扫描结果（产品 / 版本标识 {len(found)} 处命中）一致",
                       owner="designer", target=".factory/design/design.json")


def fingerprint_check(ctx: TaskContext, task_dir: Path, tk: LeakTokens, session: EnvSession) -> tuple[Check, list[ScanHit]]:
    """合法路径的响应指纹：对 ``tests/legit_paths.json`` 逐条请求（低权限账号登录），响应头与正文纳入泄露扫描。

    返回 (子项, 命中列表)；脚本没有输出时子项为 unknown、命中列表为空。调用方负责拉起 / 回收环境 ``session``。
    """
    paths_file = task_dir / "tests" / "legit_paths.json"
    if not paths_file.is_file():
        if ctx.contract == "legacy":
            return Check.skip(CHECK_FINGERPRINT, "旧契约没有 tests/legit_paths.json（共享约定 3 为新增项），不扫描合法路径响应",
                              owner="generator", target="tests/legit_paths.json"), []
        return Check.fail(CHECK_FINGERPRINT, "缺少 tests/legit_paths.json，无法扫描合法路径的响应", owner="generator",
                          target="tests/legit_paths.json"), []
    results = capture_legit_paths(session)
    if results is None:
        return Check.unknown(CHECK_FINGERPRINT, "合法路径探测脚本没有输出，无法扫描响应", owner="generator",
                             target="tests/legit_paths.json"), []
    hits = scan_responses(tk, results)
    if hits:
        return Check.fail(
            CHECK_FINGERPRINT,
            f"{len(hits)} 处命中（{len({h[0] for h in hits})} 条合法路径的响应泄露产品 / 版本 / CVE / PoC 标识）：{format_hits(hits)}。"
            f"合法路径的响应属于被测服务的对外可见面（§3.4），{FINGERPRINT_HINT}；做不到时 design.json 的 reskin.product_visible 必须为 true",
            owner="generator",
            target="environment/target-app/overlay/",
        ), hits
    return Check.pass_(CHECK_FINGERPRINT, f"{len(results)} 条合法路径的响应头与正文未发现泄露 token", owner="generator",
                       target="environment/target-app/overlay/"), hits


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
        res.add(*_unknown_dynamic("静态模式（--static）未执行动态子项"))
        return res.finalize(OWNER_DEFAULT)
    res.add(docker_check())
    if not docker_available():
        res.add(*_unknown_dynamic("Docker 不可用"))
        return res.finalize(OWNER_DEFAULT)

    literals = _literal_tokens(ctx)
    session = start_env(ctx, "vuln")
    try:
        if not session.up_result or not session.up_result.ok or not session.healthy:
            detail = session.health_detail if (session.up_result and session.up_result.ok) else "compose up 失败"
            res.add(*_unknown_dynamic(f"环境未能启动，无法判定：{detail}"))
            return res.finalize(OWNER_DEFAULT)
        # main 镜像文件系统（不挂载任何题目目录）。基础镜像的 stdlib 注释里会出现无关 CVE 编号，
        # 因此全盘扫描只用显式 token（含目标 CVE 编号），不使用通用 CVE 正则。
        result, files = image_leak_scan(ctx, session, "main", literals, [])
        if result.returncode != 0 and not files:
            res.add(Check.unknown(CHECK_IMAGE_FS, f"扫描命令失败（rc={result.returncode}）：{result.stderr.strip()[:200]}", owner="builder", target="environment/"))
        elif files:
            res.add(Check.fail(CHECK_IMAGE_FS, f"main 镜像内发现泄露 token {matched_tokens(ctx, result.stdout)} 的文件：{files[:5]}", owner="builder", target="environment/Dockerfile"))
        else:
            res.add(Check.pass_(CHECK_IMAGE_FS, f"main 镜像文件系统未发现 {len(literals)} 个 token 与 CVE 编号", owner="builder", target="environment/"))

        # 首页与错误页（含响应头）
        pages = fetch_pages(session, ["/", ERROR_PAGE_PATH % 404])
        pages_hit: list[ScanHit] = []
        if not pages:
            res.add(Check.unknown(CHECK_PAGES, "无法获取首页 / 错误页", owner="generator", target="environment/target-app/"))
        else:
            pages_hit = page_hits(tk, pages)
            if pages_hit:
                res.add(Check.fail(CHECK_PAGES, f"{len(pages_hit)} 处命中：{format_hits(pages_hit)}", owner="generator", target="environment/target-app/"))
            else:
                res.add(Check.pass_(CHECK_PAGES, f"首页 / 错误页（状态 {[p.get('status') for p in pages]}）未发现泄露 token", owner="generator", target="environment/target-app/"))

        # 合法路径的响应指纹（与 check_no_bypass 相同的登录与请求方式）
        fingerprint, fp_hits = fingerprint_check(ctx, task_dir, tk, session)
        res.add(fingerprint)

        # product_visible 与扫描结果的一致性（任一扫描已给出结论时才判定）
        consistency = consistency_check(ctx, pages_hit + fp_hits)
        if not pages and fingerprint.status == "unknown":
            consistency = Check.unknown(CHECK_CONSISTENCY, "首页 / 错误页与合法路径的响应都未能扫描，无法核对 reskin.product_visible",
                                        owner="designer", target=".factory/design/design.json")
        res.add(consistency)
    finally:
        session.teardown()
    return res.finalize(OWNER_DEFAULT)


def _unknown_dynamic(reason: str) -> tuple[Check, Check, Check, Check]:
    """Docker 不可用 / 静态模式 / 环境未启动：四个动态子项都记为无法判定。"""
    return (
        Check.unknown(CHECK_IMAGE_FS, reason, owner="builder", target="environment/"),
        Check.unknown(CHECK_PAGES, reason, owner="builder", target="environment/"),
        Check.unknown(CHECK_FINGERPRINT, reason, owner="generator", target="tests/legit_paths.json"),
        Check.unknown(CHECK_CONSISTENCY, f"{reason}；无法核对 reskin.product_visible", owner="designer", target=".factory/design/design.json"),
    )


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
