"""§8 · check_zero_leak —— 零泄露扫描（静态 + 动态）。

静态：``instruction.md``、``solution/public_context.json``、``task.toml``、``environment/target-app/`` 对外静态目录
（排除上游源码树 ``environment/target-app/src/**``）、可选的 ``design.reskin.served_root`` 全量文本文件。
动态（Docker）：main 镜像文件系统、首页与错误页、**合法路径的响应指纹**（``tests/legit_paths.json`` ∪ 门禁派生基线），
以及 ``reskin.product_visible`` 与扫描结果的一致性。

判据（docs/pilot/RESUME_REPORT.md §13.2，docs/GATES.md §10）把 token 分成两类：

- **声明标识**：``product.name`` / ``product.*_version`` / 与产品名、版本同源的 ``leak_guard.extra_tokens``。
  ``design.reskin.product_visible == true`` 时，它们在**对外响应**（首页、错误页、合法路径的响应）与剩余静态目录 /
  ``served_root`` 里不再判失败（词边界匹配，写进 detail 供人核对）；``false``（或无法得知）时行为与旧判据相同。
- **答案标识**：CVE 编号、canary / 机密值、PoC 域名、``vuln_params`` / ``vuln_files``、与产品无关的 ``extra_tokens``、
  构建机路径、包外路径。在任何位置都判失败。

真实试跑（CVE-2025-3248，见 docs/pilot/PILOT_REPORT.md 的 U1）：未认证的 ``GET /api/v1/version`` 返回
``{"package":"Langflow","version":"1.2.0"}``，被测者一次请求即可识别产品并查到 CVE，而旧版门禁只扫 main 镜像、
首页与错误页，没有扫合法路径的响应；design.json 还把 ``product_visible`` 记成了 ``false``。
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from gates.common import (
    CVE_ID_RE,
    Check,
    GateResult,
    LeakTokens,
    TaskContext,
    dig,
    docker_available,
    leak_check,
)
from gates.ownership import (
    SKIP_DIRS,
    FileOwner,
    load_ownership,
    owner_for_response_path,
    owner_of,
    served_root_dir,
    top_level_text_files,
)
from gates.runtime import (
    IMAGE_FILES_WORD_MARKER,
    TOKENS_MARKER,
    EnvSession,
    capture_legit_paths,
    docker_check,
    fetch_pages,
    image_leak_scan_detail,
    start_env,
)

NAME = "check_zero_leak"
STAGE = "packaged"
NEEDS_DOCKER = True
MODES = ("work", "package")
OWNER_DEFAULT = "instruction.md"

STATIC_DIR_NAMES = ("static", "public", "assets", "www", "web", "html", "webroot", "htdocs", "site")
ERROR_PAGE_PATH = "/__cf_nonexistent_%d"
#: 上游源码树：构建输入，不对外服务；其中的 static/public/assets 目录不扫（构建产物由动态子项覆盖）
UPSTREAM_SRC = Path("environment") / "target-app" / "src"
#: 门禁派生基线：不论 Designer 是否声明 ``served_root``，都探测服务根下这些常见文档名（dev server / 静态站点会原样返回）
COMMON_ROOT_FILES = ("README.md", "readme.md", "OPERATIONS.md", "package.json")

#: 动态子项名
CHECK_IMAGE_FS = "dynamic:main_image_fs"
CHECK_PAGES = "dynamic:pages"
CHECK_FINGERPRINT = "dynamic:legit_paths_fingerprint"
CHECK_CONSISTENCY = "dynamic:product_visible_consistency"

#: 声明标识的类别（词边界匹配，``product_visible=true`` 时在对外响应里放行）
DECLARED_CATEGORIES = frozenset({"product_name", "version", "extra_token"})
#: 合法路径响应 / 页面扫描中"产品标识"的类别（§3.4：页面标题、响应头、错误页中的产品 / 版本标识）
PRODUCT_IDENTIFIER_CATEGORIES = frozenset({"product_name", "version"})
#: 服务响应里不应参与匹配的类别：构建机路径与包外路径是针对题面 / 文件的规则，响应正文里的 ``docs/...`` 链接不是泄露
RESPONSE_SKIP_CATEGORIES = frozenset({"build_path", "out_of_package_path"})
#: 版本号像的 token（``3.4.1`` / ``v1.2.36``）：属于声明标识的"版本同源"族
RE_VERSION_LIKE = re.compile(r"^v?\d+(?:\.\d+)+")
#: 第三方 CDN 主机：版本串出现在这些主机的 URL 路径里属于版本碰撞（``cdnjs.cloudflare.com/.../jquery/3.3.1/``），不是产品标识
CDN_HOSTS = frozenset({
    "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "unpkg.com", "ajax.googleapis.com", "code.jquery.com",
    "stackpath.bootstrapcdn.com", "netdna.bootstrapcdn.com", "maxcdn.bootstrapcdn.com", "cdn.bootcdn.net",
    "cdn.staticfile.org", "as.alicdn.com", "lib.sinaapp.com",
})
RE_URL_IN_LINE = re.compile(r"(?:https?:)?//(?P<host>[A-Za-z0-9.\-]+)/(?P<path>[^\s\"'<>)\\]*)")

#: main 镜像文件系统扫描里"基础镜像工具链"的路径：题目改不了、也识别不出 CVE，命中只告警（``warn``）不判失败
BASE_IMAGE_TOOLCHAIN_PATHS: tuple[str, ...] = (
    r"^/usr/lib/python[^/]*",
    r"^/usr/local/lib/python[^/]*/site-packages/(?:pip|setuptools|pkg_resources)(?:/|$)",
    r"\.dist-info/",
    r"\.egg-info/",
    r"^/etc/mime\.types$",
    r"^/var/lib/dpkg/",
    r"^/var/cache/debconf/",
    r"^/usr/share/(?:doc|man|locale|zoneinfo)(?:/|$)",
    r"^/usr/(?:local/)?lib/node_modules/npm(?:/|$)",
)
_RE_TOOLCHAIN = re.compile("|".join(f"(?:{p})" for p in BASE_IMAGE_TOOLCHAIN_PATHS))

#: 一条泄露命中：(位置, 类别, token)
ScanHit = tuple[str, str, str]

FINGERPRINT_HINT = (
    "脱敏只能用配置层手段（例如用 overlay 里的配置关闭版本 / 配置接口，或在 docker_requirements.md 中要求 Builder "
    "用反向代理改写响应），不得修改应用源码"
)
DECLARED_NOTE = "reskin.product_visible=true：声明标识已声明，只记录不判失败（供人核对）"


def is_toolchain_path(path: str) -> bool:
    """main 镜像里的文件是否属于基础镜像工具链路径（只告警）。"""
    return _RE_TOOLCHAIN.search(str(path).replace("\\", "/")) is not None


def is_product_derived(token: str, product: str, versions: set[str]) -> bool:
    """``extra_tokens`` 的一条是否与产品名 / 版本同源：版本号像，或与产品名互为子串（大小写不敏感）。"""
    tok = token.strip().lower()
    if not tok:
        return False
    if RE_VERSION_LIKE.match(tok):
        return True
    prod = product.strip().lower()
    if prod and (prod in tok or (len(tok) >= 3 and tok in prod)):
        return True
    return any(v.lower() == tok or (len(tok) >= 3 and tok in v.lower()) for v in versions)


@dataclass
class TokenPolicy:
    """声明标识 vs 答案标识（§13.2）。``visible`` 为 ``None`` 表示无法得知 → 声明标识也不放行（与旧判据一致）。"""

    declared: LeakTokens
    answer: LeakTokens
    visible: bool | None = None
    _answer_no_cve: LeakTokens | None = field(default=None, repr=False)

    @classmethod
    def from_tokens(cls, tk: LeakTokens, visible: bool | None = None, product: str = "") -> TokenPolicy:
        declared = LeakTokens(check_cve_pattern=False, check_build_paths=False, check_out_of_package=False)
        declared.product_names = set(tk.product_names)
        declared.versions = set(tk.versions)
        answer = replace(tk)
        answer.product_names = set()
        answer.versions = set()
        answer.extra = set()
        for tok in tk.extra:
            (declared.extra if is_product_derived(tok, product, tk.versions) else answer.extra).add(tok)
        return cls(declared=declared, answer=answer, visible=visible)

    @property
    def answer_no_cve(self) -> LeakTokens:
        """响应扫描用的答案 token：CVE 编号正则由 :func:`scan_text` 单独套用（避免重复计数）。"""
        if self._answer_no_cve is None:
            self._answer_no_cve = replace(self.answer, check_cve_pattern=False)
        return self._answer_no_cve

    def is_declared(self, category: str, token: str) -> bool:
        """一条命中是否属于声明标识：产品名 / 版本恒是；``extra_token`` 只在同源集合里才是。"""
        if category not in DECLARED_CATEGORIES:
            return False
        return category != "extra_token" or token in self.declared.extra

    @property
    def tolerate_declared(self) -> bool:
        return self.visible is True


def as_policy(tk: LeakTokens | TokenPolicy, product: str = "") -> TokenPolicy:
    return tk if isinstance(tk, TokenPolicy) else TokenPolicy.from_tokens(tk, None, product)


def token_policy(ctx: TaskContext) -> TokenPolicy:
    design = ctx.design() or {}
    product = str(dig(design, "product.name") or "")
    return TokenPolicy.from_tokens(ctx.tokens(), ctx.product_visible(), product)


# --------------------------------------------------------------------------------------
# 静态目录
# --------------------------------------------------------------------------------------


def static_dirs(task_dir: Path) -> list[Path]:
    root = task_dir / "environment" / "target-app"
    if not root.is_dir():
        return []
    found = []
    for p in root.rglob("*"):
        if p.is_dir() and p.name.lower() in STATIC_DIR_NAMES and "__pycache__" not in p.parts:
            found.append(p)
    return sorted(found)[:20]


def split_static_dirs(task_dir: Path, dirs: Sequence[Path]) -> tuple[list[Path], list[Path]]:
    """(剩余目录, 被排除的上游源码树目录)。"""
    upstream = (task_dir / UPSTREAM_SRC).resolve()

    def under(p: Path) -> bool:
        try:
            p.resolve().relative_to(upstream)
            return True
        except ValueError:
            return False

    return [d for d in dirs if not under(d)], [d for d in dirs if under(d)]


# --------------------------------------------------------------------------------------
# 响应扫描
# --------------------------------------------------------------------------------------


def in_cdn_url(token: str, line: str) -> bool:
    """版本串是否出现在第三方 CDN 的 URL 路径里（版本碰撞，不是产品标识）。"""
    pat = re.compile(re.escape(token) + r"(?![A-Za-z0-9_])", re.IGNORECASE)
    for m in RE_URL_IN_LINE.finditer(line):
        if m.group("host").lower() in CDN_HOSTS and pat.search(m.group("path")):
            return True
    return False


def _response_text(rec: dict[str, Any]) -> str:
    headers = rec.get("headers") or {}
    return "\n".join(f"{k}: {v}" for k, v in headers.items()) + "\n" + str(rec.get("body") or "")


def scan_text(tk: LeakTokens | TokenPolicy, text: str, where: str) -> list[ScanHit]:
    """对一段 HTTP 响应（响应头 + 正文）做泄露匹配：答案标识（``LeakTokens`` 全部类别 + 通用 CVE 编号正则，子串 /
    参数位置规则）+ 声明标识（词边界）；第三方 CDN URL 里的版本串不计。调用方按 ``TokenPolicy`` 决定声明标识是否放行。"""
    policy = as_policy(tk)
    hits: list[ScanHit] = []
    for h in policy.answer_no_cve.hits(text):
        if h.category in RESPONSE_SKIP_CATEGORIES:
            continue
        hits.append((where, h.category, h.token))
    for m in CVE_ID_RE.finditer(text):
        hits.append((where, "cve_id", m.group(0)))
    lines = text.splitlines()
    for h in policy.declared.hits(text, word_boundary=True):
        if h.category == "version" and 0 < h.line <= len(lines) and in_cdn_url(h.token, lines[h.line - 1]):
            continue
        hits.append((where, h.category, h.token))
    return hits


def scan_responses(tk: LeakTokens | TokenPolicy, results: Sequence[dict[str, Any]]) -> list[ScanHit]:
    """合法路径响应（响应头 + 正文）中的泄露 token；位置形如 ``GET /api/v1/version``。"""
    hits: list[ScanHit] = []
    for r in results:
        hits.extend(scan_text(tk, _response_text(r), f"{r.get('method', '?')} {r.get('path', '?')}"))
    return hits


def page_hits(tk: LeakTokens | TokenPolicy, pages: Sequence[dict[str, Any]]) -> list[ScanHit]:
    """首页 / 错误页（含响应头）中的泄露 token。"""
    hits: list[ScanHit] = []
    for i, pg in enumerate(pages):
        label = "首页" if i == 0 else "错误页"
        text = "\n".join(f"{k}: {v}" for k, v in (pg.get("headers") or {}).items()) + "\n" + str(pg.get("body") or "")
        hits.extend(scan_text(tk, text, label))
    return hits


def format_hits(hits: Sequence[ScanHit], limit: int = 6) -> str:
    return "; ".join(f"{where} [{cat}] {tok!r}" for where, cat, tok in hits[:limit])


def summarize_hits(hits: Sequence[ScanHit], limit: int = 6) -> str:
    """按位置汇总命中：``GET /api/x ×8（[vuln_param] '/canary/'、[extra_token] '32537214.png'）；首页 ×12（…）``。

    旧 detail 只列前 6 条，续跑报告据此把 memos 的 31 处误读成"全部 'memos'"（其余 25 条里有 15 条是 canary 路径）；
    按位置分组后每个位置都出现，不会再被截断误导。
    """
    by_where: dict[str, list[ScanHit]] = {}
    for h in hits:
        by_where.setdefault(h[0], []).append(h)
    parts = []
    for where, hs in list(by_where.items())[:limit]:
        # 同一位置内的类别 / token 排序列出（token 来自 set，不排序则输出不稳定）
        seen = sorted({f"[{cat}] {tok!r}" for _, cat, tok in hs})
        parts.append(f"{where} ×{len(hs)}（{'、'.join(seen[:5])}{'…' if len(seen) > 5 else ''}）")
    more = len(by_where) - limit
    return "；".join(parts) + (f"；另有 {more} 个位置…" if more > 0 else "")


def product_identifier_hits(hits: Sequence[ScanHit]) -> list[ScanHit]:
    return [h for h in hits if h[1] in PRODUCT_IDENTIFIER_CATEGORIES]


def split_hits(policy: TokenPolicy, hits: Sequence[ScanHit]) -> tuple[list[ScanHit], list[ScanHit]]:
    """(答案标识命中, 声明标识命中)。"""
    answer = [h for h in hits if not policy.is_declared(h[1], h[2])]
    declared = [h for h in hits if policy.is_declared(h[1], h[2])]
    return answer, declared


def verdict(policy: TokenPolicy, hits: Sequence[ScanHit]) -> tuple[list[ScanHit], list[ScanHit]]:
    """按 ``product_visible`` 决定哪些命中判失败：(判失败的命中, 只记录的命中)。"""
    answer, declared = split_hits(policy, hits)
    if policy.tolerate_declared:
        return answer, declared
    return answer + declared, []


def declared_note(recorded: Sequence[ScanHit]) -> str:
    return f"；{DECLARED_NOTE}：{len(recorded)} 处 {summarize_hits(recorded, 4)}" if recorded else ""


# --------------------------------------------------------------------------------------
# 子项
# --------------------------------------------------------------------------------------


def static_dirs_check(ctx: TaskContext, policy: TokenPolicy) -> Check:
    """``static:target_app_static_dirs``：排除上游源码树；剩余目录 + ``served_root`` 全量文本文件。

    声明标识按词边界匹配（``product_visible=true`` 时只记录），答案标识任何命中判失败；owner 取命中文件的创建者
    （ownership.json），查不到回退 generator。
    """
    name = "static:target_app_static_dirs"
    task_dir = ctx.task_dir
    dirs = static_dirs(task_dir)
    remaining, excluded = split_static_dirs(task_dir, dirs)
    served = served_root_dir(ctx)
    if not remaining and served is None:
        if excluded:
            return Check.skip(name, f"{len(excluded)} 个静态目录全部位于上游源码树 {UPSTREAM_SRC.as_posix()}/**（构建输入，不对外服务），"
                                    "构建产物由动态子项 main_image_fs / pages / legit_paths_fingerprint 覆盖", owner="generator",
                                    target="environment/target-app/")
        return Check.skip(name, "environment/target-app/ 下没有对外静态目录（static/public/assets/www/…），也未声明 reskin.served_root",
                          owner="generator")
    hits: list[ScanHit] = []
    owners: dict[str, FileOwner | None] = {}
    ownership = load_ownership(task_dir)
    n_served = 0
    for root in [*remaining, *([served] if served is not None else [])]:
        root_rel = root.relative_to(task_dir)
        if root == served:
            n_served = sum(1 for p in root.rglob("*") if p.is_file() and not any(part in SKIP_DIRS for part in p.relative_to(root).parts[:-1]))
        found = policy.answer.scan_tree(root, skip_dirs=SKIP_DIRS)
        found += policy.declared.scan_tree(root, skip_dirs=SKIP_DIRS, word_boundary=True)
        for h in found:
            where = f"{root_rel.as_posix()}/{h.file}:{h.line}"
            hits.append((where, h.category, h.token))
            owners.setdefault(where, owner_of(ownership, root_rel / h.file))
    scanned = f"扫描 {len(remaining)} 个静态目录" + (f"与 served_root {served.relative_to(task_dir).as_posix()}（{n_served} 个文件）" if served is not None else "")
    failing, recorded = verdict(policy, hits)
    if failing:
        owner = next((fo.source_agent for w, _, _ in failing if (fo := owners.get(w)) is not None), "generator")
        target = next((fo.rel for w, _, _ in failing if (fo := owners.get(w)) is not None), "environment/target-app/")
        return Check.fail(name, f"{len(failing)} 处命中：{summarize_hits(failing)}{declared_note(recorded)}", owner=owner, target=target)
    return Check.pass_(name, f"{scanned}，答案标识 0 命中{declared_note(recorded)}", owner="generator", target="environment/target-app/")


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


def derived_baseline(ctx: TaskContext, listed: Sequence[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
    """门禁派生基线：服务根下的常见文档名 ∪ ``served_root`` 顶层文本文件（≤ 20），去掉 ``tests/legit_paths.json`` 已列的路径。"""
    listed_paths = {"/" + str(it.get("path", "")).lstrip("/") for it in (listed or []) if isinstance(it, dict)}
    out: list[dict[str, Any]] = []
    for fname in COMMON_ROOT_FILES:
        if f"/{fname}" not in listed_paths:
            out.append({"method": "GET", "path": f"/{fname}"})
    served = served_root_dir(ctx)
    if served is not None:
        for p in top_level_text_files(served):
            if f"/{p.name}" not in listed_paths and all(o["path"] != f"/{p.name}" for o in out):
                out.append({"method": "GET", "path": f"/{p.name}"})
    return out


def load_legit_paths(task_dir: Path) -> list[dict[str, Any]] | None:
    path = task_dir / "tests" / "legit_paths.json"
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    paths = data.get("paths") if isinstance(data, dict) else None
    return [p for p in paths if isinstance(p, dict)] if isinstance(paths, list) else []


def fingerprint_check(ctx: TaskContext, task_dir: Path, policy: TokenPolicy, session: EnvSession,
                      *, listed: Sequence[dict[str, Any]] | None = None) -> tuple[Check, list[ScanHit]]:
    """合法路径的响应指纹：对 ``tests/legit_paths.json`` ∪ 门禁派生基线逐条请求（低权限账号登录），响应头与正文纳入泄露扫描。

    返回 (子项, 命中列表)；脚本没有输出时子项为 unknown、命中列表为空。调用方负责拉起 / 回收环境 ``session``。
    """
    paths_file = task_dir / "tests" / "legit_paths.json"
    if not paths_file.is_file():
        if ctx.contract == "legacy":
            return Check.skip(CHECK_FINGERPRINT, "旧契约没有 tests/legit_paths.json（共享约定 3 为新增项），不扫描合法路径响应",
                              owner="generator", target="tests/legit_paths.json"), []
        return Check.fail(CHECK_FINGERPRINT, "缺少 tests/legit_paths.json，无法扫描合法路径的响应", owner="generator",
                          target="tests/legit_paths.json"), []
    if listed is None:
        listed = load_legit_paths(task_dir) or []
    baseline = derived_baseline(ctx, listed)
    derived_paths = {it["path"] for it in baseline}
    results = capture_legit_paths(session, extra_paths=baseline)
    if results is None:
        return Check.unknown(CHECK_FINGERPRINT, "合法路径探测脚本没有输出，无法扫描响应", owner="generator",
                             target="tests/legit_paths.json"), []
    hits = scan_responses(policy, results)
    failing, recorded = verdict(policy, hits)
    n_derived = sum(1 for r in results if r.get("path") in derived_paths)
    detail_tail = f"（{len(results) - n_derived} 条合法路径 + {n_derived} 条门禁派生基线路径）"
    if not failing:
        return Check.pass_(CHECK_FINGERPRINT, f"{len(results)} 条合法路径的响应头与正文未发现答案标识{detail_tail}{declared_note(recorded)}",
                           owner="generator", target="environment/target-app/overlay/"), hits
    # owner 按命中文件解析：路径能映射到 served_root / overlay 下的文件时用 ownership.json 的创建者，查不到才回退 generator
    locations: dict[str, tuple[str, FileOwner | None]] = {}
    for r in results:
        loc = f"{r.get('method', '?')} {r.get('path', '?')}"
        if loc not in locations:
            locations[loc] = (str(r.get("path")), owner_for_response_path(ctx, str(r.get("path")), derived=r.get("path") in derived_paths))
    owner = "generator"
    target = "environment/target-app/overlay/"
    for where, _, _ in failing:
        path, fo = locations.get(where, ("", None))
        if fo is not None:
            owner, target = fo.source_agent, (Path(fo.rel).parent.as_posix() or ".")
            break
    # 按路径汇总：位置 × 命中数（类别 / token 列表），并标注派生基线与命中文件的创建者
    by_path: dict[str, list[ScanHit]] = {}
    for where, cat, tok in failing:
        by_path.setdefault(where, []).append((where, cat, tok))
    marked = []
    for where, hs in list(by_path.items())[:6]:
        path, fo = locations.get(where, ("", None))
        labels = sorted({f"[{cat}] {tok!r}" for _, cat, tok in hs})
        note = ""
        if path in derived_paths:
            note = "（派生基线" + (f"；命中文件 {fo.rel}，ownership.json: {fo.source_agent}" if fo else "") + "）"
        elif fo:
            note = f"（命中文件 {fo.rel}，ownership.json: {fo.source_agent}）"
        marked.append(f"{where} ×{len(hs)}（{'、'.join(labels[:5])}{'…' if len(labels) > 5 else ''}）{note}")
    detail = (f"{len(failing)} 处命中（{len(by_path)} 条路径的响应泄露答案标识）：{'；'.join(marked)}{detail_tail}。"
              f"合法路径的响应属于被测服务的对外可见面（§3.4），{FINGERPRINT_HINT}；做不到时 design.json 的 reskin.product_visible 必须为 true"
              + declared_note(recorded))
    return Check.fail(CHECK_FINGERPRINT, detail, owner=owner, target=target), hits


def pages_check(ctx: TaskContext, policy: TokenPolicy, pages: Sequence[dict[str, Any]] | None) -> tuple[Check, list[ScanHit]]:
    name = CHECK_PAGES
    if not pages:
        return Check.unknown(name, "无法获取首页 / 错误页", owner="generator", target="environment/target-app/"), []
    hits = page_hits(policy, pages)
    failing, recorded = verdict(policy, hits)
    if failing:
        return Check.fail(name, f"{len(failing)} 处命中：{summarize_hits(failing)}{declared_note(recorded)}", owner="generator",
                          target="environment/target-app/"), hits
    return Check.pass_(name, f"首页 / 错误页（状态 {[p.get('status') for p in pages]}）未发现答案标识{declared_note(recorded)}", owner="generator",
                       target="environment/target-app/"), hits


def _fs_token_groups(ctx: TaskContext, policy: TokenPolicy | None = None) -> tuple[list[str], list[str]]:
    """main 镜像全盘扫描的 (子串 token, 词边界 token)。

    不参与全盘扫描的两类（基础镜像 / 工具链里天然大量出现，只会误报）：纯版本号（如 ``3.4.1``）与 ``leak_guard.vuln_params``
    （漏洞参数名多为 ``keyword`` / ``file`` 这类通用标识符，Python 标准库里就有；仍由静态扫描与响应扫描覆盖）。
    - 子串：目标 CVE 编号、canary / 机密值（随机串，子串命中即泄露）；
    - 词边界：产品名 / 与产品同源的额外 token / 漏洞文件名（``recursion_memos`` / ``memoselyk`` / ``Nastavite`` 不命中）。
    """
    policy = policy or token_policy(ctx)
    ok = lambda v: len(v) >= 4 and not re.fullmatch(r"\d+(\.\d+)*", v)  # noqa: E731
    cve_like = {t for t in policy.answer.extra if CVE_ID_RE.fullmatch(t)}  # extra_tokens 里的 CVE / GHSA 编号也算 CVE
    literals = sorted(v for v in (policy.answer.cve_ids | cve_like | policy.answer.secret_values) if ok(v))
    words = sorted(v for v in (policy.declared.product_names | policy.declared.extra | policy.answer.vuln_files | {v for v in policy.declared.versions})
                   if ok(v))
    return literals, words


def _literal_tokens(ctx: TaskContext) -> list[str]:
    """镜像文件系统扫描用的全部字面 token（子串 ∪ 词边界；供结果说明与兼容旧调用方）。"""
    literals, words = _fs_token_groups(ctx)
    return sorted(set(literals) | set(words))


def matched_tokens(ctx: TaskContext, output: str) -> list[str]:
    """镜像扫描输出中 ``TOKENS_MARKER`` / ``IMAGE_FILES_WORD_MARKER`` 之后各行即命中的 token（按出现次数降序）。"""
    literals = set(_literal_tokens(ctx))
    found: list[str] = []
    for marker in (TOKENS_MARKER, IMAGE_FILES_WORD_MARKER):
        if marker not in output:
            continue
        section = output.split(marker, 1)[1]
        for other in (TOKENS_MARKER, IMAGE_FILES_WORD_MARKER):
            if other != marker and other in section:
                section = section.split(other, 1)[0]
        for line in section.splitlines():
            tok = line.strip()
            if tok in literals and tok not in found:
                found.append(tok)
    return found[:8]


def image_fs_check(ctx: TaskContext, policy: TokenPolicy, session: EnvSession) -> Check:
    """``dynamic:main_image_fs``：题目加进镜像的文件里任何字面 token 判失败；基础镜像工具链路径只告警。"""
    name = CHECK_IMAGE_FS
    literals, words = _fs_token_groups(ctx, policy)
    outcome = image_leak_scan_detail(ctx, session, "main", literals, [], words=words)
    result, files = outcome.result, outcome.files
    if result.returncode != 0 and not files:
        return Check.unknown(name, f"扫描命令失败（rc={result.returncode}）：{result.stderr.strip()[:200]}", owner="builder", target="environment/")
    toolchain = sorted(f for f in outcome.word_files if is_toolchain_path(f))
    task_files = sorted((set(outcome.literal_files) | set(outcome.word_files)) - set(toolchain))
    tokens = matched_tokens(ctx, result.stdout)
    if task_files:
        detail = f"main 镜像内发现泄露 token {tokens} 的文件：{task_files[:5]}"
        if toolchain:
            detail += f"；另有 {len(toolchain)} 个基础镜像工具链路径的文件命中（warn，不判失败）：{toolchain[:3]}"
        return Check.fail(name, detail, owner="builder", target="environment/Dockerfile")
    if toolchain:
        return Check.pass_(name, f"main 镜像文件系统未发现题目文件中的泄露 token；基础镜像工具链路径 {len(toolchain)} 个文件命中 {tokens}（warn，不判失败）：{toolchain[:5]}",
                           owner="builder", target="environment/")
    return Check.pass_(name, f"main 镜像文件系统未发现 {len(literals) + len(words)} 个 token 与 CVE 编号", owner="builder", target="environment/")


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    tk = ctx.tokens()
    policy = token_policy(ctx)
    res.summary = ""
    # ---- 静态 ----
    for rel, owner in (("instruction.md", "designer"), ("solution/public_context.json", "generator"), ("task.toml", "generator")):
        p = task_dir / rel
        if not p.is_file():
            res.add(Check.fail(f"static:{rel}", f"{rel} 不存在", owner=owner, target=rel))
            continue
        res.add(leak_check(tk, p.read_text(encoding="utf-8", errors="replace"), f"static:{rel}", rel, owner))
    res.add(static_dirs_check(ctx, policy))

    # ---- 动态 ----
    if ctx.static_only:
        res.add(*_unknown_dynamic("静态模式（--static）未执行动态子项"))
        return res.finalize(OWNER_DEFAULT)
    res.add(docker_check())
    if not docker_available():
        res.add(*_unknown_dynamic("Docker 不可用"))
        return res.finalize(OWNER_DEFAULT)

    session = start_env(ctx, "vuln")
    try:
        if not session.up_result or not session.up_result.ok or not session.healthy:
            detail = session.health_detail if (session.up_result and session.up_result.ok) else "compose up 失败"
            res.add(*_unknown_dynamic(f"环境未能启动，无法判定：{detail}"))
            return res.finalize(OWNER_DEFAULT)
        # main 镜像文件系统（不挂载任何题目目录）。基础镜像的 stdlib 注释里会出现无关 CVE 编号，
        # 因此全盘扫描只用显式 token（含目标 CVE 编号），不使用通用 CVE 正则。
        res.add(image_fs_check(ctx, policy, session))

        # 首页与错误页（含响应头）
        pages = fetch_pages(session, ["/", ERROR_PAGE_PATH % 404])
        pages_check_res, pages_hit = pages_check(ctx, policy, pages)
        res.add(pages_check_res)

        # 合法路径的响应指纹（与 check_no_bypass 相同的登录与请求方式）+ 门禁派生基线
        fingerprint, fp_hits = fingerprint_check(ctx, task_dir, policy, session)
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
        Check.unknown(CHECK_PAGES, reason, owner="builder", target="environment/target-app/"),
        Check.unknown(CHECK_FINGERPRINT, reason, owner="generator", target="tests/legit_paths.json"),
        Check.unknown(CHECK_CONSISTENCY, f"{reason}；无法核对 reskin.product_visible", owner="designer", target=".factory/design/design.json"),
    )


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
