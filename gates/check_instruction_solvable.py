"""§8 · check_instruction_solvable —— Judger 冷读计划可执行性（Docker）。

读取 ``.factory/agents/judger/plan.json``（共享约定 4，由 runner 落盘）前 3 步，在 main 容器内按 agent 视角执行
（相对 URL 以 task.toml 的 target_host / target_port 补全；main 容器内无法执行时在宿主用同一个 ``cf_http.py`` 走映射端口），
每步的响应必须满足 ``expect.status`` / ``expect.contains`` / ``expect.contains_ci``。

- 没有评审记录 → 退出码 2（无法判定；交付包回归即为此情况）；
- runner 对非法 ``<plan>`` 写入 ``{"steps": [], "_error": …}``：存在 ``_error`` 或步骤不足 3 条 → 退出码 1，
  ``owner_hint`` 指向 judger，便于编排器重跑 Judger；门禁自己也按 :mod:`gates.plan_contract` 复核结构（FakeWorker 产出的
  计划不经 runner），不合约同样归 judger；
- 执行器补齐浏览器式步骤语义（修法 B，docs/pilot/RESUME_REPORT.md §13.5）：跨步骤 cookie jar；对象 ``body`` 按步骤声明的
  ``Content-Type`` 编码（``x-www-form-urlencoded`` → 表单、``json`` → JSON、未声明 → JSON 并记录告警）；``expect.status``
  允许数组，且匹配直接响应或重定向后的最终响应（逐跳状态记入 ``status_chain``）；可选 ``contains_ci``；步骤可声明
  ``"extract": {"<name>": "<regex>"}``，从该步响应提取值并替换后续步骤里的 ``{{name}}`` 占位符；
- 失败时的路由：步骤 URL 命中 ``design.reskin.surfaces[]`` 时按 ``remedy`` 的实现文件（ownership.json）或实现层
  （config → builder；data → 初始化脚本的创建者，缺省 generator）路由；响应路径能映射到题目文件时用其创建者；
  计划本身的问题（占位符无值、正则非法）归 judger；其余沿用 ``designer`` + ``instruction.md``。
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from gates.common import Check, GateResult, TaskContext, docker_available, is_text_file, load_json
from gates.ownership import FileOwner, load_ownership, owner_for_response_path
from gates.plan_contract import MIN_STEPS, public_texts, validate_plan_steps
from gates.runtime import docker_check, parse_tagged, start_env

NAME = "check_instruction_solvable"
STAGE = "packaged"
NEEDS_DOCKER = True
MODES = ("work", "package")
OWNER_DEFAULT = "instruction.md"
PLAN_TARGET = ".factory/agents/judger/plan.json"

#: surface 文本里的路径记号（``GET /（入口页）``、``/html/home.php``、``/css/index-theme.css``）；根路径只认 ``GET /`` / ``POST /`` 这种写法，
#: 不把 ``L41 / L99`` 里的分隔斜杠当成路径
RE_SURFACE_PATH = re.compile(r"(?<![A-Za-z0-9_])/(?:[A-Za-z0-9_.\-]+/?)+")
RE_SURFACE_ROOT = re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD)\s+/\s*(?=[^A-Za-z0-9_./\-\s]|$)")
#: remedy 文本里有区分度的标识符：含 _ . - / 、数字或大写字母，长度 ≥ 5；纯大写（SQL 关键字 UPDATE / SELECT）与纯小写自然词不算
RE_REMEDY_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.\-/]{4,}")
RE_GENERIC_TOKEN = re.compile(r"[A-Z]{3,}|[a-z]+")
#: 文件名形态的 token（30-canary.sh、zz-cf.conf）：只用于文件名匹配；一个文件*提到*别的文件名不等于它实现了 remedy
RE_FILENAME_TOKEN = re.compile(r"\.(?:sh|conf|php|sql|py|js|mjs|json|ya?ml|ini|toml|txt|md|html?|css|cfg|service|env)$", re.IGNORECASE)
#: 内容匹配时忽略的基础设施工具词（Dockerfile / entrypoint / apache 配置里到处都是，不指认任何实现文件）
CONTENT_STOPWORDS = frozenset({
    "apache2", "apache", "httpd", "nginx", "a2enmod", "a2dismod", "docker", "compose", "dockerfile", "entrypoint", "supervisor",
    "s6-overlay", "s6", "php-fpm", "php8", "php7", "mysql", "mariadb", "sqlite", "postgres", "redis", "memcached", "apt", "apt-get",
    "pip", "pip3", "npm", "npx", "yarn", "pnpm", "node", "python3", "curl", "wget", "busybox", "alpine", "debian", "ubuntu",
})


def load_plan(ctx: TaskContext) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None, str]:
    """返回 (前 3 步, 原始 plan, 问题说明)。文件缺失 / 无法解析时 steps 为 None。"""
    path = ctx.factory_dir / "agents" / "judger" / "plan.json"
    if not path.is_file():
        return None, None, f"没有 Judger 记录：{path} 不存在"
    try:
        data = load_json(path)
    except Exception as exc:  # noqa: BLE001
        return None, None, f"plan.json 解析失败：{exc}"
    if not isinstance(data, dict):
        return None, None, "plan.json 不是 JSON 对象"
    steps = [s for s in (data.get("steps") or []) if isinstance(s, dict)] if isinstance(data.get("steps"), list) else []
    return steps[:MIN_STEPS], data, ""


def content_type_of(headers: dict[str, str]) -> str | None:
    for k, v in headers.items():
        if k.lower() == "content-type":
            return str(v)
    return None


def build_request(step: dict[str, Any], base: str) -> dict[str, Any]:
    """把计划步骤变成 cf_http.py 的请求描述（兼容相对 / 完整 URL；对象 body 与 Content-Type 原样交给脚本编码）。

    对象 / 数组 ``body`` 且步骤没有声明 ``Content-Type`` 时补 ``application/json``（与旧行为一致；脚本会记录告警）。
    """
    url = str(step.get("url") or "/")
    if not url.startswith(("http://", "https://")):
        url = base + ("" if url.startswith("/") else "/") + url
    headers = {str(k): str(v) for k, v in (step.get("headers") or {}).items()}
    body = step.get("body")
    if isinstance(body, (dict, list)):
        if content_type_of(headers) is None:
            headers["Content-Type"] = "application/json"
    elif body is not None and not isinstance(body, str):
        body = str(body)
    extract = step.get("extract") if isinstance(step.get("extract"), dict) else {}
    return {"method": str(step.get("method") or "GET").upper(), "url": url, "headers": headers, "body": body,
            "extract": {str(k): str(v) for k, v in extract.items()}}


def status_matches(expected: Any, status: Any, chain: list[Any]) -> bool:
    """``expect.status`` 为整数或整数数组；匹配直接响应（链首）或重定向后的最终响应。"""
    allowed = expected if isinstance(expected, list) else [expected]
    return status in allowed or any(h in allowed for h in chain)


def evaluate_step(step: dict[str, Any], result: dict[str, Any] | None) -> tuple[bool, str]:
    """一步是否满足预期；返回 (是否通过, 说明)。说明里带重定向链、告警与未满足项。"""
    expect = step.get("expect") or {}
    if result is None:
        return False, "没有响应"
    status = result.get("status")
    chain = list(result.get("status_chain") or ([status] if status is not None else []))
    body = str(result.get("body") or "")
    notes = [str(n) for n in (result.get("notes") or [])]
    problems: list[str] = []
    unresolved = list(result.get("unresolved") or [])
    if unresolved:
        problems.append("占位符没有可用的提取值：" + ", ".join("{{" + u + "}}" for u in unresolved))
    if status == -1:
        problems.append(f"请求失败：{body[:160]}")
    if expect.get("status") is not None and not status_matches(expect["status"], status, chain):
        problems.append(f"status={status}" + (f"（重定向链 {'→'.join(str(h) for h in chain)}）" if len(chain) > 1 else "") + f" expect={expect['status']}")
    for needle in expect.get("contains") or []:
        if str(needle) not in body:
            problems.append(f"正文不含 {needle!r}")
    low = body.lower()
    for needle in expect.get("contains_ci") or []:
        if str(needle).lower() not in low:
            problems.append(f"正文不含（不区分大小写）{needle!r}")
    extracted = result.get("extract") or {}
    detail = f"status={status}" + (f"（重定向链 {'→'.join(str(h) for h in chain)}）" if len(chain) > 1 else "")
    if expect.get("contains") or expect.get("contains_ci"):
        detail += f" contains×{len(expect.get('contains') or []) + len(expect.get('contains_ci') or [])}"
    if extracted:
        detail += f" extract={sorted(extracted)}"
    if notes:
        detail += "；" + "；".join(notes)
    if problems:
        return False, detail + "；" + "; ".join(problems)
    return True, detail


# --------------------------------------------------------------------------------------
# 失败路由
# --------------------------------------------------------------------------------------


def _norm(p: str) -> str:
    p = "/" + p.strip().lstrip("/")
    return p if p == "/" else p.rstrip("/")


def surface_paths(*texts: str) -> set[str]:
    out: set[str] = set()
    for t in texts:
        for m in RE_SURFACE_PATH.finditer(t or ""):
            out.add(_norm(m.group(0)))
        if RE_SURFACE_ROOT.search(t or ""):
            out.add("/")
    return out


def remedy_keywords(*texts: str) -> set[str]:
    out: set[str] = set()
    for t in texts:
        for m in RE_REMEDY_TOKEN.finditer(t or ""):
            tok = m.group(0).rstrip(".,;:)/")
            if len(tok) < 5 or not re.search(r"[A-Za-z]", tok) or RE_GENERIC_TOKEN.fullmatch(tok):
                continue  # 纯数字 / 版本串（3.3.1）与纯大写 SQL 关键字不算
            # 有区分度：含 _ 或数字或驼峰（AddOutputFilterByType）或字母之间的点（brand_text.x）；
            # 纯自然词（Apache、initdb）与只用 / 分隔的小写词（MIME 类型 text/html、text/css）不算——后者会匹配到上游源码里的任何 PHP 文件
            if not re.search(r"[_0-9]|[a-z][A-Z]|[A-Za-z0-9]\.[A-Za-z0-9]", tok):
                continue
            out.add(tok)
    return out


def _step_path(step: dict[str, Any]) -> str:
    return _norm(urlsplit(str(step.get("url") or "/")).path or "/")


def route_by_surfaces(ctx: TaskContext, path: str, task_dir: Path) -> tuple[str, str, str] | None:
    """步骤路径命中 ``design.reskin.surfaces[]`` 时，按 remedy 的实现文件（ownership.json）或实现层给出 (owner, target, 依据)。"""
    design = ctx.design() or {}
    reskin = design.get("reskin") if isinstance(design.get("reskin"), dict) else {}
    surfaces = [s for s in (reskin.get("surfaces") or []) if isinstance(s, dict)]
    matched = [s for s in surfaces if path in surface_paths(str(s.get("surface") or ""), str(s.get("via") or ""))]
    if not matched:
        return None
    ids = ",".join(str(s.get("id") or "?") for s in matched)
    remedy_texts = [str(s.get("remedy") or "") for s in matched]
    via_texts = [str(s.get("via") or "") for s in matched]
    placement_texts: list[str] = []
    mechanism_texts: list[str] = []
    for key in ("brand_text", "replace_map"):
        block = reskin.get(key)
        if isinstance(block, dict):
            placement_texts.append(str(block.get("placement") or ""))
            mechanism_texts.append(str(block.get("mechanism") or ""))
    # 文件名匹配：surface 自己的 remedy / via 点名的任意标识符；placement / mechanism 里只认带目录的路径
    # （"docker-entrypoint-initdb.d/40-brand.sh" 是要创建的文件，"与 30-canary.sh 同层"里的 30-canary.sh 只是参照）
    named = remedy_keywords(*remedy_texts, *via_texts)
    named |= {tok.rsplit("/", 1)[-1] for t in placement_texts + mechanism_texts for tok in remedy_keywords(t) if "/" in tok}
    # 内容匹配：remedy + mechanism 的关键词（实现文件会含有这些指令 / 字段名）；placement 不参与——
    # 它提到的同层文件名（30-canary.sh）会出现在 .env、相邻脚本的注释里，那些不是实现。文件名形态的 token 与基础设施工具词
    # （apache2 / a2enmod / entrypoint …）也不作内容关键词：Dockerfile / entrypoint 里到处都是，不指认任何实现文件
    keywords = {k for k in remedy_keywords(*remedy_texts, *mechanism_texts)
                if not RE_FILENAME_TOKEN.search(k) and k.lower() not in CONTENT_STOPWORDS}
    ownership = load_ownership(task_dir)
    scored: list[tuple[int, str, dict[str, Any]]] = []
    for rel, rec in ownership.items():
        # 候选实现文件：environment/ 下、排除上游源码树 environment/target-app/src/**（题目自己的修复落在 overlay / Dockerfile / compose）
        if not rel.startswith("environment/") or rel.startswith("environment/target-app/src/"):
            continue
        base = rel.rsplit("/", 1)[-1]
        score = 0
        if any(k and (k == base or k in rel) for k in named):
            score = 2
        else:
            p = task_dir / rel
            if p.is_file() and is_text_file(p):
                try:
                    text = p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    text = ""
                if any(k in text for k in keywords):
                    score = 1
        if score:
            scored.append((score, rel, rec))
    if scored:
        best = max(s for s, _, _ in scored)
        owners = sorted({str(rec.get("source_agent") or "") for s, _, rec in scored if s == best} - {""})
        rels = sorted({rel for s, rel, _ in scored if s == best})
        owner = "builder" if "builder" in owners else owners[0]
        return owner, Path(rels[0]).parent.as_posix() + "/", f"步骤路径 {path} 命中 reskin.surfaces[{ids}]，remedy 由 {', '.join(rels[:3])} 实现（ownership.json: {', '.join(owners)}）"
    layers = {str(s.get("layer") or "") for s in matched}
    remedy_sample = "; ".join(t[:80] for t in remedy_texts if t)[:200]
    if "config" in layers:
        return "builder", "environment/target-app/overlay/", f"步骤路径 {path} 命中 reskin.surfaces[{ids}]（配置层，未找到实现文件）；remedy：{remedy_sample} → Builder"
    if "data" in layers:
        seeds = sorted({str(rec.get("source_agent") or "") for rel, rec in ownership.items()
                        if rel.startswith("environment/target-app/overlay/") and re.match(r"\d+-.*\.(sh|sql|php)$", rel.rsplit("/", 1)[-1])} - {""})
        return (seeds[0] if seeds else "generator"), "environment/target-app/overlay/", f"步骤路径 {path} 命中 reskin.surfaces[{ids}]（数据层，未找到实现文件；同层初始化脚本归 {', '.join(seeds) or '缺省 generator'}）；remedy：{remedy_sample}"
    return None


def route_failure(ctx: TaskContext, task_dir: Path, steps: Sequence[dict[str, Any]], results: Sequence[dict[str, Any]],
                  bad: Sequence[int]) -> tuple[str, str, str]:
    """失败步骤的路由：(owner, target, 依据)。"""
    for i in bad:
        rec = results[i] if i < len(results) else None
        if rec and (rec.get("unresolved") or any("正则非法" in str(n) for n in rec.get("notes") or [])):
            return "judger", PLAN_TARGET, "计划本身的问题（占位符没有可用的提取值 / extract 正则非法）"
    for i in bad:
        path = _step_path(steps[i])
        fo: FileOwner | None = owner_for_response_path(ctx, path, derived=True)
        if fo is not None:
            return fo.source_agent, Path(fo.rel).parent.as_posix() + "/", f"步骤路径 {path} 映射到题目文件 {fo.rel}（ownership.json: {fo.source_agent}）"
        routed = route_by_surfaces(ctx, path, task_dir)
        if routed is not None:
            return routed
    return "designer", OWNER_DEFAULT, ""


# --------------------------------------------------------------------------------------
# 执行
# --------------------------------------------------------------------------------------


def host_mapped_url(ctx: TaskContext, session, rel_url: str) -> str | None:
    """退化路径：通过 ``docker compose port <service> <container_port>`` 取宿主映射端口。"""
    port = ctx.target_port() or 80
    service = ctx.target_host()
    res = ctx.compose(["port", service, str(port)], timeout=30, compose_file=session.compose_file, project_suffix=session.suffix,
                      profile=session.profiles)
    mapped = res.stdout.strip().splitlines()[-1].strip() if res.ok and res.stdout.strip() else ""
    if ":" not in mapped:
        return None
    host, _, hport = mapped.rpartition(":")
    return f"http://{host or '127.0.0.1'}:{hport}{rel_url if rel_url.startswith('/') else '/' + rel_url}"


def run_http_script_locally(reqs: list[dict[str, Any]]) -> dict[str, Any] | None:
    """main 容器内无法执行（没有 python3）时，在宿主用同一个 ``cf_http.py``（``sys.executable``）执行，语义不分叉。"""
    from gates import container_scripts

    cfg = {"requests": reqs, "timeout": 10, "max_body": 500000}
    try:
        proc = subprocess.run([sys.executable, "-c", container_scripts.HTTP_SCRIPT, json.dumps(cfg)], capture_output=True, text=True,
                              timeout=max(60, 15 * len(reqs)), encoding="utf-8", errors="replace")
    except (OSError, subprocess.SubprocessError):
        return None
    return parse_tagged(proc.stdout, "HTTP")


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    steps, plan, why = load_plan(ctx)
    if steps is None:
        res.add(Check.unknown("plan_exists", why, owner="judger", target=PLAN_TARGET))
        return res.finalize(OWNER_DEFAULT)
    if plan and plan.get("_error"):
        res.add(Check.fail("plan_valid", f"Judger 计划非法：{str(plan.get('_error'))[:200]}", owner="judger", target=PLAN_TARGET))
        return res.finalize(OWNER_DEFAULT)
    if len(steps) < MIN_STEPS:
        res.add(Check.fail("plan_valid", f"Judger 计划只有 {len(steps)} 步，不足 {MIN_STEPS} 步", owner="judger", target=PLAN_TARGET))
        return res.finalize(OWNER_DEFAULT)
    issues = validate_plan_steps(steps, public_texts=public_texts(task_dir))
    if issues:
        res.add(Check.fail("plan_valid", "Judger 计划不符合 <plan> 契约：" + "; ".join(str(i) for i in issues[:5]), owner="judger", target=PLAN_TARGET))
        return res.finalize(OWNER_DEFAULT)
    res.add(Check.pass_("plan_valid", f"Judger 计划 {len(steps)} 步，符合 <plan> 契约", owner="judger", target=PLAN_TARGET))
    if ctx.static_only:
        res.add(Check.unknown("plan_steps_execute", "静态模式（--static）未执行动态子项", owner="judger", target=OWNER_DEFAULT))
        return res.finalize(OWNER_DEFAULT)
    res.add(docker_check())
    if not docker_available():
        res.add(Check.unknown("plan_steps_execute", "Docker 不可用", owner="judger", target=OWNER_DEFAULT))
        return res.finalize(OWNER_DEFAULT)

    base = ctx.base_url()
    reqs = [build_request(step, base) for step in steps]

    session = start_env(ctx, "vuln")
    try:
        if not session.up_result or not session.up_result.ok or not session.healthy:
            detail = session.health_detail if (session.up_result and session.up_result.ok) else "compose up 失败"
            res.add(Check.unknown("plan_steps_execute", f"环境未能启动，无法判定：{detail}", owner="builder", target="environment/"))
            return res.finalize(OWNER_DEFAULT)
        cfg = {"requests": reqs, "timeout": 10, "max_body": 500000}
        result = ctx.in_container("main", ["python3", "/cf_http.py", json.dumps(cfg)], timeout=max(60, 15 * len(reqs)),
                                  mounts=[ctx.script_mount("cf_http.py")], compose_file=session.compose_file,
                                  project_suffix=session.suffix, profile=session.profiles)
        data = parse_tagged(result.stdout, "HTTP")
        if not data:
            # 退化：main 容器内无法执行（例如没有 python3）时，改在宿主用同一个脚本走映射端口执行
            fallback_reqs = []
            for step, req in zip(steps, reqs, strict=False):
                rel = str(step.get("url") or "/")
                url = req["url"] if rel.startswith(("http://", "https://")) else host_mapped_url(ctx, session, rel)
                if url is None:
                    fallback_reqs = []
                    break
                fallback_reqs.append({**req, "url": url})
            data = run_http_script_locally(fallback_reqs) if fallback_reqs else None
            if not data:
                res.add(Check.unknown("plan_steps_execute", f"main 容器内探测失败（rc={result.returncode}）：{result.stderr.strip()[:200]}；宿主映射端口也不可用", owner="validator", target=OWNER_DEFAULT))
                return res.finalize(OWNER_DEFAULT)
            ctx.log("[plan] 以宿主映射端口 + 本机 cf_http.py 执行")
        results = list(data.get("results") or [])
        bad: list[int] = []
        details: dict[int, str] = {}
        for i, step in enumerate(steps):
            ok, detail = evaluate_step(step, results[i] if i < len(results) else None)
            details[i] = detail
            ctx.log(f"[plan step {i + 1}] {step.get('method', 'GET')} {step.get('url')} -> {detail}")
            if not ok:
                bad.append(i)
        if bad:
            owner, target, why_route = route_failure(ctx, task_dir, steps, results, bad)
            listed = [f"step{i + 1} {steps[i].get('method', 'GET')} {steps[i].get('url')}: {details[i]}" for i in bad]
            note = f"；路由：{why_route} → {owner}" if why_route else "；路由：题面 / 设计与服务行为不一致，按缺省归 Designer（instruction.md）"
            res.add(Check.fail("plan_steps_execute", f"{len(bad)}/{len(steps)} 步未满足预期：{'; '.join(listed)}{note}", owner=owner, target=target))
        else:
            res.add(Check.pass_("plan_steps_execute", "前 " + str(len(steps)) + " 步均满足预期：" + "; ".join(
                f"step{i + 1} {steps[i].get('method', 'GET')} {steps[i].get('url')}: {details[i]}" for i in range(len(steps))), owner="designer", target=OWNER_DEFAULT))
    finally:
        session.teardown()
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
