"""check_zero_leak 新判据（docs/pilot/RESUME_REPORT.md §13.2；docs/GATES.md §10）。

每条判据都有"放行什么"与"仍拦什么"的对照：

- 声明标识开关：``product_visible=true`` 时产品名 / 版本 / 同源 extra_token 在对外响应里只记录；答案标识（canary / CVE /
  vuln_param / vuln_file / 与产品无关的 extra_token）任何时候都判失败；``false`` 时行为不变（一致性子项同时失败）；
- 静态目录：排除 ``environment/target-app/src/**``（上游源码树），排除后没有剩余目录 → skip；剩余目录词边界匹配声明标识；
  ``reskin.served_root`` 声明后扫描其下全部文本文件，owner 按 ownership.json 解析；
- 镜像文件系统：词边界 + 基础镜像工具链路径只告警；题目自己加进镜像的文件判失败；
- 页面：声明标识放行；第三方 CDN URL 里的版本碰撞放行；
- 合法路径指纹：探测集 = 清单 ∪ 门禁派生基线（常见文档名 + served_root 顶层文件），不再只信 Generator 的清单。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import fixtures
import pytest

from gates import check_zero_leak
from gates.check_zero_leak import (
    TokenPolicy,
    derived_baseline,
    in_cdn_url,
    is_product_derived,
    is_toolchain_path,
    matched_tokens,
    scan_text,
    split_static_dirs,
    token_policy,
)
from gates.common import (
    EXIT_FAIL,
    EXIT_OK,
    CmdResult,
    LeakTokens,
    TaskContext,
    validate_schema,
    word_pattern,
)
from gates.runtime import ImageLeakScan

PRODUCT = "memos"
VERSION = "0.21.0"


def _set_design(task: Path, **overrides: Any) -> dict[str, Any]:
    p = task / ".factory" / "design" / "design.json"
    d = json.loads(p.read_text(encoding="utf-8"))
    for k, v in overrides.items():
        if isinstance(v, dict) and isinstance(d.get(k), dict):
            d[k] = {**d[k], **v}
        else:
            d[k] = v
    p.write_text(json.dumps(d), encoding="utf-8")
    return d


def _set_ownership(task: Path, files: dict[str, str]) -> None:
    p = task / ".factory" / "ownership.json"
    data = json.loads(p.read_text(encoding="utf-8")) if p.is_file() else {"version": 1, "files": {}}
    for rel, agent in files.items():
        data["files"][rel] = {"source_agent": agent, "last_edit_agent": agent}
    p.write_text(json.dumps(data), encoding="utf-8")


def _check(res, name: str):
    return next(c for c in res.checks if c.name == name)


def _legit(method: str, path: str, body: str = "", *, status: int = 200, headers: dict[str, str] | None = None, **extra: Any) -> dict[str, Any]:
    return {"method": method, "path": path, "expect_status": status, "status": status, "leak": [], "body_sample": body[:200], "body": body,
            "headers": {k.lower(): v for k, v in (headers or {}).items()}, **extra}


def _patch_env(monkeypatch: pytest.MonkeyPatch, legits: list[dict[str, Any]] | None, *, pages: list[dict[str, Any]] | None = None,
               scan: ImageLeakScan | None = None, seen: dict[str, Any] | None = None) -> None:
    """Docker 可用、环境健康；镜像扫描 / 页面 / 合法路径的响应由参数给出。"""

    def start_env(ctx, profile, **kw):
        from gates.runtime import EnvSession

        s = EnvSession(ctx=ctx, profiles=["vuln"], compose_file=Path("compose.yaml"))
        s.up_result = CmdResult(["up"], 0, "", "", 1.0)
        s.healthy = True
        s.health_detail = "ok"
        return s

    monkeypatch.setattr("gates.runtime.docker_available", lambda refresh=False: True)
    monkeypatch.setattr(check_zero_leak, "docker_available", lambda refresh=False: True)
    monkeypatch.setattr(check_zero_leak, "start_env", start_env)
    monkeypatch.setattr(check_zero_leak, "image_leak_scan_detail",
                        lambda ctx, session, service, literals, regexes, words=(): scan if scan is not None else ImageLeakScan(CmdResult([], 0, "", "", 0.1), [], []))
    monkeypatch.setattr(check_zero_leak, "fetch_pages", lambda session, paths: list(pages) if pages is not None else [{"status": 200, "headers": {}, "body": "<html>ok</html>"}])

    def in_container(self, service, cmd, timeout, mounts=(), compose_file=None, profile=None, stdin=None, project_suffix="", workdir=None, env=None):
        assert cmd[:2] == ["python3", "/cf_legit.py"]
        cfg = json.loads(cmd[2])
        if seen is not None:
            seen.update(cfg=cfg)
        return CmdResult(list(cmd), 0, "__CF_LEGIT__" + json.dumps({"login": {"status": 200}, "results": legits or []}) + "\n", "", 0.1)

    monkeypatch.setattr(TaskContext, "in_container", in_container)


def _run(task: Path, ctx: TaskContext):
    res = check_zero_leak.run(task, ctx)
    assert validate_schema(res.to_dict(), "gate_result") == [], res.to_dict()
    return res


# ---------------------------------------------------------------- token 分类


def test_extra_tokens_split_into_declared_and_answer_identifier() -> None:
    """与产品名 / 版本同源的 extra_token 是声明标识；CVE / GHSA / commit / 代码标识符 / canary 文件名是答案标识。"""
    tk = LeakTokens()
    tk.add_product(PRODUCT)
    tk.add_version(VERSION)
    tk.extra = {"usememos", "v0.21", "0.22.0", "CVE-2024-29029", "GHSA-9cqm-mgv9-vv9j", "bbd206e8930281eb", "GetImage", "32537214.png"}
    policy = TokenPolicy.from_tokens(tk, visible=True, product=PRODUCT)
    assert policy.declared.extra == {"usememos", "v0.21", "0.22.0"}
    assert policy.answer.extra == {"CVE-2024-29029", "GHSA-9cqm-mgv9-vv9j", "bbd206e8930281eb", "GetImage", "32537214.png"}
    assert policy.is_declared("product_name", PRODUCT) and policy.is_declared("version", VERSION) and policy.is_declared("extra_token", "usememos")
    assert not policy.is_declared("extra_token", "GetImage") and not policy.is_declared("vuln_file", "x.go")
    assert is_product_derived("docs.kanboard.org", "Kanboard", set()) and is_product_derived("6.2.6", "vite", {"6.2.2"})
    assert not is_product_derived("LabRedesCefetRJ", "WeGIA", set()) and not is_product_derived("", "WeGIA", set())


def test_word_boundary_substrings_do_not_hit_but_standalone_words_do() -> None:
    """recursion_memos / memoselyk / Nastavite 不命中；独立的 memos / vite 单词命中（按声明标识处理）。"""
    assert word_pattern(PRODUCT).search("recursion_memos = []") is None
    assert word_pattern(PRODUCT).search("memoselyk") is None
    assert word_pattern("vite").search("Nastavite") is None and word_pattern("vite").search("https://vite.dev/x") is not None
    assert word_pattern("vite").search("<script src=\"/@vite/client\">") is not None
    assert word_pattern(PRODUCT).search(" welcome to memos.") is not None
    assert word_pattern("1.2.36").search("v1.2.36") is not None and word_pattern("3.3.1").search("jquery/3.3.10/") is None
    tk = LeakTokens()
    tk.add_product(PRODUCT)
    policy = TokenPolicy.from_tokens(tk, visible=True, product=PRODUCT)
    assert scan_text(policy, "recursion_memos and memoselyk", "首页") == []
    assert scan_text(policy, "Welcome to memos, Nastavite", "首页") == [("首页", "product_name", "memos")]


def test_cdn_version_collision_is_not_a_product_identifier() -> None:
    tk = LeakTokens()
    tk.add_version("3.3.1")
    policy = TokenPolicy.from_tokens(tk, visible=False, product="WeGIA")
    cdn = '<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.3.1/jquery.min.js"></script>'
    assert in_cdn_url("3.3.1", cdn) and not in_cdn_url("3.3.1", "WeGIA version 3.3.1 released")
    assert scan_text(policy, cdn, "首页") == []
    assert scan_text(policy, "WeGIA version 3.3.1 released", "首页") == [("首页", "version", "3.3.1")]


# ---------------------------------------------------------------- 声明标识开关（页面 / 合法路径）


def test_product_visible_true_tolerates_declared_identifiers_in_pages_and_legit_paths(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """放行：首页与合法路径响应里出现产品名 / 版本 / 同源 extra_token → 三个子项都通过，命中写进 detail 供核对。"""
    _set_design(work_task, product={"name": PRODUCT, "vuln_version": VERSION}, leak_guard={"extra_tokens": ["usememos", "v0.21"]}, reskin={"product_visible": True})
    legits = [_legit("GET", "/api/me", json.dumps({"product": "memos", "version": "0.21.0", "alias": "usememos v0.21"}))]
    pages = [{"status": 200, "headers": {"Server": "memos"}, "body": f"<title>Memos</title><p>memos {VERSION}</p>"}, {"status": 404, "headers": {}, "body": ""}]
    _patch_env(monkeypatch, legits, pages=pages)
    res = _run(work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_OK
    fp, pg, cons = (_check(res, n) for n in (check_zero_leak.CHECK_FINGERPRINT, check_zero_leak.CHECK_PAGES, check_zero_leak.CHECK_CONSISTENCY))
    assert fp.status == "pass" and pg.status == "pass" and cons.status == "pass"
    assert "GET /api/me ×4（[extra_token] 'usememos'、[extra_token] 'v0.21'、[product_name] 'memos'、[version] '0.21.0'）" in fp.detail
    assert "product_visible=true" in fp.detail and "首页 ×3（[product_name] 'memos'、[version] '0.21.0'）" in pg.detail  # 响应头 Server + <title> + 版本
    assert "product_visible=true" in cons.detail


def test_product_visible_true_still_fails_on_answer_identifiers(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """仍拦：同一响应里出现 canary 值、CVE 编号、vuln_param、与产品无关的 extra_token → 合法路径子项失败，detail 只把它们算作命中。"""
    _set_design(work_task, product={"name": PRODUCT}, leak_guard={"vuln_params": ["debug_sort"], "extra_tokens": ["GetImage"]}, reskin={"product_visible": True})
    body = json.dumps({"product": "memos", "note": fixtures.CANARY, "ref": "CVE-2025-12345", "sort": "debug_sort", "fn": "GetImage"})
    _patch_env(monkeypatch, [_legit("GET", "/api/me", body)])
    res = _run(work_task, ctx_for(work_task))
    fp = _check(res, check_zero_leak.CHECK_FINGERPRINT)
    assert res.exit_code == EXIT_FAIL and fp.status == "fail" and fp.owner == "generator"
    assert f"[secret_value] '{fixtures.CANARY}'" in fp.detail and "[cve_id] 'CVE-2025-12345'" in fp.detail
    assert "[vuln_param] 'debug_sort'" in fp.detail and "[extra_token] 'GetImage'" in fp.detail
    assert fp.detail.count("[secret_value]") == 1 and "5 处命中（1 条路径" in fp.detail
    assert "声明标识已声明" in fp.detail and "[product_name] 'memos'" in fp.detail  # 产品名只在"已声明"备注里
    assert _check(res, check_zero_leak.CHECK_CONSISTENCY).status == "pass"  # 一致性只看声明标识是否已声明


def test_product_visible_true_still_fails_when_home_page_contains_canary(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    _set_design(work_task, product={"name": PRODUCT}, reskin={"product_visible": True})
    pages = [{"status": 200, "headers": {}, "body": f"<title>memos</title><!-- {fixtures.CANARY} -->"}, {"status": 404, "headers": {}, "body": "Not Found"}]
    _patch_env(monkeypatch, [], pages=pages)
    res = _run(work_task, ctx_for(work_task))
    pg = _check(res, check_zero_leak.CHECK_PAGES)
    assert res.exit_code == EXIT_FAIL and pg.status == "fail" and f"1 处命中：首页 ×1（[secret_value] '{fixtures.CANARY}'）" in pg.detail
    assert "[product_name] 'memos'" in pg.detail  # 声明标识仍写进 detail


def test_product_visible_false_fails_on_product_name_and_consistency(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """仍拦：product_visible=false 时产品名出现在首页与合法路径 → 两个子项都失败，一致性子项也失败并归 Designer。"""
    _set_design(work_task, product={"name": PRODUCT}, reskin={"product_visible": False})
    pages = [{"status": 200, "headers": {}, "body": "<title>memos</title>"}, {"status": 404, "headers": {}, "body": ""}]
    _patch_env(monkeypatch, [_legit("GET", "/api/me", '{"product": "memos"}')], pages=pages)
    res = _run(work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_FAIL
    assert _check(res, check_zero_leak.CHECK_PAGES).status == "fail" and _check(res, check_zero_leak.CHECK_FINGERPRINT).status == "fail"
    cons = _check(res, check_zero_leak.CHECK_CONSISTENCY)
    assert cons.status == "fail" and cons.owner == "designer" and "reskin.product_visible 为 false" in cons.detail
    assert "声明标识已声明" not in _check(res, check_zero_leak.CHECK_PAGES).detail


def test_product_visible_unknown_keeps_old_behaviour(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """无法得知 product_visible（package 模式且 manifest 未记录）→ 声明标识也不放行，与旧判据一致。"""
    batch = fixtures.make_package_batch(tmp_path, batch_name="pkg-noext", new_contract=True)
    task = next((batch / "tasks").iterdir())
    (task / "tests" / "legit_paths.json").write_text(json.dumps({"paths": [{"method": "GET", "path": "/api/me", "expect_status": 200}]}), encoding="utf-8")
    manifest = batch / "manifest.json"
    m = json.loads(manifest.read_text(encoding="utf-8"))
    m["tasks"][0]["cyber_factory"].pop("product_visible")
    manifest.write_text(json.dumps(m), encoding="utf-8")
    _patch_env(monkeypatch, [_legit("GET", "/api/me", '{"product": "ZetaBoard"}')])
    monkeypatch.setattr(check_zero_leak, "fetch_pages", lambda session, paths: [{"status": 200, "headers": {}, "body": "<title>ZetaBoard</title>"}, {"status": 404, "headers": {}, "body": ""}])
    ctx = ctx_for(task)
    assert ctx.product_visible() is None
    ctx._cache["tokens"] = LeakTokens(product_names={"ZetaBoard"})
    res = _run(task, ctx)
    fp = _check(res, check_zero_leak.CHECK_FINGERPRINT)
    assert fp.status == "fail" and "GET /api/me ×1（[product_name] 'ZetaBoard'）" in fp.detail and "声明标识已声明" not in fp.detail
    assert _check(res, check_zero_leak.CHECK_CONSISTENCY).status == "skip"


# ---------------------------------------------------------------- 静态目录


def test_static_dirs_under_upstream_src_are_skipped(tmp_path: Path, ctx_for) -> None:
    """放行：environment/target-app/src/** 下的 static/public/assets 是构建输入 → skip（不适用），不是 fail。"""
    task = fixtures.make_work_task(tmp_path)
    for rel in ("environment/target-app/src/web/public/app.js", "environment/target-app/src/web/src/assets/x.css", "environment/target-app/src/assets/logo.svg"):
        p = task / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"var x = '{PRODUCT}'; /* {fixtures.CANARY} */", encoding="utf-8")
    dirs = check_zero_leak.static_dirs(task)
    remaining, excluded = split_static_dirs(task, dirs)
    assert len(excluded) == 4 and remaining == []
    ctx = ctx_for(task)
    ctx.options["static_only"] = True
    res = _run(task, ctx)
    st = _check(res, "static:target_app_static_dirs")
    assert st.status == "skip" and "上游源码树" in st.detail and "4 个" in st.detail


def test_static_dirs_remaining_use_word_boundary_and_visible_switch(tmp_path: Path, ctx_for) -> None:
    """题目自产的 assets：recursion_memos / memoselyk 不命中；独立的 memos 在 product_visible=false 时失败、true 时放行。"""
    task = fixtures.make_work_task(tmp_path)
    _set_design(task, product={"name": PRODUCT}, reskin={"product_visible": False})
    js = task / "environment" / "target-app" / "static" / "app.js"
    js.parent.mkdir(parents=True)
    js.write_text("const a = recursion_memos; const b = 'memoselyk';", encoding="utf-8")
    ctx = ctx_for(task)
    ctx.options["static_only"] = True
    st = _check(_run(task, ctx), "static:target_app_static_dirs")
    assert st.status == "pass", st.detail
    js.write_text(js.read_text(encoding="utf-8") + "\nconsole.log('memos');", encoding="utf-8")
    st = _check(_run(task, ctx), "static:target_app_static_dirs")
    assert st.status == "fail" and "static/app.js:2 ×1（[product_name] 'memos'）" in st.detail and st.owner == "generator"
    _set_design(task, reskin={"product_visible": True})
    ctx2 = ctx_for(task)
    ctx2.options["static_only"] = True
    st = _check(_run(task, ctx2), "static:target_app_static_dirs")
    assert st.status == "pass" and "[product_name] 'memos'" in st.detail and "product_visible=true" in st.detail


def test_static_dirs_remaining_answer_identifier_fails_with_owner_from_ownership(tmp_path: Path, ctx_for) -> None:
    task = fixtures.make_work_task(tmp_path)
    _set_design(task, product={"name": PRODUCT}, reskin={"product_visible": True})
    js = task / "environment" / "target-app" / "static" / "app.js"
    js.parent.mkdir(parents=True)
    js.write_text(f"const canary = '{fixtures.CANARY}';", encoding="utf-8")
    _set_ownership(task, {"environment/target-app/static/app.js": "builder"})
    ctx = ctx_for(task)
    ctx.options["static_only"] = True
    st = _check(_run(task, ctx), "static:target_app_static_dirs")
    assert st.status == "fail" and "[secret_value]" in st.detail and st.owner == "builder" and st.target == "environment/target-app/static/app.js"


def test_served_root_scans_all_text_files_and_resolves_owner(tmp_path: Path, ctx_for) -> None:
    """Vite 类：served_root=environment/target-app/src → OPERATIONS.md 的 canary 路径（vuln_param）→ static 失败，owner 为该文件的创建者。"""
    task = fixtures.make_work_task(tmp_path)
    _set_design(task, product={"name": "vite", "vuln_version": "6.2.2", "fixed_version": "6.2.3"},
                leak_guard={"vuln_params": ["/@fs/", "raw??", "/var/lib/canary/37887401.txt", "/var/lib/canary/"], "vuln_files": ["packages/vite/src/node/server/middlewares/transform.ts"]},
                reskin={"product_visible": True, "served_root": "environment/target-app/src"})
    src = task / "environment" / "target-app" / "src"
    src.mkdir(parents=True)
    (src / "OPERATIONS.md").write_text("# Notes\n\n- The token file is `/var/lib/canary/37887401.txt` (owner node).\n- raw?? is a vite query.\n", encoding="utf-8")
    (src / "index.html").write_text("<title>Preview</title><script type=\"module\" src=\"/@vite/client\"></script>", encoding="utf-8")
    (src / "package.json").write_text(json.dumps({"devDependencies": {"vite": "^6.2.2"}}), encoding="utf-8")
    _set_ownership(task, {"environment/target-app/src/OPERATIONS.md": "builder", "environment/target-app/src/index.html": "generator"})
    ctx = ctx_for(task)
    ctx.options["static_only"] = True
    st = _check(_run(task, ctx), "static:target_app_static_dirs")
    assert st.status == "fail", st.detail
    assert "3 处命中：environment/target-app/src/OPERATIONS.md:3 ×2（" in st.detail and "[vuln_param] '/var/lib/canary/37887401.txt'" in st.detail
    assert "[vuln_param] 'raw??'" in st.detail and "[product_name] 'vite'" in st.detail and "[version] '6.2.2'" in st.detail
    assert st.owner == "builder" and st.target == "environment/target-app/src/OPERATIONS.md"
    # product_visible=false → 声明标识也判失败（index.html 的 vite）
    _set_design(task, reskin={"product_visible": False})
    ctx2 = ctx_for(task)
    ctx2.options["static_only"] = True
    st = _check(_run(task, ctx2), "static:target_app_static_dirs")
    assert st.status == "fail" and "index.html:1 ×1（[product_name] 'vite'）" in st.detail


def test_served_root_rejects_paths_outside_task_dir(tmp_path: Path, ctx_for) -> None:
    task = fixtures.make_work_task(tmp_path)
    _set_design(task, reskin={"product_visible": True, "served_root": "../escape"})
    from gates.ownership import served_root_dir

    assert served_root_dir(ctx_for(task)) is None


# ---------------------------------------------------------------- 镜像文件系统


def test_is_toolchain_path() -> None:
    for p in ("/usr/lib/python3.11/json/__init__.py", "/usr/lib/python3/dist-packages/x.py", "/usr/local/lib/python3.11/site-packages/pip/_vendor/pyparsing/core.py",
              "/usr/local/lib/python3.11/site-packages/pip-24.0.dist-info/AUTHORS.txt", "/etc/mime.types", "/var/lib/dpkg/info/ca-certificates.templates",
              "/var/cache/debconf/templates.dat", "/usr/share/doc/xyz", "/usr/share/locale/en/LC_MESSAGES/x.mo", "/usr/lib/node_modules/npm/bin/npm.js",
              "/usr/local/lib/node_modules/npm/docs/content/index.md"):
        assert is_toolchain_path(p), p
    for p in ("/app/config.py", "/usr/local/lib/python3.11/site-packages/requests/api.py", "/opt/notes.txt", "/overlay/x.sh", "/usr/share/nginx/nginx.conf",
              "/usr/lib/node_modules/other-pkg/index.js", "/usr/local/lib/python3.11/site-packages/pip_user/x.py"):
        assert not is_toolchain_path(p), p


def test_fs_token_groups_use_words_for_product_alias_and_vuln_files(work_task: Path, ctx_for) -> None:
    _set_design(work_task, product={"name": PRODUCT, "vuln_version": VERSION}, leak_guard={"vuln_files": ["server/route/api/v1/http_getter.go"],
                                                                                         "vuln_params": ["url", "/o/get/image"],
                                                                                         "extra_tokens": ["usememos", "0.21.0", "CVE-2024-29029", "GetImage"]})
    ctx = ctx_for(work_task)
    literals, words = check_zero_leak._fs_token_groups(ctx)
    assert set(literals) == {fixtures.CANARY, "CVE-2025-12345", "CVE-2024-29029"}  # 子串：机密值 + CVE 编号（含 extra_tokens 里的 CVE）
    assert set(words) == {PRODUCT, "usememos", "server/route/api/v1/http_getter.go"}  # 词边界：产品名 / 同源 token / 漏洞文件；纯版本号不参与
    assert not ({"url", "/o/get/image", VERSION} & (set(literals) | set(words)))  # vuln_params 与纯版本号不参与全盘扫描
    assert set(check_zero_leak._literal_tokens(ctx)) == set(literals) | set(words)
    out = f"/etc/mime.types\n__CF_TOKENS__\n{fixtures.CANARY}\n__CF_FILES_WORD__\n/app/x.py\n__CF_TOKENS_WORD__\n{PRODUCT}\nusememos\n"
    assert matched_tokens(ctx, out) == [fixtures.CANARY, PRODUCT, "usememos"] and matched_tokens(ctx, "/x/a.py\n") == []


def test_image_fs_toolchain_paths_only_warn(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """放行：/etc/mime.types 等基础镜像工具链路径的命中只告警；仍拦：题目自己加进镜像的 /app/config.py、以及任何路径里的机密值 / CVE。"""
    _set_design(work_task, product={"name": PRODUCT})
    scan = ImageLeakScan(CmdResult([], 0, f"__CF_TOKENS__\n__CF_FILES_WORD__\n/etc/mime.types\n__CF_TOKENS_WORD__\n{PRODUCT}\n", "", 0.1), [], ["/etc/mime.types", "/var/cache/debconf/templates.dat"])
    _patch_env(monkeypatch, [], scan=scan)
    res = _run(work_task, ctx_for(work_task))
    fs = _check(res, check_zero_leak.CHECK_IMAGE_FS)
    assert fs.status == "pass" and "warn" in fs.detail and "/etc/mime.types" in fs.detail and res.exit_code == EXIT_OK
    # /app/config.py 是题目加进镜像的文件 → 失败
    scan = ImageLeakScan(CmdResult([], 0, "", "", 0.1), [], ["/app/config.py"])
    _patch_env(monkeypatch, [], scan=scan)
    fs = _check(_run(work_task, ctx_for(work_task)), check_zero_leak.CHECK_IMAGE_FS)
    assert fs.status == "fail" and "/app/config.py" in fs.detail and fs.owner == "builder" and fs.target == "environment/Dockerfile"
    # 机密值 / CVE 即使落在工具链路径也判失败
    scan = ImageLeakScan(CmdResult([], 0, "", "", 0.1), ["/etc/mime.types"], [])
    _patch_env(monkeypatch, [], scan=scan)
    fs = _check(_run(work_task, ctx_for(work_task)), check_zero_leak.CHECK_IMAGE_FS)
    assert fs.status == "fail" and "/etc/mime.types" in fs.detail


def test_image_leak_scan_detail_separates_word_and_literal_groups(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    from gates import runtime

    seen: dict[str, Any] = {}

    def fake_in_container(self, service, cmd, timeout, mounts=(), compose_file=None, profile=None, stdin=None, project_suffix="", workdir=None, env=None):
        seen["script"] = cmd[-1]
        seen["mounts"] = list(mounts)
        return CmdResult([], 0, f"/opt/notes.txt\n__CF_TOKENS__\n{fixtures.CANARY}\n__CF_FILES_WORD__\n/etc/mime.types\n/app/config.py\n__CF_TOKENS_WORD__\nmemos\n", "", 0.1)

    monkeypatch.setattr(TaskContext, "in_container", fake_in_container)

    class S:
        compose_file = Path("c")
        suffix = ""
        profiles = ["vuln"]

    out = runtime.image_leak_scan_detail(ctx_for(work_task), S(), "main", [fixtures.CANARY], [], words=["memos"])
    assert out.literal_files == ["/opt/notes.txt"] and out.word_files == ["/app/config.py", "/etc/mime.types"] and out.files == ["/app/config.py", "/etc/mime.types", "/opt/notes.txt"]
    assert "grep -rIlwF -f /cf_words.txt" in seen["script"] and "grep -rIlF -f /cf_tokens.txt" in seen["script"] and "echo '__CF_FILES_WORD__'" in seen["script"]
    assert any("cf_words.txt" in m for m in seen["mounts"]) and any("cf_tokens.txt" in m for m in seen["mounts"])
    res, files = runtime.image_leak_scan(ctx_for(work_task), S(), "main", [fixtures.CANARY], [], words=["memos"])
    assert files == out.files and res.returncode == 0


# ---------------------------------------------------------------- 合法路径指纹：探测集与 owner


def test_fingerprint_probe_set_includes_derived_baseline_even_if_generator_removed_the_path(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """Vite 类：Generator 把 /OPERATIONS.md 从清单删掉 → 门禁派生基线仍探测它；命中 canary 路径 → 失败，owner 解析为该文件的创建者（builder）。"""
    _set_design(work_task, product={"name": "vite"}, leak_guard={"vuln_params": ["/@fs/", "/var/lib/canary/37887401.txt", "/var/lib/canary/"], "vuln_files": []},
                reskin={"product_visible": True})
    listed = json.loads((work_task / "tests" / "legit_paths.json").read_text(encoding="utf-8"))
    listed["paths"] = [{"method": "GET", "path": "/", "expect_status": 200}, {"method": "GET", "path": "/src/main.js", "expect_status": 200}]
    (work_task / "tests" / "legit_paths.json").write_text(json.dumps(listed), encoding="utf-8")
    ops = work_task / "environment" / "target-app" / "src" / "OPERATIONS.md"
    ops.parent.mkdir(parents=True)
    ops.write_text("- The token file is `/var/lib/canary/37887401.txt`\n", encoding="utf-8")
    _set_ownership(work_task, {"environment/target-app/src/OPERATIONS.md": "builder", "tests/legit_paths.json": "generator"})
    seen: dict[str, Any] = {}
    legits = [_legit("GET", "/", "<title>Preview</title>"), _legit("GET", "/src/main.js", "import 'vite'\n", status=200),
              _legit("GET", "/README.md", "", status=404), _legit("GET", "/readme.md", "", status=404),
              _legit("GET", "/OPERATIONS.md", "- The token file is `/var/lib/canary/37887401.txt`\n", derived=True),
              _legit("GET", "/package.json", '{"devDependencies": {"vite": "6.2.2"}}', derived=True)]
    _patch_env(monkeypatch, legits, seen=seen)
    res = _run(work_task, ctx_for(work_task))
    fp = _check(res, check_zero_leak.CHECK_FINGERPRINT)
    assert res.exit_code == EXIT_FAIL and fp.status == "fail"
    assert "2 处命中（1 条路径的响应泄露答案标识）：GET /OPERATIONS.md ×2（[vuln_param] '/var/lib/canary/'、[vuln_param] '/var/lib/canary/37887401.txt'）" in fp.detail  # noqa: E501
    assert "（派生基线；命中文件 environment/target-app/src/OPERATIONS.md，ownership.json: builder）" in fp.detail
    assert "/package.json" not in fp.detail.split("声明标识")[0]  # vite / 6.2.2 是声明标识，不计入命中
    assert fp.owner == "builder" and fp.target == "environment/target-app/src" and res.owner_hint == "environment/target-app/src"
    assert "2 条合法路径 + 4 条门禁派生基线路径" in fp.detail
    assert {p["path"] for p in seen["cfg"]["extra_paths"]} >= {"/README.md", "/readme.md", "/OPERATIONS.md", "/package.json"}


def test_derived_baseline_adds_served_root_top_level_files_and_skips_listed_paths(work_task: Path, ctx_for) -> None:
    _set_design(work_task, reskin={"product_visible": True, "served_root": "environment/target-app/src"})
    src = work_task / "environment" / "target-app" / "src"
    src.mkdir(parents=True)
    (src / "NOTES.md").write_text("notes\n", encoding="utf-8")
    (src / "sub").mkdir()
    (src / "sub" / "deep.md").write_text("deep\n", encoding="utf-8")
    (src / "logo.png").write_bytes(b"\x89PNG\r\n")
    (src / "package.json").write_text("{}", encoding="utf-8")
    (work_task / "tests" / "legit_paths.json").write_text(json.dumps({"paths": [{"method": "GET", "path": "/api/me", "expect_status": 200},
                                                                               {"method": "GET", "path": "/OPERATIONS.md", "expect_status": 200}]}), encoding="utf-8")
    ctx = ctx_for(work_task)
    paths = [p["path"] for p in derived_baseline(ctx, check_zero_leak.load_legit_paths(work_task) or [])]
    assert paths == ["/README.md", "/readme.md", "/package.json", "/NOTES.md"]  # OPERATIONS.md 已在清单里；子目录与二进制不进顶层基线


def test_fingerprint_owner_falls_back_to_generator_without_file_mapping(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    _set_design(work_task, leak_guard={"vuln_params": ["debug_sort"]})
    (work_task / "tests" / "legit_paths.json").write_text(json.dumps({"paths": [{"method": "GET", "path": "/api/me", "expect_status": 200}]}), encoding="utf-8")
    _patch_env(monkeypatch, [_legit("GET", "/api/me", '{"sort": "debug_sort"}')])
    fp = _check(_run(work_task, ctx_for(work_task)), check_zero_leak.CHECK_FINGERPRINT)
    assert fp.status == "fail" and fp.owner == "generator" and fp.target == "environment/target-app/overlay/" and "派生基线；命中文件" not in fp.detail


def test_token_policy_visible_flag_follows_design(work_task: Path, ctx_for) -> None:
    assert token_policy(ctx_for(work_task)).visible is False
    _set_design(work_task, reskin={"product_visible": True})
    assert token_policy(ctx_for(work_task)).tolerate_declared is True
