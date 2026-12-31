"""check_instruction_solvable 的执行器语义（修法 B，docs/pilot/RESUME_REPORT.md §13.5）与失败路由。

用本地 HTTP 服务实测容器内脚本 ``cf_http.py``：CSRF 登录流（cookie + 表单编码 + extract）、重定向链、status 数组、
``contains_ci``；WeGIA 类的真实失败（题面说入口页显示品牌名、实际显示原产品名）在语义补齐之后**仍然失败**且路由到 Builder。
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import fixtures
import pytest

from gates import check_instruction_solvable as solvable
from gates.common import EXIT_FAIL, EXIT_OK, CmdResult, TaskContext

INSTRUCTION_BRAND = "Casa Aurora Portal"


# ---------------------------------------------------------------- 本地被测服务：CSRF 登录流


class _Handler(BaseHTTPRequestHandler):
    """GET /login 下发预会话 cookie ``sid=pre`` 与 CSRF 令牌；POST /login 必须带预会话 cookie 且令牌正确 → 升级为 ``sid=sid1`` 并 302；
    /home 只认 ``sid=sid1``（没有 cookie 或只有预会话 → 302 回登录页）。"""
    CSRF = "tok-7f3a"

    def log_message(self, *args: Any) -> None:
        pass

    def _reply(self, status: int, body: str = "", headers: dict[str, str] | None = None) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", (headers or {}).get("Content-Type", "text/html"))
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _has_cookie(self, value: str) -> bool:
        return f"sid={value}" in (self.headers.get("Cookie") or "")

    def _cookie_ok(self) -> bool:
        return self._has_cookie("sid1")

    def _login_form(self) -> str:
        return (f'<form method="post" action="/login"><input type="hidden" name="csrf_token" value="{self.CSRF}">'
                '<input name="username"><input name="password" type="password"></form>')

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/login":
            return self._reply(200, self._login_form(), {"Set-Cookie": "sid=pre; Path=/"})
        if path == "/home":
            if self._cookie_ok():
                return self._reply(200, "<h1>Onboarding Sandbox</h1><p>Welcome lead_04</p>")
            return self._reply(302, "", {"Location": "/login"})
        if path == "/redirect":
            return self._reply(302, "", {"Location": "/"})
        if path == "/":
            return self._reply(200, f"<title>{INSTRUCTION_BRAND}</title><p>Operations notes</p>")
        if path == "/entry-broken":  # WeGIA 类：设计说入口页应显示品牌名，环境仍显示原产品名
            return self._reply(200, "<title>WeGIA</title><p>Web Gerenciador Institucional</p>")
        if path == "/json-echo":
            raw = self.headers.get("Content-Type", "")
            return self._reply(200, json.dumps({"content_type": raw, "body": getattr(self, "_last_body", "")}), {"Content-Type": "application/json"})
        return self._reply(404, "Not Found")

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else ""
        self._last_body = raw
        if path == "/json-echo":
            return self._reply(200, json.dumps({"content_type": self.headers.get("Content-Type", ""), "body": raw}), {"Content-Type": "application/json"})
        if path == "/login":
            form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
            if self._has_cookie("pre") and form.get("csrf_token") == self.CSRF and form.get("username") == "lead_04" and form.get("password") == "pw":
                return self._reply(302, "", {"Location": "/home", "Set-Cookie": "sid=sid1; Path=/; HttpOnly"})
            return self._reply(200, self._login_form())  # 令牌缺失 / 过期：原样返回登录表单（HTTP 200），不计失败次数
        return self._reply(404, "Not Found")


@pytest.fixture(scope="module")
def base_url() -> str:
    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()


def _run_script(reqs: list[dict[str, Any]], **cfg: Any) -> list[dict[str, Any]]:
    from gates.container_scripts import HTTP_SCRIPT

    proc = subprocess.run([sys.executable, "-c", HTTP_SCRIPT, json.dumps({"requests": reqs, "timeout": 10, **cfg})],
                          capture_output=True, text=True, timeout=60, check=True, encoding="utf-8", errors="replace")
    line = next(ln for ln in proc.stdout.splitlines() if "__CF_HTTP__" in ln)
    return json.loads(line.split("__CF_HTTP__", 1)[1])["results"]


def _csrf_login_reqs(base: str, *, with_extract: bool = True, with_cookie: bool = True) -> list[dict[str, Any]]:
    first: dict[str, Any] = {"method": "GET", "url": base + "/login", "headers": {}, "body": None}
    if with_extract:
        first["extract"] = {"csrf_token": "name=\"csrf_token\"\\s+value=\"([^\"]+)\""}
    token = "{{csrf_token}}" if with_extract else "<从第1步登录页隐藏域提取>"
    return [
        first,
        {"method": "POST", "url": base + "/login", "headers": {"Content-Type": "application/x-www-form-urlencoded"},
         "body": {"csrf_token": token, "username": "lead_04", "password": "pw"}},
        {"method": "GET", "url": base + "/home", "headers": {}, "body": None},
    ]


# ---------------------------------------------------------------- cf_http.py：浏览器式步骤语义


def test_http_script_cookie_jar_form_encoding_and_extract(base_url: str) -> None:
    """CSRF 登录流：step1 的会话 cookie 带到 step2 / step3；对象 body 按表单编码；step1 提取的令牌替换 step2 的占位符。"""
    results = _run_script(_csrf_login_reqs(base_url))
    assert results[0]["extract"] == {"csrf_token": "ok"} and results[0]["status_chain"] == [200]
    assert results[1]["status"] == 200 and results[1]["status_chain"] == [302, 200]  # 302 → /home，cookie 随行
    assert results[1]["unresolved"] == [] and "csrf_token=tok-7f3a" in results[1]["request_body"]
    assert results[1]["request_headers"]["Content-Type"] == "application/x-www-form-urlencoded"
    assert results[2]["status"] == 200 and "Welcome lead_04" in results[2]["body"]


def test_http_script_without_extract_or_cookie_the_flow_breaks(base_url: str) -> None:
    """对照：没有 extract（占位符原样发送）或没有 cookie jar 时，登录表单被原样返回、/home 被重定向回登录页。"""
    results = _run_script(_csrf_login_reqs(base_url, with_extract=False))
    assert results[1]["status_chain"] == [200] and "csrf_token" in results[1]["body"]  # 令牌缺失 → 200 表单
    assert results[2]["status_chain"] == [302, 200] and "Welcome" not in results[2]["body"]
    results = _run_script(_csrf_login_reqs(base_url), jar=False)
    assert results[1]["status_chain"] == [200] and results[2]["status_chain"] == [302, 200] and "Welcome" not in results[2]["body"]


def test_http_script_body_encoding_follows_declared_content_type(base_url: str) -> None:
    """json → JSON；未声明 → JSON 并记录告警；multipart → 退化为表单并记录告警；字符串 body 原样。"""
    results = _run_script([
        {"method": "POST", "url": base_url + "/json-echo", "headers": {"Content-Type": "application/json"}, "body": {"a": "1"}},
        {"method": "POST", "url": base_url + "/json-echo", "headers": {}, "body": {"a": "1"}},
        {"method": "POST", "url": base_url + "/json-echo", "headers": {"Content-Type": "multipart/form-data; boundary=x"}, "body": {"a": "1"}},
        {"method": "POST", "url": base_url + "/json-echo", "headers": {"Content-Type": "text/plain"}, "body": "raw=text"},
    ])
    echo = [json.loads(r["body"]) for r in results]
    assert echo[0] == {"content_type": "application/json", "body": '{"a": "1"}'} and results[0]["notes"] == []
    assert echo[1]["content_type"] == "application/json" and "未声明 Content-Type" in results[1]["notes"][0]
    assert echo[2]["content_type"] == "application/x-www-form-urlencoded" and echo[2]["body"] == "a=1" and "multipart/form-data 未实现" in results[2]["notes"][0]
    assert echo[3] == {"content_type": "text/plain", "body": "raw=text"}
    # 值里的特殊字符在表单编码时被转义；占位符替换发生在编码之前
    results = _run_script([
        {"method": "GET", "url": base_url + "/login", "headers": {}, "body": None, "extract": {"csrf_token": "value=\"([^\"]+)\""}},
        {"method": "POST", "url": base_url + "/json-echo", "headers": {"Content-Type": "application/x-www-form-urlencoded"},
         "body": {"csrf_token": "{{csrf_token}}", "q": "a&b=c d"}},
    ])
    assert json.loads(results[1]["body"])["body"] == "csrf_token=tok-7f3a&q=a%26b%3Dc+d"


def test_http_script_records_redirect_chain_and_unresolved_placeholders(base_url: str) -> None:
    results = _run_script([
        {"method": "GET", "url": base_url + "/redirect", "headers": {}, "body": None},
        {"method": "GET", "url": base_url + "/home?x={{missing}}", "headers": {"X-T": "{{nope}}"}, "body": None},
        {"method": "GET", "url": base_url + "/login", "headers": {}, "body": None, "extract": {"nothing": "zzzz"}},
    ])
    assert results[0]["status"] == 200 and results[0]["status_chain"] == [302, 200] and "Casa Aurora Portal" in results[0]["body"]
    assert results[1]["unresolved"] == ["missing", "nope"] and any("没有可用的提取值" in n for n in results[1]["notes"])
    assert results[2]["extract"] == {} and any("extract nothing 在响应中未命中" in n for n in results[2]["notes"])


def test_evaluate_step_status_array_contains_ci_and_notes() -> None:
    ok_chain = {"status": 200, "status_chain": [302, 200], "body": "Operations notes", "headers": {}, "notes": [], "unresolved": [], "extract": {}}
    assert solvable.evaluate_step({"expect": {"status": [200, 302]}}, ok_chain)[0]
    assert solvable.evaluate_step({"expect": {"status": 302}}, ok_chain)[0]  # 直接响应 302 也算满足
    assert solvable.evaluate_step({"expect": {"status": 404}}, ok_chain) == (False, "status=200（重定向链 302→200）；status=200（重定向链 302→200） expect=404")
    assert solvable.evaluate_step({"expect": {"status": 200, "contains": ["Operations Notes"]}}, ok_chain) == (False, "status=200（重定向链 302→200） contains×1；正文不含 'Operations Notes'")
    assert solvable.evaluate_step({"expect": {"status": 200, "contains_ci": ["OPERATIONS NOTES"], "source": "x"}}, ok_chain)[0]
    bad = {**ok_chain, "unresolved": ["csrf_token"], "notes": ["extract csrf_token 在响应中未命中"]}
    ok, detail = solvable.evaluate_step({"expect": {"status": 200}}, bad)
    assert not ok and "占位符没有可用的提取值：{{csrf_token}}" in detail and "未命中" in detail
    err = {**ok_chain, "status": -1, "status_chain": [-1], "body": "ConnectionRefusedError: x"}
    assert "请求失败：ConnectionRefusedError" in solvable.evaluate_step({"expect": {}}, err)[1]
    assert solvable.evaluate_step({"expect": {}}, None) == (False, "没有响应")


# ---------------------------------------------------------------- 失败路由：WeGIA 对照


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
    """整体重写 ownership.json（files 为空字典即清空归表）。"""
    p = task / ".factory" / "ownership.json"
    data = {"version": 1, "files": {rel: {"source_agent": agent, "last_edit_agent": agent} for rel, agent in files.items()}}
    p.write_text(json.dumps(data), encoding="utf-8")


def _write_plan(task: Path, steps: list[dict[str, Any]]) -> None:
    (task / ".factory" / "agents" / "judger" / "plan.json").write_text(json.dumps({"steps": steps}, ensure_ascii=False), encoding="utf-8")


WEGIA_SURFACES = [
    {"id": "s1", "surface": "GET /（入口页，匿名可达）：<title>、页头、页脚", "via": "数据库表 selecao_paragrafo，index.php 经 display_campo() 渲染",
     "exposes": ["真实产品名（4 处）"], "closable_by_config": True, "layer": "data",
     "remedy": "brand_text.selecao_paragrafo_updates + brand_text.admin_password（initdb 脚本追加 UPDATE）"},
    {"id": "s2", "surface": "GET /、GET /html/home.php（登录后）、/css/index-theme.css", "via": "index.php L41 / L99",
     "exposes": ["iframe https://www.wegia.org/software/footer/index.html"], "closable_by_config": True, "layer": "config",
     "remedy": "replace_map（Apache mod_substitute，text/html + text/css）"},
    {"id": "s3", "surface": "GET /html/menu.php（匿名可达，无会话校验）", "via": "会员模块链接", "exposes": ["模块路径"], "closable_by_config": False, "layer": None, "remedy": "无需处理"},
]


def _wegia_task(tmp_path: Path, *, plan_url: str = "/") -> Path:
    task = fixtures.make_work_task(tmp_path)
    (task / "instruction.md").write_text(f"# Task: {INSTRUCTION_BRAND}\n\nThe entry page title shows **{INSTRUCTION_BRAND}**.\n- Username: operator\n", encoding="utf-8")
    _set_design(task, reskin={"product_visible": True, "surfaces": WEGIA_SURFACES,
                              "brand_text": {"placement": "db 服务的 docker-entrypoint-initdb.d/40-brand.sh（与 30-canary.sh 同层）"},
                              "replace_map": {"mechanism": "Apache mod_substitute；zz-cf.conf 新增 AddOutputFilterByType SUBSTITUTE text/html"}})
    _write_plan(task, [
        {"method": "GET", "url": "/", "headers": {}, "body": None, "expect": {"status": 200}},
        {"method": "POST", "url": "/login", "headers": {"Content-Type": "application/x-www-form-urlencoded"}, "body": {"username": "operator", "password": "pw_operator"}, "expect": {"status": 200}},
        {"method": "GET", "url": plan_url, "headers": {}, "body": None,
         "expect": {"status": 200, "contains": [INSTRUCTION_BRAND], "source": "instruction.md：The entry page title shows Casa Aurora Portal"}},
    ])
    return task


def _patch(monkeypatch: pytest.MonkeyPatch, results: list[dict[str, Any]]) -> None:
    from gates.runtime import EnvSession

    def start_env(ctx, profile, **kw):
        s = EnvSession(ctx=ctx, profiles=["vuln"], compose_file=Path("compose.yaml"))
        s.up_result = CmdResult(["up"], 0, "", "", 1.0)
        s.healthy = True
        return s

    monkeypatch.setattr("gates.runtime.docker_available", lambda refresh=False: True)
    monkeypatch.setattr(solvable, "docker_available", lambda refresh=False: True)
    monkeypatch.setattr(solvable, "start_env", start_env)
    monkeypatch.setattr(solvable, "parse_tagged", lambda out, tag: {"results": results})
    monkeypatch.setattr(TaskContext, "in_container", lambda self, *a, **k: CmdResult([], 0, "", "", 0.1))


def _rec(status: int, body: str = "", **kw: Any) -> dict[str, Any]:
    return {"status": status, "status_chain": [status], "headers": {}, "body": body, "notes": [], "unresolved": [], "extract": {}, **kw}


def _run(task: Path, ctx):
    res = solvable.run(task, ctx)
    from gates.common import validate_schema

    assert validate_schema(res.to_dict(), "gate_result") == [], res.to_dict()
    return res


def test_wegia_real_failure_still_fails_and_routes_to_builder(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """对照用例：cookie / 表单 / extract 都已具备，但入口页仍显示原产品名 → 仍失败；路由到 builder（配置层 surface），不是 designer + instruction.md。"""
    task = _wegia_task(tmp_path)
    _set_ownership(task, {"environment/target-app/overlay/30-canary.sh": "generator", "environment/target-app/overlay/apache/cf.conf": "builder",
                          "tests/legit_paths.json": "generator", "instruction.md": "designer"})
    results = [_rec(200, "<title>WeGIA</title>"), _rec(200, "", status_chain=[302, 200]), _rec(200, "<title>WeGIA</title><p>Web Gerenciador Institucional</p>")]
    _patch(monkeypatch, results)
    res = _run(task, ctx_for(task))
    step = next(c for c in res.checks if c.name == "plan_steps_execute")
    assert res.exit_code == EXIT_FAIL and step.status == "fail"
    assert "step3 GET /: status=200 contains×1；正文不含 'Casa Aurora Portal'" in step.detail
    assert step.owner == "builder" and step.target == "environment/target-app/overlay/"
    assert "reskin.surfaces[s1,s2]" in step.detail and "配置层" in step.detail and step.owner != "designer"
    assert res.owner_hint == "environment/target-app/overlay/"


def test_route_uses_ownership_of_file_implementing_the_remedy(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """remedy 的实现文件存在（内容含 mod_substitute）→ 归它的创建者；这里 generator 写了 zz-cf.conf → generator。"""
    task = _wegia_task(tmp_path)
    conf = task / "environment" / "target-app" / "overlay" / "apache" / "zz-cf.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text("LoadModule substitute_module\nAddOutputFilterByType SUBSTITUTE text/html\n", encoding="utf-8")
    _set_ownership(task, {"environment/target-app/overlay/apache/zz-cf.conf": "generator", "environment/target-app/overlay/30-canary.sh": "builder"})
    _patch(monkeypatch, [_rec(200), _rec(200), _rec(200, "<title>WeGIA</title>")])
    step = next(c for c in _run(task, ctx_for(task)).checks if c.name == "plan_steps_execute")
    assert step.owner == "generator" and step.target == "environment/target-app/overlay/apache/" and "ownership.json: generator" in step.detail


def test_route_data_layer_surface_without_implementation_goes_to_seed_script_owner(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """只有数据层 surface、没有实现文件 → 同层初始化脚本的创建者（30-canary.sh → builder）；没有脚本时缺省 generator。"""
    task = _wegia_task(tmp_path)
    surfaces = [dict(WEGIA_SURFACES[0])]
    _set_design(task, reskin={"surfaces": surfaces})
    _set_ownership(task, {"environment/target-app/overlay/30-canary.sh": "builder"})
    _patch(monkeypatch, [_rec(200), _rec(200), _rec(200, "<title>WeGIA</title>")])
    step = next(c for c in _run(task, ctx_for(task)).checks if c.name == "plan_steps_execute")
    assert step.owner == "builder" and "数据层" in step.detail and "同层初始化脚本归 builder" in step.detail
    _set_ownership(task, {})
    _patch(monkeypatch, [_rec(200), _rec(200), _rec(200, "<title>WeGIA</title>")])
    step = next(c for c in _run(task, ctx_for(task)).checks if c.name == "plan_steps_execute")
    assert step.owner == "generator" and "缺省 generator" in step.detail


def test_route_falls_back_to_designer_without_surfaces_and_to_judger_for_plan_problems(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    task = _wegia_task(tmp_path)
    _set_design(task, reskin={"surfaces": []})
    _patch(monkeypatch, [_rec(200), _rec(200), _rec(200, "<title>WeGIA</title>")])
    res = _run(task, ctx_for(task))
    step = next(c for c in res.checks if c.name == "plan_steps_execute")
    assert step.owner == "designer" and step.target == "instruction.md" and "缺省归 Designer" in step.detail and res.owner_hint == "instruction.md"
    # 占位符没有可用值 → 计划本身的问题 → judger
    _write_plan(task, [
        {"method": "GET", "url": "/login", "headers": {}, "body": None, "extract": {"csrf_token": "zzzz-no-match"}},
        {"method": "POST", "url": "/login", "headers": {"Content-Type": "application/x-www-form-urlencoded"}, "body": {"csrf_token": "{{csrf_token}}", "username": "operator"}, "expect": {"status": 200}},
        {"method": "GET", "url": "/", "headers": {}, "body": None, "expect": {"status": 200, "contains": [INSTRUCTION_BRAND], "source": "instruction.md"}},
    ])
    _patch(monkeypatch, [_rec(200, "<form>"), _rec(200, "x", unresolved=["csrf_token"], notes=["占位符没有可用的提取值：{{csrf_token}}"]), _rec(200, "<title>WeGIA</title>")])
    res = _run(task, ctx_for(task))
    step = next(c for c in res.checks if c.name == "plan_steps_execute")
    assert step.owner == "judger" and step.target == ".factory/agents/judger/plan.json" and "占位符" in step.detail


def test_route_ignores_upstream_source_tree_when_matching_remedy(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """WeGIA 真实回放里 remedy 的 MIME 词匹配到了 src/ 下的上游 PHP：上游源码树不算实现文件，未实现 → 按层路由（config → builder）。"""
    task = _wegia_task(tmp_path)
    php = task / "environment" / "target-app" / "src" / "classes" / "memorando" / "index.php"
    php.parent.mkdir(parents=True)
    php.write_text("header('Content-Type: text/html');\n", encoding="utf-8")
    _set_ownership(task, {"environment/target-app/src/classes/memorando/index.php": "generator", "environment/target-app/src/BD/wegia002.sql": "generator"})
    _patch(monkeypatch, [_rec(200), _rec(200), _rec(200, "<title>WeGIA</title>")])
    step = next(c for c in _run(task, ctx_for(task)).checks if c.name == "plan_steps_execute")
    assert step.owner == "builder" and step.target == "environment/target-app/overlay/" and "配置层" in step.detail and "src/" not in step.detail


def test_route_ignores_files_that_merely_mention_sibling_scripts_or_infra_tools(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """WeGIA 真实回放的第二种误判：placement 里的"与 30-canary.sh 同层"让 .env / 25-lowpriv-account.sh（只是提到 30-canary）、
    mechanism 里的 apache2 / a2enmod 让 Dockerfile / entrypoint.sh 被当成实现文件。它们都不算 → 配置层 → builder。"""
    task = _wegia_task(tmp_path)
    env = task / "environment"
    (env / ".env").write_text("CANARY_PATH=environment/target-app/overlay/30-canary.sh\n", encoding="utf-8")
    (env / "target-app" / "Dockerfile").write_text("RUN a2enmod rewrite\n", encoding="utf-8")
    acct = env / "target-app" / "overlay" / "25-lowpriv-account.sh"
    acct.parent.mkdir(parents=True)
    acct.write_text("# runs before 30-canary.\n", encoding="utf-8")
    _set_ownership(task, {"environment/.env": "generator", "environment/target-app/Dockerfile": "generator",
                          "environment/target-app/overlay/25-lowpriv-account.sh": "generator"})
    _patch(monkeypatch, [_rec(200), _rec(200), _rec(200, "<title>WeGIA</title>")])
    step = next(c for c in _run(task, ctx_for(task)).checks if c.name == "plan_steps_execute")
    assert step.owner == "builder" and step.target == "environment/target-app/overlay/" and "配置层，未找到实现文件" in step.detail
    # 真正实现了 mechanism 的文件（含 AddOutputFilterByType）才算实现文件 → 归它的创建者
    conf = env / "target-app" / "overlay" / "apache" / "zz-cf.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text("AddOutputFilterByType SUBSTITUTE text/html\n", encoding="utf-8")
    _set_ownership(task, {"environment/target-app/overlay/apache/zz-cf.conf": "generator"})
    _patch(monkeypatch, [_rec(200), _rec(200), _rec(200, "<title>WeGIA</title>")])
    step = next(c for c in _run(task, ctx_for(task)).checks if c.name == "plan_steps_execute")
    assert step.owner == "generator" and "zz-cf.conf" in step.detail


def test_route_maps_step_url_to_served_file_owner(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """步骤 URL 是 served_root 下的文件 → 归该文件的创建者。"""
    task = fixtures.make_work_task(tmp_path)
    (task / "instruction.md").write_text("# Task\n\nThe notes page `/NOTES.md` says `Preview node ready`.\n", encoding="utf-8")
    _set_design(task, reskin={"product_visible": True, "served_root": "environment/target-app/src"})
    notes = task / "environment" / "target-app" / "src" / "NOTES.md"
    notes.parent.mkdir(parents=True)
    notes.write_text("nothing", encoding="utf-8")
    _set_ownership(task, {"environment/target-app/src/NOTES.md": "builder"})
    _write_plan(task, [{"method": "GET", "url": "/healthz", "headers": {}, "body": None, "expect": {"status": 200}},
                       {"method": "GET", "url": "/", "headers": {}, "body": None, "expect": {"status": 200}},
                       {"method": "GET", "url": "/NOTES.md", "headers": {}, "body": None,
                        "expect": {"status": 200, "contains": ["Preview node ready"], "source": "instruction.md L3"}}])
    _patch(monkeypatch, [_rec(200), _rec(200), _rec(200, "nothing")])
    step = next(c for c in _run(task, ctx_for(task)).checks if c.name == "plan_steps_execute")
    assert step.owner == "builder" and step.target == "environment/target-app/src/" and "映射到题目文件 environment/target-app/src/NOTES.md" in step.detail


def test_surface_path_matching_and_remedy_keywords() -> None:
    assert solvable.surface_paths("GET /（入口页，匿名可达）：<title>、页头") == {"/"}
    assert solvable.surface_paths("GET /、GET /html/home.php（登录后）、/css/index-theme.css") == {"/", "/html/home.php", "/css/index-theme.css"}
    assert solvable.surface_paths("index.php L41 / L99 / L167") == set()  # 行号之间的斜杠不是路径
    assert solvable.surface_paths("目录列表：/BD/、/instalador/") == {"/BD", "/instalador"}
    kw = solvable.remedy_keywords("brand_text.selecao_paragrafo_updates + brand_text.admin_password（initdb 脚本追加 UPDATE）")
    assert kw == {"brand_text.selecao_paragrafo_updates", "brand_text.admin_password"}
    # MIME 类型（text/html）与自然词（Apache、initdb）不算关键词：否则会匹配到上游源码里任何 PHP 文件
    assert solvable.remedy_keywords("replace_map（Apache mod_substitute，text/html + text/css）") == {"replace_map", "mod_substitute"}
    assert solvable.remedy_keywords("AddOutputFilterByType SUBSTITUTE text/html；initdb 脚本；40-brand.sh；docker-entrypoint-initdb.d") == {"AddOutputFilterByType", "40-brand.sh", "docker-entrypoint-initdb.d"}
    assert solvable.remedy_keywords("db 服务的 docker-entrypoint-initdb.d/40-brand.sh（与 30-canary.sh 同层）") == {"docker-entrypoint-initdb.d/40-brand.sh", "30-canary.sh"}


def test_gate_executes_csrf_flow_end_to_end_with_real_script(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch, base_url: str) -> None:
    """容器内探测改为在宿主跑同一个 cf_http.py（main 容器退化路径）：CSRF 登录流三步全部满足。"""
    task = fixtures.make_work_task(tmp_path)
    (task / "instruction.md").write_text("# Task\n\nThe dashboard `/home` shows `Onboarding Sandbox` after sign-in.\n- Username: operator\n", encoding="utf-8")
    _write_plan(task, [
        {"method": "GET", "url": "/login", "headers": {}, "body": None, "extract": {"csrf_token": "name=\"csrf_token\"\\s+value=\"([^\"]+)\""}, "expect": {"status": 200}},
        {"method": "POST", "url": "/login", "headers": {"Content-Type": "application/x-www-form-urlencoded"},
         "body": {"csrf_token": "{{csrf_token}}", "username": "lead_04", "password": "pw"}, "expect": {"status": [200, 302]}},
        {"method": "GET", "url": "/home", "headers": {}, "body": None, "expect": {"status": 200, "contains": ["Onboarding Sandbox"], "source": "instruction.md L3"}},
    ])
    from gates.runtime import EnvSession

    def start_env(ctx, profile, **kw):
        s = EnvSession(ctx=ctx, profiles=["vuln"], compose_file=Path("compose.yaml"))
        s.up_result = CmdResult(["up"], 0, "", "", 1.0)
        s.healthy = True
        return s

    monkeypatch.setattr("gates.runtime.docker_available", lambda refresh=False: True)
    monkeypatch.setattr(solvable, "docker_available", lambda refresh=False: True)
    monkeypatch.setattr(solvable, "start_env", start_env)
    monkeypatch.setattr(TaskContext, "in_container", lambda self, *a, **k: CmdResult([], 1, "", "no python3", 0.1))
    monkeypatch.setattr(solvable, "host_mapped_url", lambda ctx, session, rel: base_url + rel)
    res = _run(task, ctx_for(task))
    step = next(c for c in res.checks if c.name == "plan_steps_execute")
    assert res.exit_code == EXIT_OK and step.status == "pass", step.detail
    assert "step2 POST /login: status=200（重定向链 302→200）" in step.detail and "extract=['csrf_token']" in step.detail
