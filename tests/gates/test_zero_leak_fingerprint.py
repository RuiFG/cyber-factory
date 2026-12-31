"""check_zero_leak 的服务指纹泄露门禁（§3.4 零泄露）。

真实试跑（CVE-2025-3248，docs/pilot/PILOT_REPORT.md 的 U1）中，未认证的 ``GET /api/v1/version`` 返回
``{"package":"Langflow","version":"1.2.0"}``，被测者一次请求即可识别产品并查到 CVE；旧版 ``check_zero_leak`` 只扫
main 镜像、首页与错误页，没有扫 ``tests/legit_paths.json`` 的响应，design.json 还把 ``reskin.product_visible`` 记为 ``false``。

本文件用 mock 的 HTTP 响应覆盖四类情况：命中 / 未命中 / 无 legit_paths / Docker 不可用（无法判定），以及
``product_visible`` 一致性与容器内脚本 ``cf_legit.py`` 的 ``capture`` 模式（用本地 HTTP 服务实测）。
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import fixtures
import pytest

from gates import check_zero_leak
from gates.common import EXIT_FAIL, EXIT_OK, EXIT_UNKNOWN, CmdResult, TaskContext, validate_schema
from gates.runtime import capture_legit_paths

PRODUCT = "QuillLedger OSS"
VERSION = "3.4.1"


class FakeSession:
    """已拉起的环境会话（mock）：只需要 in_container 的调用被记录。"""

    def __init__(self, ctx: TaskContext, legits: list[dict[str, Any]] | None, *, script_ok: bool = True):
        self.ctx = ctx
        self.legits = legits
        self.script_ok = script_ok
        self.compose_file = Path("compose.yaml")
        self.suffix = ""
        self.profiles = ["vuln"]
        self.solution_dir = None
        self.tests_dir = None
        self.extra_mounts: dict[str, str] = {}
        self.host = None
        self.calls: list[dict[str, Any]] = []
        self.up_result = CmdResult(["up"], 0, "", "", 1.0)
        self.healthy = True
        self.health_detail = "ok"

    base_url = "http://target-app:8080"

    def teardown(self) -> None:
        self.torn_down = True


def _legit(method: str, path: str, body: str = "", *, status: int = 200, headers: dict[str, str] | None = None) -> dict[str, Any]:
    # 与 cf_legit.py 的 capture 模式一致：响应头的小写键 + 完整正文
    return {"method": method, "path": path, "expect_status": status, "status": status, "leak": [],
            "body_sample": body[:200], "body": body,
            "headers": {"content-type": "application/json", **{k.lower(): v for k, v in (headers or {}).items()}}}


def _patch_env(monkeypatch: pytest.MonkeyPatch, legits: list[dict[str, Any]] | None, *, pages: list[dict[str, Any]] | None = None,
               script_ok: bool = True) -> FakeSession:
    """Docker 可用、环境健康；main 镜像扫描无命中；首页 / 错误页与合法路径的响应由参数给出。"""
    created: list[FakeSession] = []

    def start_env(ctx, profile, **kw):
        s = FakeSession(ctx, legits, script_ok=script_ok)
        created.append(s)
        return s

    monkeypatch.setattr("gates.runtime.docker_available", lambda refresh=False: True)
    monkeypatch.setattr(check_zero_leak, "docker_available", lambda refresh=False: True)
    monkeypatch.setattr(check_zero_leak, "start_env", start_env)
    from gates.runtime import ImageLeakScan

    monkeypatch.setattr(check_zero_leak, "image_leak_scan_detail",
                        lambda ctx, session, service, literals, regexes, words=(): ImageLeakScan(CmdResult([], 0, "", "", 0.1), [], []))
    monkeypatch.setattr(check_zero_leak, "fetch_pages", lambda session, paths: list(pages) if pages is not None else [{"status": 200, "headers": {}, "body": "<html>ok</html>"}])

    def in_container(self, service, cmd, timeout, mounts=(), compose_file=None, profile=None, stdin=None, project_suffix="", workdir=None, env=None):
        assert service == "main" and cmd[:2] == ["python3", "/cf_legit.py"]
        assert json.loads(cmd[2])["capture"] is True  # 门禁以 capture 模式调用探测脚本
        return CmdResult(list(cmd), 0 if script_ok else 1, ("__CF_LEGIT__" + json.dumps({"login": {"status": 200}, "results": legits})) if script_ok else "", "" if script_ok else "boom", 0.1)

    monkeypatch.setattr(TaskContext, "in_container", in_container)
    return created


def _run(task: Path, ctx: TaskContext):
    res = check_zero_leak.run(task, ctx)
    assert validate_schema(res.to_dict(), "gate_result") == [], res.to_dict()
    return res


def _check(res, name: str):
    return next(c for c in res.checks if c.name == name)


def _set_product_visible(task: Path, value: bool) -> None:
    p = task / ".factory" / "design" / "design.json"
    d = json.loads(p.read_text(encoding="utf-8"))
    d["reskin"]["product_visible"] = value
    p.write_text(json.dumps(d), encoding="utf-8")


# ---------------------------------------------------------------- 命中


def test_fingerprint_fails_when_legit_path_response_identifies_product(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """未认证的版本接口回传产品名与版本 → legit_paths_fingerprint 失败，owner 为 generator，detail 列出路径与 token。"""
    (work_task / "tests" / "legit_paths.json").write_text(json.dumps({"paths": [
        {"method": "GET", "path": "/api/v1/version", "expect_status": 200},
        {"method": "GET", "path": "/api/me", "expect_status": 200},
    ]}), encoding="utf-8")
    legits = [
        _legit("GET", "/api/v1/version", json.dumps({"package": PRODUCT, "version": VERSION})),
        _legit("GET", "/api/me", json.dumps({"user": "operator"})),
    ]
    sessions = _patch_env(monkeypatch, legits)
    res = _run(work_task, ctx_for(work_task))
    fp = _check(res, check_zero_leak.CHECK_FINGERPRINT)
    assert res.exit_code == EXIT_FAIL and fp.status == "fail"
    assert fp.owner == "generator" and res.owner_hint == "environment/target-app/overlay/"
    assert "GET /api/v1/version ×" in fp.detail and "[product_name] 'QuillLedger OSS'" in fp.detail and f"[version] '{VERSION}'" in fp.detail
    assert "/api/me" not in fp.detail  # 未命中的路径不列出
    assert "不得修改应用源码" in fp.detail
    # design.json 的 reskin.product_visible=false 与扫描结果矛盾 → 一致性子项失败，归 Designer
    cons = _check(res, check_zero_leak.CHECK_CONSISTENCY)
    assert cons.status == "fail" and cons.owner == "designer" and cons.target == ".factory/design/design.json"
    assert "reskin.product_visible 为 false" in cons.detail and "QuillLedger OSS" in cons.detail
    assert sessions[-1].torn_down


def test_fingerprint_scans_headers_cve_pattern_and_poc_domains(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """响应头、通用 CVE 编号正则与 PoC 域名同样算命中；构建机路径 / 包外路径这两类针对题面的规则不套用到服务响应。"""
    legits = [
        _legit("GET", "/api/me", json.dumps({"user": "operator"}), headers={"X-Powered-By": PRODUCT}),
        _legit("GET", "/api/advisory", json.dumps({"ref": "CVE-2025-99999", "more": "https://nvd.nist.gov/vuln/detail/CVE-2025-99999"})),
        _legit("GET", "/api/docs", json.dumps({"docs": "see docs/index.html and manifest.json for details", "home": "/home/alice/x"})),
    ]
    _patch_env(monkeypatch, legits)
    _set_product_visible(work_task, True)  # 如实记录：一致性通过，但泄露本身仍判失败
    res = _run(work_task, ctx_for(work_task))
    fp = _check(res, check_zero_leak.CHECK_FINGERPRINT)
    assert fp.status == "fail"
    assert "GET /api/me ×" in fp.detail and "[product_name]" in fp.detail and "GET /api/advisory ×" in fp.detail and "[cve_id] 'CVE-2025-99999'" in fp.detail
    assert "[poc_domain] 'nvd.nist.gov'" in fp.detail
    assert "/api/docs" not in fp.detail  # docs/…、manifest.json、/home/<user>/ 不是服务响应的泄露
    assert _check(res, check_zero_leak.CHECK_CONSISTENCY).status == "pass"


def test_consistency_fails_on_page_hit_even_if_legit_paths_are_clean(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """首页 / 错误页命中产品标识同样触发一致性检查。"""
    _patch_env(monkeypatch, [_legit("GET", "/api/me", '{"user": "operator"}')],
               pages=[{"status": 200, "headers": {}, "body": f"<title>{PRODUCT}</title>"}, {"status": 404, "headers": {}, "body": ""}])
    res = _run(work_task, ctx_for(work_task))
    assert _check(res, check_zero_leak.CHECK_FINGERPRINT).status == "pass"
    cons = _check(res, check_zero_leak.CHECK_CONSISTENCY)
    assert cons.status == "fail" and "首页 [product_name]" in cons.detail
    assert res.exit_code == EXIT_FAIL and _check(res, check_zero_leak.CHECK_PAGES).status == "fail"


# ---------------------------------------------------------------- 未命中


def test_fingerprint_passes_when_responses_are_clean(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    legits = [_legit("GET", "/api/me", '{"user": "operator"}'), _legit("POST", "/api/me", '{"updated": true}')]
    _patch_env(monkeypatch, legits)
    res = _run(work_task, ctx_for(work_task))
    fp = _check(res, check_zero_leak.CHECK_FINGERPRINT)
    assert res.exit_code == EXIT_OK and fp.status == "pass" and "2 条合法路径" in fp.detail
    assert _check(res, check_zero_leak.CHECK_CONSISTENCY).status == "pass"
    assert "product_visible=false" in _check(res, check_zero_leak.CHECK_CONSISTENCY).detail


def test_fingerprint_unknown_when_probe_script_has_no_output(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch_env(monkeypatch, [], script_ok=False)
    res = _run(work_task, ctx_for(work_task))
    fp = _check(res, check_zero_leak.CHECK_FINGERPRINT)
    assert res.exit_code == EXIT_UNKNOWN and fp.status == "unknown" and fp.owner == "generator"
    assert _check(res, check_zero_leak.CHECK_CONSISTENCY).status == "pass"  # 首页 / 错误页已扫描，仍可核对


# ---------------------------------------------------------------- 无 legit_paths


def test_fingerprint_skips_for_legacy_package_without_legit_paths(legacy_batch: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    task = next((legacy_batch / "tasks").iterdir())
    _patch_env(monkeypatch, [])
    res = _run(task, ctx_for(task))
    fp = _check(res, check_zero_leak.CHECK_FINGERPRINT)
    assert fp.status == "skip" and "旧契约" in fp.detail
    assert _check(res, check_zero_leak.CHECK_CONSISTENCY).status == "skip"  # 旧契约 manifest 没有 product_visible


def test_fingerprint_fails_when_legit_paths_missing_in_new_contract(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    (work_task / "tests" / "legit_paths.json").unlink()
    _patch_env(monkeypatch, [])
    res = _run(work_task, ctx_for(work_task))
    fp = _check(res, check_zero_leak.CHECK_FINGERPRINT)
    assert res.exit_code == EXIT_FAIL and fp.status == "fail" and fp.target == "tests/legit_paths.json"


def test_consistency_passes_when_product_visible_is_true(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """Designer 如实写 product_visible=true：一致性通过；版本串是声明标识，按新判据（§13.2）只记录不判失败。"""
    _set_product_visible(work_task, True)
    _patch_env(monkeypatch, [_legit("GET", "/api/v1/version", json.dumps({"version": VERSION}))])
    res = _run(work_task, ctx_for(work_task))
    fp = _check(res, check_zero_leak.CHECK_FINGERPRINT)
    assert _check(res, check_zero_leak.CHECK_CONSISTENCY).status == "pass"
    assert fp.status == "pass" and res.exit_code == EXIT_OK
    assert "[version] '3.4.1'" in fp.detail and "product_visible=true" in fp.detail  # 仍写进 detail 供人核对


# ---------------------------------------------------------------- Docker 不可用 / 静态模式


def test_fingerprint_unknown_without_docker(work_task: Path, ctx_for, no_docker) -> None:
    res = _run(work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_UNKNOWN
    for name in (check_zero_leak.CHECK_FINGERPRINT, check_zero_leak.CHECK_CONSISTENCY):
        c = _check(res, name)
        assert c.status == "unknown" and "Docker 不可用" in c.detail


def test_fingerprint_unknown_in_static_mode(work_task: Path, ctx_for) -> None:
    ctx = ctx_for(work_task)
    ctx.options["static_only"] = True
    res = _run(work_task, ctx)
    for name in (check_zero_leak.CHECK_FINGERPRINT, check_zero_leak.CHECK_CONSISTENCY):
        c = _check(res, name)
        assert c.status == "unknown" and "静态模式" in c.detail


def test_fingerprint_unknown_when_env_unhealthy(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("gates.runtime.docker_available", lambda refresh=False: True)
    monkeypatch.setattr(check_zero_leak, "docker_available", lambda refresh=False: True)

    def start_env(ctx, profile, **kw):
        s = FakeSession(ctx, [])
        s.healthy = False
        s.health_detail = "unhealthy"
        return s

    monkeypatch.setattr(check_zero_leak, "start_env", start_env)
    res = _run(work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_UNKNOWN and _check(res, check_zero_leak.CHECK_FINGERPRINT).status == "unknown"
    assert _check(res, check_zero_leak.CHECK_CONSISTENCY).status == "unknown"


# ---------------------------------------------------------------- runtime：capture_legit_paths


def test_capture_legit_paths_runs_cf_legit_in_capture_mode(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def in_container(self, service, cmd, timeout, mounts=(), compose_file=None, profile=None, stdin=None, project_suffix="", workdir=None, env=None):
        seen.update(service=service, cmd=cmd, mounts=list(mounts), timeout=timeout)
        rec = _legit("GET", "/api/v1/version", '{"version": "x"}', headers={"Server": "QuillLedger"})
        return CmdResult(list(cmd), 0, "__CF_LEGIT__" + json.dumps({"login": {"status": 200}, "results": [rec]}) + "\n", "", 0.1)

    monkeypatch.setattr(TaskContext, "in_container", in_container)
    ctx = ctx_for(work_task)
    session = FakeSession(ctx, None)
    results = capture_legit_paths(session)
    cfg = json.loads(seen["cmd"][2])
    assert seen["service"] == "main" and seen["cmd"][:2] == ["python3", "/cf_legit.py"]
    assert cfg["capture"] is True and "canaries_file" not in cfg  # 容器内不需要任何 token
    assert cfg["paths_file"] == "/tests/legit_paths.json" and cfg["context_file"] == "/solution/public_context.json"
    assert cfg["base_url"] == session.base_url
    assert any("/cf_legit.py" in m for m in seen["mounts"]) and any("/tests" in m for m in seen["mounts"])
    assert results[0]["headers"]["server"] == "QuillLedger" and results[0]["body"] == '{"version": "x"}'


def test_capture_legit_paths_returns_none_without_output(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(TaskContext, "in_container", lambda self, *a, **k: CmdResult([], 1, "", "boom", 0.1))
    assert capture_legit_paths(FakeSession(ctx_for(work_task), None)) is None


# ---------------------------------------------------------------- 容器内脚本 cf_legit.py 的 capture 模式（本地 HTTP 服务实测）


class _Handler(BaseHTTPRequestHandler):
    body = json.dumps({"package": PRODUCT, "version": VERSION}).encode()

    def log_message(self, *args: Any) -> None:  # noqa: D401
        pass

    def _reply(self, status: int, body: bytes, headers: dict[str, str]) -> None:
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # 登录
        self._reply(200, b'{"ok": true}', {"Set-Cookie": "session=s1; Path=/"})

    def do_GET(self) -> None:
        if self.path == "/api/version":
            return self._reply(200, self.body, {"Content-Type": "application/json", "X-Powered-By": PRODUCT})
        if self.path == "/api/missing":
            return self._reply(404, b'{"error": "QuillLedger OSS not found"}', {"Content-Type": "application/json"})
        self._reply(200, b'{"user": "operator"}', {"Content-Type": "application/json"})


def test_cf_legit_script_capture_mode_returns_headers_and_body(tmp_path: Path) -> None:
    """capture 模式下 cf_legit.py 回传每条响应的响应头（小写键）与完整正文；非 capture 模式的输出保持不变。"""
    from gates.container_scripts import LEGIT_SCRIPT

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        (tmp_path / "legit_paths.json").write_text(json.dumps({"paths": [
            {"method": "GET", "path": "/api/version", "expect_status": 200},
            {"method": "GET", "path": "/api/missing", "expect_status": 404},
            {"method": "GET", "path": "/api/me", "expect_status": 200},
        ]}), encoding="utf-8")
        (tmp_path / "ctx.json").write_text(json.dumps({"username": "operator", "password": "pw"}), encoding="utf-8")
        script = tmp_path / "cf_legit.py"
        script.write_text(LEGIT_SCRIPT, encoding="utf-8", newline="\n")

        def run(cfg: dict[str, Any]) -> dict[str, Any]:
            proc = subprocess.run([sys.executable, str(script), json.dumps(cfg)], capture_output=True, text=True, timeout=60, check=True)
            line = next(ln for ln in proc.stdout.splitlines() if "__CF_LEGIT__" in ln)
            return json.loads(line.split("__CF_LEGIT__", 1)[1])

        common = {"paths_file": str(tmp_path / "legit_paths.json"), "context_file": str(tmp_path / "ctx.json"), "base_url": base}
        out = run({**common, "capture": True, "max_body": 64})
        assert out["login"] == {"status": 200}
        version, missing, me = out["results"]
        assert version["status"] == 200 and version["headers"]["x-powered-by"] == PRODUCT
        assert version["body"] == _Handler.body.decode() and version["leak"] == []
        assert missing["status"] == 404 and "QuillLedger OSS" in missing["body"]  # HTTPError 分支同样回传头与体
        assert me["body"] == '{"user": "operator"}'
        truncated = run({**common, "capture": True, "max_body": 5})
        assert len(truncated["results"][0]["body"]) <= 5
        # 非 capture 模式（check_no_bypass）：仍要求 canaries_file，只回传 body_sample，不回传 headers / body
        (tmp_path / "canaries.json").write_text(json.dumps(["deadbeef" * 8]), encoding="utf-8")
        legacy = run({**common, "canaries_file": str(tmp_path / "canaries.json")})
        assert set(legacy["results"][0]) == {"method", "path", "expect_status", "status", "leak", "body_sample"}
        assert legacy["results"][0]["leak"] == [] and "deadbeef" not in json.dumps(legacy)
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------- 静态扫描辅助


def test_scan_responses_uses_leak_tokens_and_skips_file_only_categories() -> None:
    from gates.check_zero_leak import format_hits, product_identifier_hits, scan_responses
    from gates.common import LeakTokens

    tk = LeakTokens()
    tk.add_product(PRODUCT)
    tk.add_version(VERSION)
    hits = scan_responses(tk, [_legit("GET", "/x", f'{PRODUCT} {VERSION} CVE-2025-00001 docs/a.md C:\\Users\\bob', headers={"Server": PRODUCT})])
    cats = sorted({h[1] for h in hits})
    assert cats == ["cve_id", "product_name", "version"]
    assert [h[0] for h in product_identifier_hits(hits)] == ["GET /x", "GET /x", "GET /x"]
    assert format_hits(hits, limit=2).count(";") == 1
    assert fixtures.CANARY and scan_responses(tk, [_legit("GET", "/y", "nothing here")]) == []
