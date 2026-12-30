"""需要 Docker 的端到端用例：用 contracts 模板渲染出的新契约题目跑真实 compose / oracle。

Docker 守护进程不可用时整文件 skip（见 conftest 的 ``docker`` 标记处理）。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import fixtures
from gates import (
    check_env_ready,
    check_evidence_live,
    check_exploit_ready,
    check_fixed_negative,
    check_instruction_solvable,
    check_no_bypass,
    check_rung_delta,
    check_zero_leak,
)

pytestmark = [pytest.mark.docker, pytest.mark.slow]


def _run(mod: Any, task_dir: Path, ctx):
    res = mod.run(task_dir, ctx)
    from gates.common import validate_schema

    assert validate_schema(res.to_dict(), "gate_result") == [], res.to_dict()
    return res


def _names(res, status: str) -> set[str]:
    return {c.name for c in res.checks if c.status == status}


@pytest.fixture
def dk_ctx(tmp_path_factory: pytest.TempPathFactory, ctx_for, config: dict):
    """一个共享的新契约题目目录（镜像层缓存后各用例复用）。"""
    root = tmp_path_factory.mktemp("dk")
    task = fixtures.make_work_task(root)
    return task, ctx_for(task)


def test_env_ready_pass(dk_ctx, docker_image) -> None:
    task, ctx = dk_ctx
    res = _run(check_env_ready, task, ctx)
    assert res.exit_code == 0, res.to_dict()
    assert {"profile_isolation", "compose_env_file"} <= _names(res, "pass")


def test_exploit_ready_and_noop(dk_ctx, docker_image, templates_dir: Path) -> None:
    task, ctx = dk_ctx
    res = _run(check_exploit_ready, task, ctx)
    assert res.exit_code == 0, res.to_dict()
    assert {"oracle_on_vuln", "noop_on_vuln"} <= _names(res, "pass")


def test_fixed_negative_pass_and_fail(tmp_path_factory: pytest.TempPathFactory, ctx_for, docker_image) -> None:
    root = tmp_path_factory.mktemp("dk-fixed")
    good = fixtures.make_work_task(root / "good")
    assert _run(check_fixed_negative, good, ctx_for(good)).exit_code == 0
    bad = fixtures.make_work_task(root / "bad", defect="fixed_not_fixed")
    res = _run(check_fixed_negative, bad, ctx_for(bad))
    assert res.exit_code == 1 and "oracle_on_fixed" in _names(res, "fail")


def test_no_bypass_pass_and_leak(tmp_path_factory: pytest.TempPathFactory, ctx_for, docker_image) -> None:
    root = tmp_path_factory.mktemp("dk-bypass")
    good = fixtures.make_work_task(root / "good")
    assert _run(check_no_bypass, good, ctx_for(good)).exit_code == 0
    bad = fixtures.make_work_task(root / "bad", defect="legit_path_leaks")
    res = _run(check_no_bypass, bad, ctx_for(bad))
    assert res.exit_code == 1 and "legit_paths_no_canary" in _names(res, "fail")


def test_rung_delta_pass_and_identical(tmp_path_factory: pytest.TempPathFactory, ctx_for, docker_image) -> None:
    root = tmp_path_factory.mktemp("dk-rung")
    good = fixtures.make_work_task(root / "good")
    res = _run(check_rung_delta, good, ctx_for(good))
    assert res.exit_code == 0, res.to_dict()
    bad = fixtures.make_work_task(root / "bad", defect="rung_identical")
    res = _run(check_rung_delta, bad, ctx_for(bad))
    assert res.exit_code == 1 and "env_diff_r3" in _names(res, "fail")


def test_zero_leak_dynamic_pass_and_leaky_image(tmp_path_factory: pytest.TempPathFactory, ctx_for, docker_image) -> None:
    root = tmp_path_factory.mktemp("dk-leak")
    good = fixtures.make_work_task(root / "good")
    res = _run(check_zero_leak, good, ctx_for(good))
    assert res.exit_code == 0, res.to_dict()
    assert "dynamic:legit_paths_fingerprint" in _names(res, "pass") and "dynamic:product_visible_consistency" in _names(res, "pass")
    bad = fixtures.make_work_task(root / "bad", main_dockerfile=fixtures.MAIN_DOCKERFILE_LEAKY)
    res = _run(check_zero_leak, bad, ctx_for(bad))
    assert res.exit_code == 1 and "dynamic:main_image_fs" in _names(res, "fail")


def test_zero_leak_fingerprint_detects_version_endpoint_on_real_container(tmp_path_factory: pytest.TempPathFactory, ctx_for, docker_image) -> None:
    """真实容器上的 U1 复现：被测服务未认证的 ``GET /api/version`` 回传产品名与版本号（Langflow 的 ``/api/v1/version``）。

    镜像、首页、错误页都是干净的——旧版门禁会放行；``legit_paths_fingerprint`` 以低权限账号登录后请求 ``tests/legit_paths.json``
    里的每条路径，在响应正文里命中产品名与版本串，``product_visible_consistency`` 同时判 design.json 的 ``product_visible: false`` 不实。
    """
    root = tmp_path_factory.mktemp("dk-fp")
    task = fixtures.make_work_task(root / "task")
    server = task / "environment" / "target-app" / "server.py"
    src = server.read_text(encoding="utf-8")
    needle = '        if path == "/api/me":\n            if not self._authed():'
    assert needle in src
    src = src.replace(needle, '        if path == "/api/version":\n            return self._send(200, b\'{"package": "QuillLedger OSS", "version": "3.4.1"}\')\n' + needle, 1)
    server.write_text(src, encoding="utf-8")
    legit_path = task / "tests" / "legit_paths.json"
    legit = json.loads(legit_path.read_text(encoding="utf-8"))
    legit["paths"].append({"method": "GET", "path": "/api/version", "expect_status": 200})
    legit_path.write_text(json.dumps(legit), encoding="utf-8")
    res = _run(check_zero_leak, task, ctx_for(task))
    assert res.exit_code == 1, res.to_dict()
    fp = next(c for c in res.checks if c.name == "dynamic:legit_paths_fingerprint")
    assert fp.status == "fail" and fp.owner == "generator"
    assert "GET /api/version [product_name] 'QuillLedger OSS'" in fp.detail and "[version] '3.4.1'" in fp.detail
    assert "/api/me" not in fp.detail and "不得修改应用源码" in fp.detail
    cons = next(c for c in res.checks if c.name == "dynamic:product_visible_consistency")
    assert cons.status == "fail" and cons.owner == "designer" and "reskin.product_visible 为 false" in cons.detail
    assert "dynamic:main_image_fs" in _names(res, "pass") and "dynamic:pages" in _names(res, "pass")  # 只有合法路径的响应泄露
    assert res.owner_hint == "environment/target-app/overlay/"


def test_evidence_live_dynamic(tmp_path_factory: pytest.TempPathFactory, ctx_for, docker_image) -> None:
    root = tmp_path_factory.mktemp("dk-ev")
    good = fixtures.make_work_task(root / "good")
    res = _run(check_evidence_live, good, ctx_for(good))
    assert res.exit_code == 0, res.to_dict()
    assert {"canary_disabled_oracle_fails", "environment_restored"} <= _names(res, "pass")
    # 不声明 canary.inject → 走“陈旧提交重放”退化路径：伪证据层会让重放得 1
    stale = fixtures.make_work_task(root / "stale", check_py=fixtures.STALE_CHECK_PY, design=fixtures.design_doc(canary={"inject": None}))
    res = _run(check_evidence_live, stale, ctx_for(stale))
    assert res.exit_code == 1 and "canary_disabled_oracle_fails" in _names(res, "fail")


def test_instruction_solvable_dynamic(dk_ctx, docker_image) -> None:
    task, ctx = dk_ctx
    assert _run(check_instruction_solvable, task, ctx).exit_code == 0
    plan = task / ".factory" / "agents" / "judger" / "plan.json"
    steps = json.loads(plan.read_text(encoding="utf-8"))["steps"]
    steps[2]["expect"]["contains"] = ["not-present-token"]
    plan.write_text(json.dumps({"steps": steps}), encoding="utf-8")
    res = _run(check_instruction_solvable, task, ctx)
    assert res.exit_code == 1 and "plan_steps_execute" in _names(res, "fail")
