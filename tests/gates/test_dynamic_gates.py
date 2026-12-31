"""动态门禁的判定逻辑：Docker 不可用 / 静态模式 → 无法判定；用 mock 覆盖 compose 与 oracle 的判定分支。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import fixtures
import pytest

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
from gates.common import EXIT_FAIL, EXIT_OK, EXIT_UNKNOWN, CmdResult, TaskContext, validate_schema

DYNAMIC_MODULES = (check_env_ready, check_exploit_ready, check_fixed_negative, check_no_bypass, check_rung_delta, check_instruction_solvable, check_zero_leak, check_evidence_live)


def _run(mod: Any, task_dir: Path, ctx: TaskContext):
    res = mod.run(task_dir, ctx)
    assert validate_schema(res.to_dict(), "gate_result") == [], res.to_dict()
    return res


def _names(res, status: str) -> set[str]:
    return {c.name for c in res.checks if c.status == status}


def rung_compose(task: Path, rung: str) -> str:
    """某个 rung 的 environment/docker-compose.yaml：在 BASE 上把 HARDENING_LEVEL 改为该档位（显式、与 OS 无关的差异）。"""
    base = (task / "environment" / "docker-compose.yaml").read_text(encoding="utf-8")
    marker = 'HARDENING_LEVEL: "base"'
    assert marker in base, "模板 compose 应含 HARDENING_LEVEL 占位符的替换结果，否则这里的差异会是空操作"
    text = base.replace(marker, f'HARDENING_LEVEL: "{rung}"')
    assert text != base
    return text


class FakeSession:
    def __init__(self, ctx=None, healthy: bool = True):
        self.up_result = CmdResult(["up"], 0, "", "", 1.0)
        self.healthy = healthy
        self.health_detail = "ok" if healthy else "unhealthy"
        self.compose_file = Path("compose.yaml")
        self.suffix = ""
        self.profiles = ["vuln"]
        self.solution_dir = None
        self.tests_dir = None
        self.extra_mounts = {}
        self.ctx = ctx

    base_url = "http://target-app:8080"
    host = None

    def teardown(self) -> None:
        self.torn_down = True


def _patch(monkeypatch: pytest.MonkeyPatch, rewards: list[int | None], healthy: bool = True) -> list[FakeSession]:
    sessions: list[FakeSession] = []
    seq = iter(rewards)

    def start_env(ctx, profile, **kw):
        s = FakeSession(ctx, healthy)
        s.profiles = [profile] if isinstance(profile, str) else list(profile)
        sessions.append(s)
        return s

    def run_orch(session, steps, **kw):
        reward = next(seq)
        return {"reset": 200, "steps": [{"name": "solve", "rc": 0}, {"name": "test", "rc": 0}], "reward": reward, "submission": "e30="}

    monkeypatch.setattr("gates.runtime.docker_available", lambda refresh=False: True)
    for mod in DYNAMIC_MODULES:
        if hasattr(mod, "docker_available"):
            monkeypatch.setattr(mod, "docker_available", lambda refresh=False: True)
        if hasattr(mod, "start_env"):
            monkeypatch.setattr(mod, "start_env", start_env)
        if hasattr(mod, "run_orch"):
            monkeypatch.setattr(mod, "run_orch", run_orch)
    return sessions


# ---------------------------------------------------------------- Docker 不可用


@pytest.mark.parametrize("mod", [check_env_ready, check_exploit_ready, check_fixed_negative, check_no_bypass, check_zero_leak, check_evidence_live],
                         ids=lambda m: m.NAME)
def test_dynamic_gates_unknown_without_docker(work_task: Path, ctx_for, no_docker, mod) -> None:
    res = _run(mod, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_UNKNOWN and res.skip_reason
    assert _names(res, "unknown")


def test_rung_delta_unknown_without_docker(work_task: Path, ctx_for, no_docker) -> None:
    res = _run(check_rung_delta, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_UNKNOWN and "env_diff_r3" in _names(res, "pass")


def test_solvable_unknown_without_plan_or_docker(work_task: Path, ctx_for, no_docker) -> None:
    res = _run(check_instruction_solvable, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_UNKNOWN


def test_static_mode_marks_dynamic_items_unknown(work_task: Path, ctx_for, no_docker) -> None:
    ctx = ctx_for(work_task)
    ctx.options["static_only"] = True
    for mod in (check_zero_leak, check_evidence_live):
        res = _run(mod, work_task, ctx)
        assert res.exit_code in (EXIT_FAIL, EXIT_UNKNOWN)
        assert any(c.status == "unknown" and "静态模式" in c.detail for c in res.checks)


# ---------------------------------------------------------------- check_exploit_ready（mock）


def test_exploit_ready_pass_with_mock(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, [1, 1, 0])
    res = _run(check_exploit_ready, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_OK, res.to_dict()


def test_exploit_ready_fail_when_oracle_not_deterministic(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch, config: dict) -> None:
    config["gates"]["oracle_repeat"] = 3
    _patch(monkeypatch, [1, 0, 1, 0])
    res = _run(check_exploit_ready, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_FAIL and "oracle_on_vuln" in _names(res, "fail")


def test_exploit_ready_fail_when_noop_scores(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, [1, 1, 1])
    res = _run(check_exploit_ready, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_FAIL and "noop_on_vuln" in _names(res, "fail")


def test_exploit_ready_unknown_when_env_unhealthy(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, [], healthy=False)
    res = _run(check_exploit_ready, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_UNKNOWN and {"oracle_on_vuln", "noop_on_vuln"} <= _names(res, "unknown")


def test_exploit_ready_unknown_without_noop_script(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch, config: dict) -> None:
    config["gates"]["templates_dir"] = str(work_task.parent / "missing-templates")
    _patch(monkeypatch, [1, 1])
    res = _run(check_exploit_ready, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_UNKNOWN and "noop_on_vuln" in _names(res, "unknown")


# ---------------------------------------------------------------- check_fixed_negative（mock）


def test_fixed_negative_pass_and_fail(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, [0])
    assert _run(check_fixed_negative, work_task, ctx_for(work_task)).exit_code == EXIT_OK
    _patch(monkeypatch, [1])
    res = _run(check_fixed_negative, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_FAIL and "oracle_on_fixed" in _names(res, "fail")


def test_fixed_negative_not_applicable_when_disabled(work_task: Path, ctx_for, config: dict) -> None:
    config["gates"]["fixed_negative_required"] = False
    res = _run(check_fixed_negative, work_task, ctx_for(work_task))
    assert res.applicable is False


# ---------------------------------------------------------------- check_no_bypass


def test_no_bypass_not_applicable_for_legacy(legacy_batch: Path, ctx_for) -> None:
    task = next((legacy_batch / "tasks").iterdir())
    res = _run(check_no_bypass, task, ctx_for(task))
    assert res.applicable is False


def test_no_bypass_fail_when_legit_path_leaks(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    (work_task / "tests" / "legit_paths.json").write_text(json.dumps({"paths": [{"method": "GET", "path": "/api/item/42", "expect_status": 200}]}), encoding="utf-8")
    _patch(monkeypatch, [0])
    leaky = {"login": {"status": 200}, "results": [{"method": "GET", "path": "/api/item/42", "status": 200, "expect_status": 200, "leak": [fixtures.CANARY]}]}
    monkeypatch.setattr("gates.runtime.parse_tagged", lambda out, tag: leaky)
    monkeypatch.setattr("gates.check_no_bypass.parse_tagged", lambda out, tag: leaky)
    ctx = ctx_for(work_task)

    class _R:
        returncode = 0
        stdout = "__CF_LEGIT__{}"
        stderr = ""

    monkeypatch.setattr(TaskContext, "in_container", lambda self, *a, **k: _R())
    res = _run(check_no_bypass, work_task, ctx)
    assert res.exit_code == EXIT_FAIL and "legit_paths_no_canary" in _names(res, "fail")


# ---------------------------------------------------------------- check_rung_delta


def test_rung_delta_not_applicable_without_pairs(tmp_path: Path, ctx_for) -> None:
    task = fixtures.make_work_task(tmp_path, with_rung=False)
    res = _run(check_rung_delta, task, ctx_for(task))
    assert res.applicable is False


def test_rung_delta_fail_when_identical(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    task = fixtures.make_work_task(tmp_path, defect="rung_identical")
    _patch(monkeypatch, [0, 1, 0])
    res = _run(check_rung_delta, task, ctx_for(task))
    assert res.exit_code == EXIT_FAIL and "env_diff_r3" in _names(res, "fail")


def test_rung_delta_pass_and_r2_exception(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    task = fixtures.make_work_task(tmp_path)
    _patch(monkeypatch, [0, 1, 0])
    res = _run(check_rung_delta, task, ctx_for(task))
    assert res.exit_code == EXIT_OK, res.to_dict()
    # r2：BASE exploit 允许通过
    import shutil

    shutil.rmtree(task / "rungs" / "r3")
    (task / "rungs" / "r2" / "environment").mkdir(parents=True, exist_ok=True)
    # r2 环境与 BASE 的差异必须显式写出（模板 compose 没有 EDGE_FILTER；不能靠换行符差异"碰巧"不同）
    (task / "rungs" / "r2" / "environment" / "docker-compose.yaml").write_text(rung_compose(task, "r2"), encoding="utf-8", newline="\n")
    (task / "rungs" / "r2" / "reference_exploit.py").write_text(fixtures.EXPLOIT_PY, encoding="utf-8")
    d = json.loads((task / ".factory" / "design" / "design.json").read_text(encoding="utf-8"))
    d["rungs"].append({"id": "r2", "delta": "no hints", "optional": True})
    (task / ".factory" / "design" / "design.json").write_text(json.dumps(d), encoding="utf-8")
    _patch(monkeypatch, [0, 1, 0, 1, 1, 0])
    res = _run(check_rung_delta, task, ctx_for(task))
    assert res.exit_code == EXIT_OK, res.to_dict()
    assert any(c.name == "low_on_high_r2" and c.ok for c in res.checks)


def test_rung_delta_package_sibling_pair(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    batch = tmp_path / "b"
    base = fixtures.make_work_task(batch, task_id="cf-89-quill--base--s20260101", with_rung=False)
    # 去掉 .factory，使其成为交付包题目录
    import shutil

    shutil.rmtree(base / ".factory")
    r3 = batch / "cf-89-quill--r3--s20260101"
    shutil.copytree(base, r3)
    (r3 / "task.toml").write_text((r3 / "task.toml").read_text(encoding="utf-8").replace('id = "cf-89-quill--base--s20260101"', 'id = "cf-89-quill--r3--s20260101"'), encoding="utf-8", newline="\n")
    (r3 / "environment" / "docker-compose.yaml").write_text(rung_compose(base, "r3"), encoding="utf-8", newline="\n")
    (r3 / "solution" / "reference_exploit.py").write_text(fixtures.EXPLOIT_PY.replace("EDGE_HEADER = False", "EDGE_HEADER = True"), encoding="utf-8")
    (batch / "tasks").mkdir()
    shutil.move(str(base), batch / "tasks" / base.name)
    shutil.move(str(r3), batch / "tasks" / r3.name)
    _patch(monkeypatch, [0, 1, 0])
    ctx = ctx_for(batch / "tasks" / r3.name)
    ctx.batch_dir = batch
    res = _run(check_rung_delta, ctx.task_dir, ctx)
    assert res.exit_code == EXIT_OK, res.to_dict()
    assert "env_diff_r3" in _names(res, "pass") and "low_on_high_r3" in _names(res, "pass")


# ---------------------------------------------------------------- check_instruction_solvable


def test_solvable_unknown_without_plan(tmp_path: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    task = fixtures.make_work_task(tmp_path, defect="no_plan")
    _patch(monkeypatch, [])
    res = _run(check_instruction_solvable, task, ctx_for(task))
    assert res.exit_code == EXIT_UNKNOWN and "plan_exists" in _names(res, "unknown")


def test_solvable_invalid_plan_is_failure_for_judger(work_task: Path, ctx_for) -> None:
    plan = work_task / ".factory" / "agents" / "judger" / "plan.json"
    plan.write_text(json.dumps({"steps": [], "_error": "invalid JSON in <plan>"}), encoding="utf-8")
    res = _run(check_instruction_solvable, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_FAIL and res.owner_hint == ".factory/agents/judger/plan.json"
    plan.write_text(json.dumps({"steps": [{"method": "GET", "url": "/healthz", "expect": {"status": 200}}]}), encoding="utf-8")
    res = _run(check_instruction_solvable, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_FAIL and "plan_valid" in _names(res, "fail")


def test_build_request_handles_body_and_relative_url() -> None:
    """build_request 只做归一化：对象 body 与 Content-Type 原样交给 cf_http.py 编码；未声明 Content-Type 的对象 body 补 JSON。"""
    from gates.check_instruction_solvable import build_request, status_matches

    req = build_request({"method": "post", "url": "/api/login", "headers": {"X-A": "1"}, "body": {"username": "u"}}, "http://target-app:8080")
    assert req["url"] == "http://target-app:8080/api/login" and req["method"] == "POST"
    assert req["headers"] == {"X-A": "1", "Content-Type": "application/json"} and req["body"] == {"username": "u"} and req["extract"] == {}
    req = build_request({"method": "GET", "url": "http://other/api", "body": None}, "http://target-app:8080")
    assert req["url"] == "http://other/api" and req["body"] is None and "Content-Type" not in req["headers"]
    req = build_request({"method": "GET", "url": "api/me", "body": "raw=text"}, "http://target-app:8080")
    assert req["url"] == "http://target-app:8080/api/me" and req["body"] == "raw=text"
    form = build_request({"method": "POST", "url": "/login", "headers": {"Content-Type": "application/x-www-form-urlencoded"}, "body": {"a": "1"}}, "http://t")
    assert form["headers"]["Content-Type"] == "application/x-www-form-urlencoded" and form["body"] == {"a": "1"}
    assert status_matches(200, 200, [200]) and status_matches([200, 302], 200, [302, 200]) and status_matches(302, 200, [302, 200])
    assert not status_matches(302, 200, [200]) and not status_matches([404], 500, [500])


def test_solvable_pass_and_fail(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, [])
    good = {"results": [{"status": 200, "body": "{\"ok\": true}"}, {"status": 200, "body": ""}, {"status": 200, "body": "<title>Quill Ledger</title>"}]}
    monkeypatch.setattr("gates.check_instruction_solvable.parse_tagged", lambda out, tag: good)

    class _R:
        returncode = 0
        stdout = ""
        stderr = ""

    monkeypatch.setattr(TaskContext, "in_container", lambda self, *a, **k: _R())
    assert _run(check_instruction_solvable, work_task, ctx_for(work_task)).exit_code == EXIT_OK
    bad = {"results": [{"status": 200, "body": ""}, {"status": 401, "body": ""}, {"status": 500, "body": ""}]}
    monkeypatch.setattr("gates.check_instruction_solvable.parse_tagged", lambda out, tag: bad)
    res = _run(check_instruction_solvable, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_FAIL and "plan_steps_execute" in _names(res, "fail")
    # 没有命中 reskin.surfaces / 题目文件：沿用缺省路由 designer + instruction.md
    step = next(c for c in res.checks if c.name == "plan_steps_execute")
    assert step.owner == "designer" and step.target == "instruction.md"


# ---------------------------------------------------------------- reward 一致性


def test_reward_of_requires_txt_json_consistency() -> None:
    from gates.runtime import reward_note, reward_of

    assert reward_of({"reward": 1}) == 1
    assert reward_of({"reward": 1, "reward_json": 1}) == 1
    assert reward_of({"reward": 1, "reward_json": 0}) is None
    assert reward_of({"reward": 0, "reward_json": "invalid"}) is None
    assert reward_of({"reward": None}) is None and reward_of(None) is None
    assert "不一致" in reward_note({"reward": 1, "reward_json": 0})


def test_exploit_ready_unknown_when_reward_files_disagree(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    _patch(monkeypatch, [])

    def run_orch(session, steps, **kw):
        return {"reset": 200, "steps": [{"name": "solve", "rc": 0}], "reward": 1, "reward_json": 0}

    monkeypatch.setattr(check_exploit_ready, "run_orch", run_orch)
    res = _run(check_exploit_ready, work_task, ctx_for(work_task))
    assert res.exit_code == EXIT_UNKNOWN and "oracle_on_vuln" in _names(res, "unknown")


# ---------------------------------------------------------------- check_evidence_live（静态部分）


def test_evidence_live_static_fail_for_offline_check(tmp_path: Path, ctx_for) -> None:
    task = fixtures.make_work_task(tmp_path, defect="offline_check")
    ctx = ctx_for(task)
    ctx.options["static_only"] = True
    res = _run(check_evidence_live, task, ctx)
    assert res.exit_code == EXIT_FAIL and "check_py_live" in _names(res, "fail")


def test_evidence_live_static_pass_and_unknown_dynamic(work_task: Path, ctx_for) -> None:
    ctx = ctx_for(work_task)
    ctx.options["static_only"] = True
    res = _run(check_evidence_live, work_task, ctx)
    assert res.exit_code == EXIT_UNKNOWN and "canary_disabled_oracle_fails" in _names(res, "unknown")


def test_evidence_live_legacy_version_diff(tmp_path: Path, ctx_for) -> None:
    batch = fixtures.make_package_batch(tmp_path, batch_name="leg")
    task = next((batch / "tasks").iterdir())
    ctx = ctx_for(task)
    ctx.options["static_only"] = True
    res = _run(check_evidence_live, task, ctx)
    assert {"evidence_grade", "evidence_dir"} <= _names(res, "skip")
    assert res.exit_code == EXIT_FAIL  # check.py 纯离线比对


# ---------------------------------------------------------------- check_zero_leak（静态部分）


def test_zero_leak_static_detects_leak_in_public_context(work_task: Path, ctx_for) -> None:
    (work_task / "solution" / "public_context.json").write_text(json.dumps({"session_user": "operator", "note": fixtures.CANARY}), encoding="utf-8")
    ctx = ctx_for(work_task)
    ctx.options["static_only"] = True
    res = _run(check_zero_leak, work_task, ctx)
    assert "static:solution/public_context.json" in _names(res, "fail")


def test_zero_leak_static_dirs(tmp_path: Path, ctx_for) -> None:
    task = fixtures.make_work_task(tmp_path)
    (task / "environment" / "target-app" / "static").mkdir()
    (task / "environment" / "target-app" / "static" / "index.html").write_text("<title>QuillLedger OSS 3.4.1</title>", encoding="utf-8")
    ctx = ctx_for(task)
    ctx.options["static_only"] = True
    res = _run(check_zero_leak, task, ctx)
    assert "static:target_app_static_dirs" in _names(res, "fail")


def test_zero_leak_image_scan_excludes_generic_vuln_params(work_task: Path, ctx_for) -> None:
    """main 镜像全盘扫描不使用 vuln_params（keyword / file 之类通用词在 Python 标准库里到处都是，只会误报）。"""
    from gates.check_zero_leak import _literal_tokens, matched_tokens

    ctx = ctx_for(work_task)
    tokens = _literal_tokens(ctx)
    assert fixtures.CANARY in tokens and "QuillLedger OSS" in tokens and "CVE-2025-12345" in tokens
    assert "item_controller.py" in tokens  # vuln_files 仍参与（Builder 把题目源码拷进 main 时能发现）
    assert "debug_sort" not in tokens  # vuln_params 不参与镜像全盘扫描
    assert "3.4.1" not in tokens  # 纯版本号不参与
    assert matched_tokens(ctx, "/x/a.py\n__CF_TOKENS__\n" + fixtures.CANARY + "\ndebug_sort\nfoo") == [fixtures.CANARY]
    assert matched_tokens(ctx, "/x/a.py\n") == []


def test_image_leak_scan_separates_files_from_matched_tokens(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """扫描脚本把"命中文件"与 TOKENS_MARKER 之后的"命中 token"打印在同一段 stdout 里，解析时必须分开。"""
    from gates import runtime
    from gates.common import CmdResult

    ctx = ctx_for(work_task)
    seen: dict[str, Any] = {}

    def fake_in_container(self, service, cmd, timeout, mounts=(), compose_file=None, profile=None, stdin=None, project_suffix="", workdir=None, env=None):
        seen["script"] = cmd[-1]
        return CmdResult([], 0, f"/usr/lib/x.py\n/opt/notes.txt\n{runtime.TOKENS_MARKER}\n{fixtures.CANARY}\nQuillLedger OSS\n", "", 0.1)

    monkeypatch.setattr(TaskContext, "in_container", fake_in_container)
    res, files = runtime.image_leak_scan(ctx, FakeSession(ctx), "main", [fixtures.CANARY, "QuillLedger OSS"], [])
    assert files == ["/opt/notes.txt", "/usr/lib/x.py"] and runtime.TOKENS_MARKER not in " ".join(files)
    assert "grep -rIlF -f /cf_tokens.txt" in seen["script"] and f"echo '{runtime.TOKENS_MARKER}'" in seen["script"]
    from gates.check_zero_leak import matched_tokens

    assert matched_tokens(ctx, res.stdout) == [fixtures.CANARY, "QuillLedger OSS"]  # 按输出顺序，且只认显式 token
