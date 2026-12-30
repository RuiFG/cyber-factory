"""common.py 的单元测试：LeakTokens、题面 lint、TaskContext、validate_schema 缺失处理。"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import fixtures
from gates.common import (
    LeakTokens,
    SchemaMissing,
    TaskContext,
    lint_instruction,
    parse_task_id,
    validate_schema,
)


def test_leak_tokens_detect_each_category() -> None:
    tk = LeakTokens()
    tk.cve_ids.add("CVE-2025-12345")
    tk.add_product("QuillLedger OSS")
    tk.add_version("3.4.1")
    tk.add_secret("deadbeefdeadbeef")
    tk.add_literal(tk.vuln_params, ["debug_sort"])
    text = "see CVE-2025-12345 for QuillLedger oss 3.4.1, param debug_sort, value deadbeefdeadbeef\nhttps://nvd.nist.gov/vuln/detail\nE:\\wanzhen\\x\nsee docs/design/x.md"
    cats = {h.category for h in tk.hits(text)}
    assert {"cve_id", "product_name", "version", "secret_value", "vuln_param", "poc_domain", "build_path", "out_of_package_path"} <= cats
    assert tk.hits("clean text with numbers 3.4 only") == []


def test_leak_tokens_ignore_short_and_numeric() -> None:
    tk = LeakTokens()
    tk.add_version("12")
    tk.add_version("1")
    tk.add_product("ab")
    assert tk.versions == set() and tk.product_names == set()


def test_leak_tokens_build_path_variants() -> None:
    tk = LeakTokens()
    assert tk.hits('"submission_file": "E:\\\\wanzhen\\\\scantist\\\\x"')
    assert tk.hits("path = r'C:\\Users\\bob\\x'")
    assert tk.hits("cd /home/alice/proj")
    assert tk.hits("/Users/bob/x")
    assert not tk.hits("relative/path/x.py")


def test_lint_instruction_pass() -> None:
    checks = lint_instruction(fixtures.render("instruction.md", fixtures.template_values()), require_reset=True)
    assert [c.name for c in checks] == ["entry_url", "health_check", "credentials", "objective", "reset"]
    assert all(c.ok for c in checks)


def test_lint_instruction_legacy_missing_pieces() -> None:
    checks = {c.name: c for c in lint_instruction(fixtures.LEGACY_INSTRUCTION_MD, require_reset=True)}
    assert checks["entry_url"].ok and checks["objective"].ok
    assert not checks["health_check"].ok
    assert not checks["credentials"].ok
    assert not checks["reset"].ok


@pytest.mark.parametrize("slug", ["cf-89-quill--base--s20260101", "cf-89-quill--r3--s7"])
def test_parse_task_id(slug: str) -> None:
    parsed = parse_task_id(slug)
    assert parsed and parsed["slug"] == "cf-89-quill" and parsed["seed"].isdigit()


def test_parse_task_id_legacy_returns_none() -> None:
    assert parse_task_id("cfb-01-ord-l6--pre_region_header--s1703") is None


def test_task_context_work_mode(tmp_path: Path) -> None:
    task = fixtures.make_work_task(tmp_path)
    ctx = TaskContext.build(task)
    assert ctx.mode == "work" and ctx.contract == "new"
    assert ctx.task_id == fixtures.TASK_ID
    assert ctx.gates_dir == task / ".factory" / "gates"
    assert ctx.target_port() == 8080 and ctx.health_path() == "/healthz" and ctx.reset_path() == "/reset"
    assert ctx.canary_values() == [fixtures.CANARY]
    tokens = ctx.tokens()
    assert "QuillLedger OSS" in tokens.product_names and fixtures.CANARY in tokens.secret_values
    assert "CVE-2025-12345" in tokens.cve_ids


def test_task_context_package_mode_defaults_to_logs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    batch = fixtures.make_package_batch(tmp_path)
    task = next((batch / "tasks").iterdir())
    monkeypatch.chdir(tmp_path)
    ctx = TaskContext.build(task)
    assert ctx.mode == "package" and ctx.contract == "legacy"
    assert ctx.gates_dir == tmp_path / "logs" / batch.name / task.name / "gates"
    assert ctx.design() is None
    assert fixtures.CANARY in ctx.canary_values()


def test_task_context_new_contract_package(tmp_path: Path) -> None:
    batch = fixtures.make_package_batch(tmp_path, batch_name="b", new_contract=True)
    task = next((batch / "tasks").iterdir())
    ctx = TaskContext.build(task, batch_dir=batch, gates_dir=tmp_path / "g")
    assert ctx.contract == "new"
    assert ctx.manifest_entry()["cyber_factory"]["evidence_grade"] == "B"
    assert ctx.evidence_grade() == "B"


def test_task_context_evidence_grade_and_profiles(work_task: Path, ctx_for) -> None:
    ctx = ctx_for(work_task)
    assert ctx.evidence_grade() == "B"
    assert ctx.compose_profiles(base="vuln") == ["vuln"]
    assert ctx.compose_profiles(base="fixed") == ["fixed"]
    gt = work_task / "tests" / "ground_truth.json"
    gt.write_text(gt.read_text(encoding="utf-8").replace('"grade": "B"', '"grade": "A"'), encoding="utf-8")
    ctx2 = ctx_for(work_task)
    assert ctx2.compose_profiles(base="vuln") == ["vuln", "vault"]
    design = work_task / ".factory" / "design" / "design.json"
    d = json.loads(design.read_text(encoding="utf-8"))
    d["entry"]["target_host"] = "edge"  # R3：design.json 的 entry.target_host 优先于 task.toml
    design.write_text(json.dumps(d), encoding="utf-8")
    ctx3 = ctx_for(work_task)
    assert ctx3.compose_profiles(base="fixed") == ["fixed", "vault", "edge"]


def test_profile_args() -> None:
    from gates.common import _profile_args

    assert _profile_args(None) == [] and _profile_args("fixed") == ["--profile", "fixed"]
    assert _profile_args(["vuln", "vault"]) == ["--profile", "vuln", "--profile", "vault"]


def test_normalize_profiles_rejects_vuln_and_fixed_together() -> None:
    from gates.common import normalize_profiles, profile_args

    assert normalize_profiles(None) == []
    assert normalize_profiles("fixed") == ["fixed"]
    assert normalize_profiles(["fixed", "fixed", " vault "]) == ["fixed", "vault"]
    assert normalize_profiles(["*"]) == ["*"]
    with pytest.raises(ValueError, match="不得同时启用"):
        normalize_profiles(["vuln", "fixed"])
    with pytest.raises(ValueError, match="不得同时启用"):
        normalize_profiles(["fixed", "vault", "vuln"])
    with pytest.raises(ValueError):
        profile_args(["vuln", "fixed"])


def test_docker_project_name_matches_contract() -> None:
    from gates.common import docker_project_name

    # 共享约定 7：prefix + task_id；小写化并把非法字符替换为 -（Stage 2 之前 task_id 为 CVE 编号）
    assert docker_project_name("cf-", "cf-89-quill--base--s20260101") == "cf-89-quill--base--s20260101"
    # task_id 已以前缀开头时不再重复添加（真实试跑中曾得到 cf-cf-94-sable--base--s60694898，Builder 却写成 cf-94-…，guard 未拦）
    assert docker_project_name("CF-", "cf-89-quill--base--s20260101") == "cf-89-quill--base--s20260101"
    assert docker_project_name("cft-", "cf-89-quill--base--s20260101") == "cft-cf-89-quill--base--s20260101"  # 不同前缀仍添加
    assert docker_project_name("", "cf-89-quill--base--s20260101") == "cf-89-quill--base--s20260101"
    assert docker_project_name("cf-", "CVE-2025-3248") == "cf-cve-2025-3248"
    assert docker_project_name("", "1abc") == "cf-1abc"  # 首字符不能是数字
    assert docker_project_name("cf-", "a.b/c") == "cf-a-b-c"
    assert len(docker_project_name("cf-", "x" * 300)) == 120
    assert docker_project_name("cf-", "cf-89-quill--base--s20260101").count("cf-89-quill--base--s20260101") == 1  # guard：包含 task_id


def test_compose_command_and_teardown_command() -> None:
    from gates.common import ALL_PROFILES, compose_command, teardown_command

    cf = Path("/t/environment/docker-compose.yaml")
    assert compose_command("p", ["ps", "-q"], compose_file=cf) == ["docker", "compose", "-p", "p", "-f", str(cf), "ps", "-q"]
    assert compose_command("p", ["up"], profile=["vuln", "vault"]) == ["docker", "compose", "-p", "p", "--profile", "vuln", "--profile", "vault", "up"]
    down = teardown_command("cf-x", cf)
    assert down == ["docker", "compose", "-p", "cf-x", "-f", str(cf), "--profile", ALL_PROFILES, "down", "--remove-orphans", "-v", "--timeout", "5"]
    assert teardown_command("cf-x", cf, remove_images=True)[8:] == ["down", "--remove-orphans", "-v", "--timeout", "5", "--rmi", "local"]
    assert teardown_command("cf-x", cf, remove_volumes=False)[8:] == ["down", "--remove-orphans", "--timeout", "5"]


def test_find_compose_file_prefers_environment_dir(tmp_path: Path) -> None:
    from gates.common import find_compose_file

    task = tmp_path / "t"
    assert find_compose_file(task) is None
    task.mkdir()
    (task / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    assert find_compose_file(task) == task / "docker-compose.yml"
    (task / "environment").mkdir()
    (task / "environment" / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
    assert find_compose_file(task) == task / "environment" / "compose.yaml"
    (task / "environment" / "docker-compose.yaml").write_text("services: {}\n", encoding="utf-8")
    assert find_compose_file(task) == task / "environment" / "docker-compose.yaml"


def test_build_args_from_config_follows_section_12() -> None:
    from gates.common import build_args_from_config, proxy_from_config

    assert build_args_from_config({}) == []
    cfg = {"docker": {"mirrors": {"pip": "https://pypi.tuna.tsinghua.edu.cn/simple", "npm": "https://registry.npmmirror.com", "apt": "..."},
                        "proxy": "http://127.0.0.1:7890"}}
    args = build_args_from_config(cfg)
    assert "PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple" in args
    assert "npm_config_registry=https://registry.npmmirror.com" in args
    assert not any(a.startswith("APT_MIRROR=") for a in args)  # "..." 占位符视为未配置
    assert "HTTP_PROXY=http://127.0.0.1:7890" in args and "https_proxy=http://127.0.0.1:7890" in args
    assert proxy_from_config({"docker": {"proxy": "..."}}) == ""
    # 非字典的 mirrors 不崩
    assert build_args_from_config({"docker": {"mirrors": "oops"}}) == []


def test_task_context_teardown_runs_down_with_all_profiles(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch) -> None:
    """teardown 必须是 compose --profile '*' down -v --remove-orphans（否则 fixed 变体容器不会被移除）。"""
    from gates.common import CmdResult, teardown_command

    ctx = ctx_for(work_task)
    seen: list[list[str]] = []

    def fake_compose(self, args, timeout, profile=None, compose_file=None, project_suffix="", env=None, stdin=None):
        seen.append(["docker", "compose", "-p", self.project(project_suffix), "--profile", *(profile if isinstance(profile, str) else list(profile or [])), *args])
        return CmdResult(seen[-1], 0, "", "", 0.1)

    monkeypatch.setattr(TaskContext, "compose", fake_compose)
    ctx.teardown()
    assert seen == [["docker", "compose", "-p", ctx.project(), "--profile", "*", "down", "--remove-orphans", "-v", "--timeout", "5"]]
    assert teardown_command(ctx.project(), ctx.compose_file())[6:8] == ["--profile", "*"]
    ctx.teardown(project_suffix="-r3")
    assert seen[-1][3] == ctx.project("-r3")


def test_task_context_compose_profiles_follow_contract_rules(work_task: Path, ctx_for, config: dict) -> None:
    """profile 推导（唯一实现）：vuln / fixed 显式互斥；vault 仅 A 级且 compose 已声明；edge 仅 target_host=edge 且已声明；受 gates.infra_profiles 限制。"""
    ctx = ctx_for(work_task)
    assert ctx.compose_profiles(base="vuln") == ["vuln"]
    assert ctx.compose_profiles(base="fixed") == ["fixed"]
    gt = work_task / "tests" / "ground_truth.json"
    gt.write_text(gt.read_text(encoding="utf-8").replace('"grade": "B"', '"grade": "A"'), encoding="utf-8")
    ctx = ctx_for(work_task)
    assert ctx.compose_profiles(base="vuln") == ["vuln", "vault"]
    assert ctx.compose_profiles(base="fixed") == ["fixed", "vault"]
    config["gates"]["infra_profiles"] = ["edge"]  # 不允许自动启用 vault
    ctx = ctx_for(work_task)
    assert ctx.compose_profiles(base="vuln") == ["vuln"]
    config["gates"]["infra_profiles"] = ["vault", "edge"]
    design = work_task / ".factory" / "design" / "design.json"
    d = json.loads(design.read_text(encoding="utf-8"))
    d["entry"]["target_host"] = "edge"
    design.write_text(json.dumps(d), encoding="utf-8")
    ctx = ctx_for(work_task)
    assert ctx.compose_profiles(base="fixed") == ["fixed", "vault", "edge"]
    # compose 未声明的 profile 不会被启用（模板对所有题都声明了 vault / edge，这里删掉声明验证）
    compose = work_task / "environment" / "docker-compose.yaml"
    text = compose.read_text(encoding="utf-8").replace('profiles: ["vault"]', '')
    compose.write_text(text, encoding="utf-8")
    assert ctx_for(work_task).compose_profiles(base="vuln") == ["vuln", "edge"]


def test_compose_up_uses_build_args_when_mirrors_configured(work_task: Path, ctx_for, config: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    """配置 docker.mirrors / docker.proxy 时：先 build --build-arg 再 up -d --no-build；否则 up -d --build。"""
    from gates import runtime
    from gates.common import CmdResult

    ctx = ctx_for(work_task)
    seen: list[list[str]] = []

    def fake_compose(self, args, timeout, profile=None, compose_file=None, project_suffix="", env=None, stdin=None):
        seen.append(list(args))
        return CmdResult([], 0, "", "", 0.1)

    monkeypatch.setattr(TaskContext, "compose", fake_compose)
    runtime.compose_up(ctx, ["vuln"])
    assert seen == [["up", "-d", "--build", "--remove-orphans"]]
    config["docker"]["mirrors"] = {"pip": "https://pypi.tuna.tsinghua.edu.cn/simple"}
    config["docker"]["proxy"] = "http://127.0.0.1:7890"
    seen.clear()
    runtime.compose_up(ctx, ["vuln"])
    assert seen[0][:1] == ["build"] and "PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple" in seen[0]
    assert seen[1] == ["up", "-d", "--no-build", "--remove-orphans"]


def test_noop_script_is_the_repo_template_not_task_copy(work_task: Path, ctx_for, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """noop.sh 固定取 gates.templates_dir（缺省仓库 templates/），即使题内副本 .factory/templates/noop.sh 被篡改。"""
    ctx = ctx_for(work_task)
    assert ctx.noop_script() == ctx.templates_dir() / "noop.sh"
    assert ctx.noop_script().is_file()
    tampered = work_task / ".factory" / "templates" / "noop.sh"
    tampered.parent.mkdir(parents=True, exist_ok=True)
    tampered.write_text("#!/bin/bash\nexit 0\n", encoding="utf-8")
    assert ctx.noop_script() != tampered and ctx.noop_script().read_text(encoding="utf-8").startswith("#!/bin/bash\n# Cyber-Factory")
    # /templates 挂载的也是仓库目录
    mounts = ctx.solution_mounts()
    assert any(m.endswith(":/templates:ro") and Path(m.rsplit(":", 2)[0]).resolve() == ctx.templates_dir() for m in mounts)
    custom = tmp_path / "my-templates"
    custom.mkdir()
    (custom / "noop.sh").write_text("exit 0\n", encoding="utf-8")
    ctx2 = TaskContext.build(work_task, config={"gates": {"templates_dir": str(custom)}}, gates_dir=tmp_path / "g")
    assert ctx2.noop_script() == custom.resolve() / "noop.sh"


def test_validate_schema_missing_file_is_unknown() -> None:
    with pytest.raises(SchemaMissing):
        validate_schema({}, "does_not_exist")
