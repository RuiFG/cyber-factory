"""门禁反馈按失败子项各自的 owner 分别路由（结果 JSON 的 ``failed_owners``）。

续跑报告 §6 #2：``check_zero_leak`` 的 4 个失败子项分属 generator（静态目录 / 页面 / 合法路径）与 builder（镜像文件系统），
但 ``GateResult._pick_owner_hint`` 只取第一个失败子项的 ``target``，编排器把 4 项全部交给 Builder，Builder 得自己 ``pause``
再转给 Generator（memos 多花了一轮）。现在门禁结果携带全部失败子项的 owner / target，编排器按解析出的负责 agent 分组，
每个 agent 只收到自己负责的失败项。``owner_hint`` 字段保留不变，供旧读取方使用。
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from orchestrator.gates import FakeGateRunner
from orchestrator.models import TaskState
from tests.orchestrator.conftest import make_orchestrator, run_one, workers_of

pytestmark = pytest.mark.asyncio

ZERO_LEAK_TWO_OWNERS = [
    {"name": "static:instruction.md", "ok": True, "owner": "designer", "target": "instruction.md"},
    {
        "name": "static:target_app_static_dirs",
        "ok": False,
        "owner": "generator",
        "target": "environment/target-app/",
        "detail": "820 处命中：[product_name] 'memos' @ index.html",
    },
    {"name": "docker_available", "ok": True, "owner": "builder"},
    {
        "name": "dynamic:main_image_fs",
        "ok": False,
        "owner": "builder",
        "target": "environment/Dockerfile",
        "detail": "main 镜像内发现泄露 token ['memos'] 的文件：['/usr/local/lib/python3.11/site-packages/pip/_vendor/pyparsing/core.py']",
    },
    {"name": "dynamic:product_visible_consistency", "ok": True, "owner": "designer", "target": ".factory/design/design.json"},
]
ZERO_LEAK_ALL_PASS = [{**c, "ok": True} for c in ZERO_LEAK_TWO_OWNERS]


def _first_fails_then_passes(calls: dict):
    def spec(task_dir, gate):
        calls["n"] = calls.get("n", 0) + 1
        return ZERO_LEAK_TWO_OWNERS if calls["n"] == 1 else ZERO_LEAK_ALL_PASS

    return spec


async def test_failed_subitems_with_different_owners_are_routed_to_each_owner(config, cve_md):
    """两个失败子项分属 generator / builder：Generator 只收到静态目录项、Builder 只收到镜像文件系统项，之后门禁重跑通过。"""
    calls: dict = {}
    gates = FakeGateRunner(checks={"check_zero_leak": _first_fails_then_passes(calls)})
    orch = make_orchestrator(config, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    assert gates.calls_for("check_zero_leak") == 2  # 第一次失败 → 分别反馈 → 第二次通过

    generators = workers_of(orch.worker_factory, "generator")
    builders = workers_of(orch.worker_factory, "builder")
    assert len(generators) == 1 and len(builders) == 1
    gen_fb = [p for p in generators[0].prompts if "GATE FAILED: check_zero_leak" in p]
    bld_fb = [p for p in builders[0].prompts if "GATE FAILED: check_zero_leak" in p]
    assert len(gen_fb) == 1 and len(bld_fb) == 1
    # Generator：只有它负责的子项
    assert "static:target_app_static_dirs" in gen_fb[0] and "820 处命中" in gen_fb[0]
    assert "dynamic:main_image_fs" not in gen_fb[0] and "pyparsing" not in gen_fb[0]
    assert "本门禁共 2 个子项未通过，以下 1 个由你负责" in gen_fb[0] and "builder" in gen_fb[0]
    # Builder：只有它负责的子项
    assert "dynamic:main_image_fs" in bld_fb[0] and "pyparsing" in bld_fb[0]
    assert "static:target_app_static_dirs" not in bld_fb[0] and "820 处" not in bld_fb[0]
    assert "本门禁共 2 个子项未通过，以下 1 个由你负责" in bld_fb[0] and "generator" in bld_fb[0]
    # 题目最终 done，Builder 没有为了转手再 pause 一次
    judger = workers_of(orch.worker_factory, "judger")[0]
    assert len(judger.prompts) == 2 and "RESOLVED" in judger.prompts[1]
    assert "GENERATOR" in judger.prompts[1] and "BUILDER" in judger.prompts[1]
    assert result.state.state is TaskState.DONE


async def test_result_json_carries_failed_owners_and_keeps_owner_hint(config, cve_md):
    """结果 JSON 同时带 owner_hint（兼容字段，原样不变）与 failed_owners（全部失败子项各自的 owner / target）。"""
    gates = FakeGateRunner(checks={"check_zero_leak": ZERO_LEAK_TWO_OWNERS}, owner_hints={"check_zero_leak": "environment/target-app/"})
    outcome = await gates.run(config.work_dir / "CVE-X", "check_zero_leak")
    assert outcome.exit_code == 1 and not outcome.ok
    d = outcome.result
    assert d["owner_hint"] == "environment/target-app/"  # 兼容字段：仍是首个失败子项的 target
    assert [(c["name"], c["owner"], c["target"], c["status"]) for c in d["failed_owners"]] == [
        ("static:target_app_static_dirs", "generator", "environment/target-app/", "fail"),
        ("dynamic:main_image_fs", "builder", "environment/Dockerfile", "fail"),
    ]
    assert [c["name"] for c in d["checks"]] == [  # checks 列表照旧含全部子项
        "static:instruction.md", "static:target_app_static_dirs", "docker_available", "dynamic:main_image_fs", "dynamic:product_visible_consistency"
    ]
    # 编排器侧读取到同样的分组信息
    assert [(c["name"], c["owner"]) for c in outcome.failed_checks()] == [
        ("static:target_app_static_dirs", "generator"),
        ("dynamic:main_image_fs", "builder"),
    ]
    # 通过时 failed_owners 为空数组
    passing = await FakeGateRunner(checks={"check_zero_leak": ZERO_LEAK_ALL_PASS}).run(config.work_dir / "CVE-X", "check_zero_leak")
    assert passing.ok and passing.result["failed_owners"] == []


async def test_real_gate_result_to_dict_emits_failed_owners():
    """真实门禁的 GateResult.to_dict() 同样写出 failed_owners（与 owner_hint 并列），schema 接受该字段。"""
    import jsonschema

    from gates.common import Check, GateResult

    res = GateResult("check_x", "built", task_id="cf-1--base--s1", mode="work", contract="new")
    res.add(
        Check.pass_("static:instruction.md", "未发现泄露 token", owner="designer", target="instruction.md"),
        Check.fail("static:target_app_static_dirs", "820 处命中", owner="generator", target="environment/target-app/"),
        Check.unknown("dynamic:pages", "环境未就绪", owner="generator", target="environment/target-app/"),
        Check.fail("dynamic:main_image_fs", "OS 包误报", owner="builder", target="environment/Dockerfile"),
    )
    res.raw_log = "check_x.20260101T000000Z.log"
    res = res.finalize()
    d = res.to_dict()
    assert d["owner_hint"] == "environment/target-app/"  # 兼容字段不变
    assert [(c["name"], c["owner"], c["status"]) for c in d["failed_owners"]] == [
        ("static:target_app_static_dirs", "generator", "fail"),
        ("dynamic:pages", "generator", "unknown"),
        ("dynamic:main_image_fs", "builder", "fail"),
    ]
    schema = json.loads((Path(__file__).resolve().parents[2] / "schemas" / "gate_result.schema.json").read_text(encoding="utf-8"))
    jsonschema.validate(d, schema)


async def test_single_owner_gate_keeps_legacy_message_without_split_header(config, cve_md):
    """只有一个 owner 的门禁（既有情形）：消息与以前相同，不加分流说明；路由仍按 owner_hint → ownership。"""
    gates = FakeGateRunner(owner_hints={"check_env_ready": "tests/"})
    calls = {"n": 0}

    def flaky(task_dir, gate):
        calls["n"] += 1
        return 1 if calls["n"] == 1 else 0

    gates.set("check_env_ready", flaky)
    orch = make_orchestrator(config, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.ok, result.status
    generators = workers_of(orch.worker_factory, "generator")
    assert len(generators[0].prompts) == 2
    fb = generators[0].prompts[1]
    assert fb.startswith("GATE FAILED: check_env_ready") and "由你负责" not in fb
    assert "check_env_ready_check" in fb


async def test_old_result_without_failed_owners_still_splits_by_check_owner(config, cve_md):
    """旧格式结果（没有 failed_owners 字段，但 checks 里带 owner / target）：编排器从 checks 推导，同样按 owner 分流。"""
    from orchestrator.models import GateOutcome

    outcome = GateOutcome(
        gate="check_zero_leak",
        exit_code=1,
        result={
            "checks": [
                {"name": "static:target_app_static_dirs", "ok": False, "owner": "generator", "target": "environment/target-app/", "detail": "x"},
                {"name": "dynamic:main_image_fs", "ok": False, "owner": "builder", "target": "environment/Dockerfile", "detail": "y"},
                {"name": "static:instruction.md", "ok": True},
            ]
        },
    )
    fc = outcome.failed_checks()
    assert [(c["name"], c["owner"]) for c in fc] == [("static:target_app_static_dirs", "generator"), ("dynamic:main_image_fs", "builder")]
    assert all(c["status"] == "fail" for c in fc)
    # 新格式优先
    outcome.result["failed_owners"] = [{"name": "only:this", "owner": "designer", "target": "instruction.md", "detail": "z", "status": "unknown"}]
    assert [c["name"] for c in outcome.failed_checks()] == ["only:this"]
    # summary(only=) 只取指定子项；没有匹配时返回空串而不是回退到"无检查项"
    outcome.result.pop("failed_owners")
    assert "- static:target_app_static_dirs: x" in outcome.summary(only={"static:target_app_static_dirs"})
    assert "dynamic:main_image_fs" not in outcome.summary(only={"static:target_app_static_dirs"})
    assert outcome.summary(only={"nope"}) == ""


async def test_check_owner_takes_precedence_over_target_path(config, cve_md):
    """子项的 ``owner`` 优先于 ``target`` 路径：``environment/target-app/`` 按静态规则会归 builder，但门禁声明 owner=generator
    （Generator 在 Stage 3 产出该目录）时应路由给 generator；只给 owner 不给 target 直接映射；解析不到时沿用门禁级 owner_hint。"""
    from orchestrator.async_orchestrator import TaskContext
    from orchestrator.feedback_processor import FeedbackProcessor
    from orchestrator.file_state_manager import FileStateManager
    from orchestrator.models import AgentType, GateOutcome, TaskStateData

    orch = make_orchestrator(config)
    task_dir = config.work_dir / "CVE-X"
    ctx = TaskContext(task_dir, {}, TaskStateData(task_id="", state=TaskState.INTAKE), config, FileStateManager(task_dir), FeedbackProcessor(task_dir))
    o = GateOutcome(
        gate="g",
        exit_code=1,
        result={"owner_hint": "tests/", "checks": [
            {"name": "static_dirs", "ok": False, "owner": "generator", "target": "environment/target-app/"},  # owner 优先 → generator
            {"name": "fs", "ok": False, "owner": "builder", "target": "environment/Dockerfile"},  # owner 与路径一致 → builder
            {"name": "a", "ok": False, "owner": "builder"},  # 只有 agent 名 → builder
            {"name": "b", "ok": False, "owner": "not-an-agent"},  # 无法映射、无 target → 沿用 owner_hint（tests/ → generator）
            {"name": "c", "ok": False, "target": "instruction.md"},  # 只有路径 → designer
        ]},
    )
    groups = orch._group_failed_checks_by_owner(ctx, o, AgentType.VALIDATOR)
    assert [(owner.value, [c["name"] for c in cs]) for owner, cs in groups] == [
        ("generator", ["static_dirs", "b"]),
        ("builder", ["fs", "a"]),
        ("designer", ["c"]),
    ]
    # 没有子项信息 → 空分组（调用方退回整体 owner_hint）
    o2 = GateOutcome(gate="g", exit_code=1, result={"checks": []}, stderr="boom")
    assert orch._group_failed_checks_by_owner(ctx, o2, AgentType.VALIDATOR) == []
    assert "boom" in o2.summary()
