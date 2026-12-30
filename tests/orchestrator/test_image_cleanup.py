"""题目结束后的镜像清理（PILOT_REPORT U3）：编排器在终止态之后与批次结束时按 compose 项目标签删除本题镜像。

真实试跑（CVE-2025-3248）到达 ``done`` 后宿主残留 7 个约 11.7 GB 的题目镜像（基名项目 4 个 + ``check_evidence_live``
的 ``-nocanary`` 变体 3 个）——编排器只做了 ``compose down``。本文件用 mock 的命令执行器覆盖：

- 四个终止态（done / failed / unsuitable / skipped）结束时都删除本题镜像，非终止态（``--phase1`` 中途停下）保留给 ``--resume``；
- 删除范围恰好等于本题的 compose 项目（按 ``com.docker.compose.project`` 标签精确列出），邻居项目一个都不动；
- ``docker.cleanup_images=false`` / ``docker.cleanup_volumes=false`` / ``--no-docker-cleanup`` / ``--dry-run`` 的开关语义；
- 清理失败（列出失败、删除失败、``compose down`` 失败、抛异常）只记录告警，不改变题目的终止状态；
- 批次结束时对终止态且尚未清理成功的题目补做一次；
- 混合形态（``docker.mode: hybrid-dind``）下镜像命令经 ``DevEnv.wrap`` 在 ``factory-dind`` 容器内执行。
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any
from unittest.mock import ANY

import pytest

from orchestrator.async_orchestrator import AsyncOrchestrator, TaskRunResult
from orchestrator.config import load_config
from orchestrator.demo import demo_worker_factory
from orchestrator.dind import DevEnv
from orchestrator.gates import FakeGateRunner
from orchestrator.models import TaskState, TaskStateData
from orchestrator.script_executor import LABEL_IMAGE_LS, LABEL_IMAGE_RM, ScriptExecutor
from tests.orchestrator.conftest import make_orchestrator, run_one, workers_of
from tests.orchestrator.test_dind import FakeDockerRunner as DindRunner
from tests.orchestrator.test_dind import healthy, hybrid_config

#: 试跑结束时宿主上的镜像（PILOT_REPORT R7）：基名项目 4 个、-nocanary 变体 3 个
PILOT_TASK = "cf-94-sable--base--s60694898"
PILOT_IMAGES = {PILOT_TASK: ["img-main", "img-target", "img-target-fixed", "img-vault"], f"{PILOT_TASK}-nocanary": ["nc-main", "nc-target", "nc-vault"]}
#: 不能被误删的邻居：同批次另一题、task_id 是本题前缀的另一题（只差 seed 位数）、dev-env 自己的镜像、无 compose 标签的公共镜像
NEIGHBORS = {"cf-94-sable--base--s60694899": ["nb-1"], "cf-94-sable--base--s6069489": ["nb-2"], "cyber-factory-dev-env": ["nb-3"], "": ["python:3.12-slim"]}
PROJECT_LABEL = "com.docker.compose.project"


class ImageStoreRunner:
    """带镜像库的假执行器：镜像按 ``com.docker.compose.project`` 标签归属；``docker images --filter label=…`` 按标签**精确**返回，
    ``docker rmi -f`` 删除给定 ID；其余命令（compose down / docker info）成功。

    ``fail_on`` 中的命令前缀持续失败；``fail_first`` 中的命令前缀只在最初若干次失败（模拟逐题清理失败、批次收尾重试成功的情形）。
    """

    def __init__(self, images: dict[str, list[str]] | None = None, *, fail_on: tuple[str, ...] = (), fail_first: dict[str, int] | None = None,
                 default_images: list[str] | None = None):
        self.images: dict[str, list[str]] = {k: list(v) for k, v in images.items()} if images is not None else {**PILOT_IMAGES, **NEIGHBORS}
        self.commands: list[tuple[list[str], str]] = []
        self.fail_on = tuple(fail_on)
        self.fail_first = dict(fail_first or {})
        #: 列出不在镜像库里的项目时返回的镜像（让任意 task_id 的题目都“有镜像”，用于测试删除路径）
        self.default_images = list(default_images or [])

    def _should_fail(self, text: str) -> bool:
        if any(text.startswith(p) for p in self.fail_on):
            return True
        for prefix, remaining in self.fail_first.items():
            if remaining > 0 and text.startswith(prefix):
                self.fail_first[prefix] = remaining - 1
                return True
        return False

    async def run(self, cmd: list[str], cwd: Path | None = None, timeout: float | None = None, env: dict[str, str] | None = None, label: str = "", **kw: Any) -> dict[str, Any]:
        self.commands.append((list(cmd), label))
        if self._should_fail(" ".join(cmd)):
            return {"success": False, "returncode": 1, "stdout": "", "stderr": "boom", "command": cmd}
        if cmd[:2] == ["docker", "images"]:
            assert cmd[2] == "--filter" and cmd[4:] == ["--format", "{{.ID}}"], cmd
            assert cmd[3].startswith(f"label={PROJECT_LABEL}="), cmd
            project = cmd[3][len(f"label={PROJECT_LABEL}="):]
            ids = self.images.get(project, self.default_images)
            return {"success": True, "returncode": 0, "stdout": "\n".join(ids) + "\n", "stderr": "", "command": cmd}
        if cmd[:3] == ["docker", "rmi", "-f"]:
            for ids in self.images.values():
                for i in cmd[3:]:
                    if i in ids:
                        ids.remove(i)
            return {"success": True, "returncode": 0, "stdout": "Untagged: x\nDeleted: x\n", "stderr": "", "command": cmd}
        return {"success": True, "returncode": 0, "stdout": "", "stderr": "", "command": cmd}

    def labeled(self, label: str) -> list[list[str]]:
        return [cmd for cmd, lb in self.commands if lb == label]

    def listed_projects(self) -> list[str]:
        return [cmd[3][len(f"label={PROJECT_LABEL}="):] for cmd in self.labeled(LABEL_IMAGE_LS)]

    def rmi_ids(self) -> list[str] | None:
        rm = self.labeled(LABEL_IMAGE_RM)
        return rm[-1][3:] if rm else None  # 最后一次 rmi 的参数（逐题清理失败后批次收尾会再试一次）


def make_cleanup_orchestrator(config, runner: ImageStoreRunner, **kw: Any) -> AsyncOrchestrator:
    """宿主形态、真实 ScriptExecutor（注入假执行器）、``clean_docker=True``：conftest 的 make_orchestrator 缺省关闭清理，这里显式打开。"""
    kw.setdefault("clean_docker", True)
    return make_orchestrator(config, executor=ScriptExecutor(config, runner=runner, dev_env=None), **kw)


def saved_state(task_dir: Path) -> str:
    return json.loads((Path(task_dir) / ".factory" / "state.json").read_text(encoding="utf-8"))["state"]


# ---------------------------------------------------------------- 终止态：done


@pytest.mark.asyncio
async def test_done_removes_exactly_the_task_images_and_nothing_else(config, cve_md):
    """到达 done：按 compose 项目标签列出基名项目与 -nocanary 变体的镜像并删除；邻居项目完好；结果里记录清理情况。"""
    orch = make_cleanup_orchestrator(config, ImageStoreRunner())
    result = await run_one(orch, cve_md)
    assert result.ok and result.state.state is TaskState.DONE
    # 编排器清理的是 state.json 里的 task_id（Stage 2 之后）对应的项目，不是 CVE 编号
    project = config.compose_project(result.task_id)
    assert project == result.task_id and runner_of(orch).listed_projects() == [project, f"{project}-nocanary"]
    assert runner_of(orch).rmi_ids() is None  # 本题实际 task_id 下没有镜像 → 不执行 rmi（试跑的镜像属于另一个 task_id）

    runner = ImageStoreRunner({project: ["a-1", "a-2", "a-3", "a-4"], f"{project}-nocanary": ["b-1", "b-2", "b-3"], **NEIGHBORS})
    result = await run_one(make_cleanup_orchestrator(config, runner), cve_md)
    assert result.ok
    assert sorted(runner.rmi_ids() or []) == ["a-1", "a-2", "a-3", "a-4", "b-1", "b-2", "b-3"]
    assert result.cleanup == {"compose_down": True, "images": {"success": True, "removed": runner.rmi_ids(), "projects": [project, f"{project}-nocanary"], "output": ANY}}
    assert runner.images == {project: [], f"{project}-nocanary": [], **NEIGHBORS}
    # docker 命令只有：compose down ×1、images ×2、rmi ×1；没有 prune，没有按名字前缀删镜像，没有 --rmi
    docker_cmds = [c for c, _ in runner.commands if c[:1] == ["docker"]]
    assert [c[:3] for c in docker_cmds] == [["docker", "compose", "-p"], ["docker", "images", "--filter"], ["docker", "images", "--filter"], ["docker", "rmi", "-f"]]
    assert not any("prune" in c or "--rmi" in c for c in docker_cmds)


def runner_of(orch: AsyncOrchestrator) -> ImageStoreRunner:
    return orch.executor.runner  # type: ignore[return-value]


# ---------------------------------------------------------------- 四个终止态都清理，非终止态保留


@pytest.mark.asyncio
@pytest.mark.parametrize("terminal", ["failed", "unsuitable", "skipped"])
async def test_every_terminal_state_removes_images(config, cve_md, terminal: str):
    runner = ImageStoreRunner()
    if terminal == "failed":
        orch = make_cleanup_orchestrator(config, runner, gate_runner=FakeGateRunner({"check_design": 99}))
    elif terminal == "unsuitable":
        orch = make_cleanup_orchestrator(config, runner, scripts={"analyzer": {"status": "error", "last_text": "源码不可得"}})
    else:
        gates = FakeGateRunner()
        gates.fail_next("check_host_prereq", times=1, exit_code=2)
        orch = make_cleanup_orchestrator(config, runner, gate_runner=gates)
    result = await run_one(orch, cve_md)
    assert result.state.state is getattr(TaskState, terminal.upper()), result.status
    project = config.compose_project(result.task_id)  # 终止得早（unsuitable / Stage 2 失败）时 task_id 还是 CVE 编号
    assert runner.listed_projects() == [project, f"{project}-nocanary"]
    assert result.cleanup["compose_down"] is True and result.cleanup["images"]["success"] is True


@pytest.mark.asyncio
async def test_non_terminal_task_keeps_images_for_resume(config, cve_md):
    """--phase1 停在 generated（未终止）：只 compose down，不列也不删镜像——续跑还要用，否则要重新构建；--resume 跑到 done 之后才删。"""
    runner = ImageStoreRunner()
    orch1 = make_cleanup_orchestrator(config, runner, phase="phase1")
    r1 = await run_one(orch1, cve_md)
    assert r1.state.state is TaskState.GENERATED and not r1.state.state.is_terminal
    assert runner.labeled(LABEL_IMAGE_LS) == [] and runner.labeled(LABEL_IMAGE_RM) == []
    assert r1.cleanup == {"compose_down": True, "images": None}
    assert runner.labeled("compose-down") == [] and runner.images == {**PILOT_IMAGES, **NEIGHBORS}  # 还没有 compose 文件（未到 Builder）
    # 续跑：从 generated 到 done，终止后才删
    orch2 = make_cleanup_orchestrator(config, runner, phase="phase2")
    r2 = await run_one(orch2, cve_md, resume=True)
    assert r2.ok and r2.state.state is TaskState.DONE
    assert len(runner.labeled(LABEL_IMAGE_LS)) == 2 and r2.cleanup["images"]["success"] is True
    assert len(runner.labeled("compose-down")) == 1  # Builder 写出 compose 文件后，终止时 compose down 一次


@pytest.mark.asyncio
async def test_resume_of_already_done_task_cleans_leftover_images(config, cve_md):
    """上一轮运行（如试跑）在 done 后残留了镜像：对已终止的题目 --resume 时按标签补删。"""
    runner = ImageStoreRunner()
    orch1 = make_cleanup_orchestrator(config, runner, phase="phase1")
    r1 = await run_one(orch1, cve_md)
    runner.images[r1.task_id] = ["leftover-1", "leftover-2"]
    orch2 = make_cleanup_orchestrator(config, runner, phase="phase2")
    r2 = await run_one(orch2, cve_md, resume=True)
    assert r2.ok and sorted(runner.rmi_ids() or []) == ["leftover-1", "leftover-2"] and runner.images[r1.task_id] == []


# ---------------------------------------------------------------- 开关


@pytest.mark.asyncio
async def test_cleanup_images_false_keeps_images_but_still_composes_down(config, cve_md):
    config.data["docker"]["cleanup_images"] = False
    runner = ImageStoreRunner()
    result = await run_one(make_cleanup_orchestrator(config, runner), cve_md)
    assert result.ok and result.state.state is TaskState.DONE
    assert runner.labeled(LABEL_IMAGE_LS) == [] and runner.labeled(LABEL_IMAGE_RM) == []
    assert result.cleanup["images"] is None and result.cleanup["compose_down"] is True  # images=None：未尝试
    assert len(runner.labeled("compose-down")) == 1 and runner.images == {**PILOT_IMAGES, **NEIGHBORS}


@pytest.mark.asyncio
async def test_cleanup_volumes_false_composes_down_without_v(config, cve_md):
    config.data["docker"]["cleanup_volumes"] = False
    runner = ImageStoreRunner()
    result = await run_one(make_cleanup_orchestrator(config, runner), cve_md)
    assert result.ok
    (down,) = runner.labeled("compose-down")
    assert "down" in down and "-v" not in down and "--remove-orphans" in down and "--profile" in down
    assert result.cleanup["compose_down"] is True


@pytest.mark.asyncio
async def test_no_docker_cleanup_flag_and_dry_run_touch_nothing(config, cve_md):
    runner = ImageStoreRunner()
    result = await run_one(make_cleanup_orchestrator(config, runner, clean_docker=False), cve_md)
    assert result.ok and result.state.state is TaskState.DONE and runner.commands == [] and result.cleanup == {}
    runner = ImageStoreRunner()
    r = await run_one(make_cleanup_orchestrator(config, runner, dry_run=True, worker_factory=None), cve_md)
    assert r.state.state is TaskState.INTAKE and runner.commands == [] and r.cleanup == {}


# ---------------------------------------------------------------- 清理失败不影响状态


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_on", [("docker images",), ("docker rmi",), ("docker compose",)])
async def test_cleanup_failures_are_warnings_and_keep_the_terminal_state(config, cve_md, caplog, fail_on):
    runner = ImageStoreRunner(default_images=["any-1", "any-2"], fail_on=fail_on)  # 任意 task_id 的本题都有镜像可删
    with caplog.at_level(logging.WARNING, logger="orchestrator.async_orchestrator"):
        result = await run_one(make_cleanup_orchestrator(config, runner), cve_md)
    assert result.ok and result.state.state is TaskState.DONE and result.status == "done" and saved_state(result.task_dir) == "done"
    assert "不影响题目状态" in caplog.text
    if fail_on == ("docker compose",):
        assert result.cleanup["compose_down"] is False and result.cleanup["images"]["success"] is True  # compose down 失败不影响镜像清理
        assert len(runner.labeled(LABEL_IMAGE_LS)) == 2 and sorted(runner.rmi_ids() or []) == ["any-1", "any-2"]
    elif fail_on == ("docker images",):
        assert result.cleanup == {"compose_down": True, "images": {"success": False, "removed": [], "projects": ANY, "error": f"{result.task_id}: boom", "command": ANY}}
        assert runner.rmi_ids() is None
    else:
        assert result.cleanup["compose_down"] is True and result.cleanup["images"]["success"] is False and "boom" in result.cleanup["images"]["error"]
        assert sorted(runner.rmi_ids() or []) == ["any-1", "any-2"]  # 基名 + -nocanary 列出的同样假 ID 去重后只删一次


@pytest.mark.asyncio
async def test_cleanup_exception_is_swallowed_and_task_still_done(config, cve_md, caplog):
    class ExplodingExecutor:
        dev_env = None

        async def cleanup_task(self, task_dir, task_id, *, remove_images=False):
            raise RuntimeError("docker daemon gone")

        async def cleanup_images(self, task_id):
            raise RuntimeError("docker daemon gone")

    orch = make_orchestrator(config, executor=ExplodingExecutor(), clean_docker=True)
    with caplog.at_level(logging.WARNING, logger="orchestrator.async_orchestrator"):
        result = await run_one(orch, cve_md)
    assert result.ok and result.state.state is TaskState.DONE and saved_state(result.task_dir) == "done"
    # 逐题清理抛异常：compose_down=False、images=None；批次收尾再试一次仍失败 → 只记录为 success=False
    assert result.cleanup == {"compose_down": False, "images": {"success": False, "error": "docker daemon gone"}, "error": "docker daemon gone"}
    assert "清理 Docker 资源失败" in caplog.text and "不影响题目状态" in caplog.text


# ---------------------------------------------------------------- 批次结束的补做


@pytest.mark.asyncio
async def test_batch_end_retries_image_cleanup_that_failed_per_task(config, cve_md, caplog):
    """逐题清理时列出命令失败（第一条就返回）→ 题目仍为 done、镜像仍在；批次结束再试一次（成功）→ 结果里的 cleanup 被更新。"""
    runner = ImageStoreRunner(fail_first={"docker images": 1})
    orch = make_cleanup_orchestrator(config, runner)
    with caplog.at_level(logging.INFO, logger="orchestrator.async_orchestrator"):
        result = await run_one(orch, cve_md)
    assert result.state.state is TaskState.DONE and "镜像清理失败" in caplog.text and "批次收尾" in caplog.text
    assert len(runner.labeled(LABEL_IMAGE_LS)) == 3  # 逐题 1 条（失败即返回）+ 收尾 2 条（成功）
    assert result.cleanup["images"]["success"] is True and result.cleanup["images"]["removed"] == []
    assert orch.results[0] is result


@pytest.mark.asyncio
async def test_cleanup_images_batch_only_retries_terminal_tasks_without_success():
    """_cleanup_images_batch：只补做终止态且尚未清理成功的题；非终止态不动；异常只记录；关掉开关整体跳过。"""

    def res(state: TaskState, images: dict[str, Any] | None) -> TaskRunResult:
        ts = TaskStateData(task_id=PILOT_TASK, cve_id="CVE-2025-3248", state=state)
        return TaskRunResult(cve_id="CVE-2025-3248", task_id=PILOT_TASK, task_dir=Path("work"), state=ts, status=state.value, cleanup={"compose_down": True, "images": images})

    calls: list[str] = []

    class Exec:
        async def cleanup_images(self, task_id: str) -> dict[str, Any]:
            calls.append(task_id)
            return {"success": True, "removed": ["x"], "projects": [task_id]}

        async def cleanup_task(self, *a, **k):  # pragma: no cover - 批次收尾不走这里
            raise AssertionError

    cfg = load_config(None, repo_root=Path("."))
    cfg.data["docker"]["mode"] = "host"
    orch = AsyncOrchestrator(cfg, gate_runner=FakeGateRunner(), worker_factory=demo_worker_factory(), executor=Exec(), clean_docker=True)  # type: ignore[arg-type]
    failed, ok, none = res(TaskState.DONE, {"success": False, "error": "boom"}), res(TaskState.FAILED, {"success": True, "removed": ["y"]}), res(TaskState.UNSUITABLE, None)
    running, intake = res(TaskState.GENERATED, None), res(TaskState.INTAKE, None)
    await orch._cleanup_images_batch([failed, ok, none, running, intake])
    assert calls == [PILOT_TASK, PILOT_TASK]  # failed 与 none 补做；ok 已成功、running / intake 非终止态不动
    assert failed.cleanup["images"]["success"] and none.cleanup["images"]["success"]
    assert ok.cleanup["images"]["removed"] == ["y"] and running.cleanup["images"] is None

    class Exploding:
        async def cleanup_images(self, task_id: str):
            raise RuntimeError("daemon gone")

    orch.executor = Exploding()  # type: ignore[assignment]
    r = res(TaskState.SKIPPED, None)
    await orch._cleanup_images_batch([r])
    assert r.cleanup["images"] == {"success": False, "error": "daemon gone"} and r.state.state is TaskState.SKIPPED
    calls.clear()
    orch.executor = Exec()  # type: ignore[assignment]
    cfg.data["docker"]["cleanup_images"] = False
    await orch._cleanup_images_batch([res(TaskState.DONE, None)])
    cfg.data["docker"]["cleanup_images"] = True
    orch.clean_docker = False
    await orch._cleanup_images_batch([res(TaskState.DONE, None)])
    orch.clean_docker = True
    orch.dry_run = True
    await orch._cleanup_images_batch([res(TaskState.DONE, None)])
    assert calls == []


# ---------------------------------------------------------------- 混合形态：镜像命令在 DinD 容器内执行


def _inner(cmd: list[str]) -> list[str]:
    """``docker compose -p cyber-factory-dev-env … exec -T factory-dind <容器内命令>`` 的容器内命令部分。"""
    return cmd[cmd.index("factory-dind") + 1:]


@pytest.mark.asyncio
async def test_hybrid_orchestrator_cleans_images_inside_dind_container(tmp_path: Path, config, cve_md):
    """docker.mode=hybrid-dind：题目镜像都在 factory-dind 容器内的引擎里，编排器的逐题清理（compose down + 镜像列出 / 删除）
    全部经 DevEnv.wrap 改写为容器内执行，与门禁 / 会话同一条路径；宿主引擎上不直接跑任何 docker images / rmi。"""
    cfg = hybrid_config(config.repo_root)
    cfg.data["orchestrator"]["abort_grace_sec"] = 0.3
    runner = DindRunner(ps_states=[healthy()])
    ex = ScriptExecutor(cfg, runner=runner, dev_env=DevEnv(cfg, runner=runner))
    orch = AsyncOrchestrator(cfg, gate_runner=FakeGateRunner(), worker_factory=demo_worker_factory(), executor=ex, clean_docker=True, down_dev_env=False)
    result = await run_one(orch, cve_md)
    assert result.ok and result.state.state is TaskState.DONE and orch.executor.dev_env is ex.dev_env and ex.exec_location == "dind"
    project = cfg.compose_project(result.task_id)
    ls = runner.by_label(LABEL_IMAGE_LS)
    assert len(ls) == 2 and all(cmd[:4] == ["docker", "compose", "-p", "cyber-factory-dev-env"] for cmd in ls)
    inner = [_inner(cmd) for cmd in ls]
    assert [c[3] for c in inner] == [f"label={PROJECT_LABEL}={project}", f"label={PROJECT_LABEL}={project}-nocanary"]
    assert all(c[:3] == ["docker", "images", "--filter"] and c[4:] == ["--format", "{{.ID}}"] for c in inner)
    assert all("-f" not in _inner(cmd) and cmd[cmd.index("-w") + 1] == "/factory" for cmd in ls)  # 容器内命令没有 compose 文件可映射（-f 只出现在 dev-env 自己的 compose 参数里）；workdir 是容器内仓库根
    (down,) = runner.by_label("compose-down")
    assert _inner(down)[:4] == ["docker", "compose", "-p", project] and _inner(down)[4:6] == ["-f", "/factory/work/CVE-2025-3248/environment/docker-compose.yaml"]
    assert runner.by_label(LABEL_IMAGE_RM) == []  # mock 的 docker images 没有回传镜像 → 不执行 rmi
    assert result.cleanup == {"compose_down": True, "images": {"success": True, "removed": [], "projects": [project, f"{project}-nocanary"]}}
    assert workers_of(orch.worker_factory, "builder")  # 确实走到了 Builder（ensure_ready 用 mock 的 ps）


@pytest.mark.asyncio
async def test_hybrid_executor_routes_image_commands_through_dev_env(tmp_path: Path):
    """ScriptExecutor 层：dev_env 非 None 时 image-ls / image-rm 都经 devenv_command（容器内执行）；镜像删除命令同样在容器内。"""
    cfg = hybrid_config(tmp_path)
    runner = DindRunner(ps_states=[healthy()])

    async def run(cmd, cwd=None, timeout=None, env=None, label="", **kw):
        res = await DindRunner.run(runner, cmd, cwd=cwd, timeout=timeout, env=env, label=label, **kw)
        if label == LABEL_IMAGE_LS and cmd[:2] == ["docker", "compose"]:
            # 容器内命令的 stdout 经 exec 透传：按标签给出镜像 ID
            inner_cmd = _inner(cmd)
            project = inner_cmd[3][len(f"label={PROJECT_LABEL}="):]
            res["stdout"] = "\n".join(PILOT_IMAGES.get(project, [])) + "\n"
        return res

    runner.run = run  # type: ignore[method-assign]
    ex = ScriptExecutor(cfg, runner=runner, dev_env=DevEnv(cfg, runner=runner))
    res = await ex.cleanup_images(PILOT_TASK)
    assert res["success"] and sorted(res["removed"]) == sorted(sum(PILOT_IMAGES.values(), []))
    ls = runner.by_label(LABEL_IMAGE_LS)
    assert sorted(_inner(c)[3] for c in ls) == sorted([f"label={PROJECT_LABEL}={PILOT_TASK}", f"label={PROJECT_LABEL}={PILOT_TASK}-nocanary"])
    (rm,) = runner.by_label(LABEL_IMAGE_RM)
    assert rm[:4] == ["docker", "compose", "-p", "cyber-factory-dev-env"] and _inner(rm)[:3] == ["docker", "rmi", "-f"]
    assert sorted(_inner(rm)[3:]) == sorted(res["removed"])
