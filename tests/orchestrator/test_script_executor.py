"""ScriptExecutor（编排器侧）：compose 命令行委托 gates、清理命令带 --profile "*" 与 -v、项目名与门禁同源。

compose 的启动 / profile 推导 / oracle 与 noop 原语归 gates 包所有（见 tests/gates/test_common.py 与 test_dynamic_gates.py）；
这里只验证编排器的清理路径确实复用了那套实现。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from gates.common import docker_project_name, teardown_command
from orchestrator.config import load_config
from orchestrator.script_executor import ScriptExecutor


class FakeRunner:
    """记录命令；``fail_on`` 中的命令前缀返回非零退出码。"""

    def __init__(self, fail_on: tuple[str, ...] = ()):
        self.commands: list[list[str]] = []
        self.fail_on = fail_on

    async def run(self, cmd: list[str], cwd: Path | None = None, timeout: float | None = None, env: dict[str, str] | None = None, label: str = "") -> dict[str, Any]:
        self.commands.append(cmd)
        ok = not any(" ".join(cmd).startswith(prefix) for prefix in self.fail_on)
        return {"success": ok, "returncode": 0 if ok else 1, "stdout": "", "stderr": "" if ok else "boom", "command": cmd}

def host_config(root: Path):
    """宿主形态的配置（docker.mode=host）：本文件验证宿主侧的清理命令；混合形态的清理见 test_dind.py。"""
    cfg = load_config(None, repo_root=root)
    cfg.data["docker"]["mode"] = "host"
    return cfg


class FakeDockerRunner(FakeRunner):
    """带镜像库的假执行器：镜像按 ``com.docker.compose.project`` 标签归属， ``docker images --filter label=…`` 按标签
    **精确**返回， ``docker rmi`` 删除给定 ID；其余命令（compose down）总是成功。``fail_on`` 中的命令前缀返回非零退出码。"""

    def __init__(self, images_by_project: dict[str, list[str]] | None = None, fail_on: tuple[str, ...] = ()):
        super().__init__(fail_on=fail_on)
        self.images: dict[str, list[str]] = {k: list(v) for k, v in (images_by_project or {}).items()}
        self.rmi_ids: list[str] | None = None

    async def run(self, cmd: list[str], cwd: Path | None = None, timeout: float | None = None, env: dict[str, str] | None = None, label: str = "") -> dict[str, Any]:
        self.commands.append(cmd)
        if any(" ".join(cmd).startswith(prefix) for prefix in self.fail_on):
            return {"success": False, "returncode": 1, "stdout": "", "stderr": "boom", "command": cmd}
        if cmd[:2] == ["docker", "images"]:
            # cmd[3] 形如 label=com.docker.compose.project=<项目名>：按标签键精确匹配，不做前缀 / 子串匹配
            key, _, project = cmd[3].partition("=")
            assert key == "label" and cmd[4] == "--format" and cmd[5:] == ["{{.ID}}"]
            label, _, value = project.partition("=")
            assert label == "com.docker.compose.project"
            return {"success": True, "returncode": 0, "stdout": "\n".join(self.images.get(value, [])) + "\n", "stderr": "", "command": cmd}
        if cmd[:3] == ["docker", "rmi", "-f"]:
            self.rmi_ids = cmd[3:]
            for ids in self.images.values():
                for i in self.rmi_ids:
                    if i in ids:
                        ids.remove(i)
            return {"success": True, "returncode": 0, "stdout": "Untagged: x\nDeleted: x\n", "stderr": "", "command": cmd}
        return {"success": True, "returncode": 0, "stdout": "", "stderr": "", "command": cmd}

    def docker_commands(self, *head: str) -> list[list[str]]:
        return [c for c in self.commands if c[: len(head)] == list(head)]


def _task(tmp_path: Path, name: str = "cf-1--base--s1") -> Path:
    task = tmp_path / name
    (task / "environment").mkdir(parents=True)
    (task / "environment" / "docker-compose.yaml").write_text("services: {}\n", encoding="utf-8")
    return task


def test_project_name_is_shared_with_gates_and_sanitized(tmp_path: Path):
    cfg = host_config(tmp_path)
    ex = ScriptExecutor(cfg, runner=FakeRunner())
    assert ex.project_name("cf-1--base--s1") == "cf-1--base--s1" == docker_project_name("cf-", "cf-1--base--s1")
    # Stage 2 之前 task_id 为 CVE 编号（含大写）：compose 项目名必须只含 [a-z0-9_-]，与门禁的 TaskContext.project 一致
    assert ex.project_name("CVE-2025-3248") == "cf-cve-2025-3248"
    assert cfg.compose_project("CVE-2025-3248") == ex.project_name("CVE-2025-3248")
    cfg.data["docker"]["compose_project_prefix"] = "cft-"
    assert ex.project_name("cf-1--base--s1") == "cft-cf-1--base--s1"


def test_compose_file_lookup_is_delegated_to_gates(tmp_path: Path):
    task = _task(tmp_path)
    assert ScriptExecutor.compose_file(task) == task / "environment" / "docker-compose.yaml"
    assert ScriptExecutor.compose_file(tmp_path / "nope") is None
    # 旧题包：顶层 docker-compose.yml
    legacy = tmp_path / "legacy"
    legacy.mkdir()
    (legacy / "docker-compose.yml").write_text("services: {}\n", encoding="utf-8")
    assert ScriptExecutor.compose_file(legacy) == legacy / "docker-compose.yml"


@pytest.mark.asyncio
async def test_compose_down_uses_all_profiles_and_volumes(tmp_path: Path):
    """清理必须是 ``--profile "*" down --remove-orphans -v``（共享约定 7 / docs/GATES.md §5），命令行与门禁同源。"""
    cfg = host_config(tmp_path)
    runner = FakeRunner()
    ex = ScriptExecutor(cfg, runner=runner)
    task = _task(tmp_path)
    result = await ex.compose_down(task, "cf-1--base--s1")
    assert result["success"]
    (cmd,) = runner.commands
    assert cmd == teardown_command("cf-1--base--s1", task / "environment" / "docker-compose.yaml")
    assert cmd[:5] == ["docker", "compose", "-p", "cf-1--base--s1", "-f"]
    assert cmd[5].endswith("docker-compose.yaml")
    assert cmd[6:8] == ["--profile", "*"]  # 全部 profile：fixed 变体的容器才会被移除
    assert cmd[8:] == ["down", "--remove-orphans", "-v", "--timeout", "5"]
    # 可选：同时删除本地镜像 / 保留卷
    await ex.compose_down(task, "cf-1--base--s1", remove_images=True, remove_volumes=False)
    assert runner.commands[-1][8:] == ["down", "--remove-orphans", "--timeout", "5", "--rmi", "local"]


@pytest.mark.asyncio
async def test_cleanup_task_reports_failure_and_tolerates_missing_compose(tmp_path: Path):
    cfg = host_config(tmp_path)
    task = _task(tmp_path)
    failing = ScriptExecutor(cfg, runner=FakeRunner(fail_on=("docker compose",)))
    result = await failing.cleanup_task(task, "cf-1--base--s1")
    assert result["success"] is False and result["command"][2:4] == ["-p", "cf-1--base--s1"]
    ok = await ScriptExecutor(cfg, runner=FakeRunner()).cleanup_task(tmp_path / "no-compose", "x")
    assert ok["success"] and ok["details"].get("message") == "no compose file"


@pytest.mark.asyncio
async def test_run_command_injects_proxy_env_and_decodes_utf8(tmp_path: Path, caplog):
    cfg = host_config(tmp_path)
    cfg.data["docker"]["proxy"] = "http://127.0.0.1:7890"

    class _R:
        env: dict[str, str] | None = None

        async def run(self, cmd, cwd=None, timeout=None, env=None, label=""):
            _R.env = env
            return {"success": True, "stdout": "中文输出"}

    ex = ScriptExecutor(cfg, runner=_R())
    out = await ex.run_command(["echo", "hi"])
    assert out["stdout"] == "中文输出" and _R.env["HTTPS_PROXY"] == "http://127.0.0.1:7890"
    cfg.data["docker"]["proxy"] = "..."
    await ScriptExecutor(cfg, runner=_R()).run_command(["echo", "hi"])
    assert _R.env.get("HTTPS_PROXY") != "http://127.0.0.1:7890"  # "..." 占位符视为未配置


# ---------------------------------------------------------------- 镜像清理（compose 项目标签）

TASK = "cf-94-sable--base--s60694898"
PROJECTS = [TASK, f"{TASK}-nocanary", f"{TASK}-r2", f"{TASK}-r3", f"{TASK}-r4"]


def _image_store() -> dict[str, list[str]]:
    """试跑结束时宿主上的镜像：本题基名项目 4 个、-nocanary 变体 2 个，以及一批**不能被误删**的邻居——
    同批次另一题、task_id 是本题前缀的另一题（只差 seed 位数）、dev-env 自己的镜像、公共基础镜像（无 compose 标签）。"""
    return {
        PROJECTS[0]: ["aaa1", "aaa2", "aaa3", "aaa4"],
        PROJECTS[1]: ["bbb1", "bbb2"],
        "cf-94-sable--base--s60694899": ["ccc1"],
        "cf-94-sable--base--s6069489": ["ddd1"],  # 本题 task_id 去掉末位：按名字前缀匹配会误伤，按标签精确匹配不会
        "cyber-factory-dev-env": ["eee1"],
        "": ["fff1"],  # python:3.12-slim 等公共镜像：没有 compose 项目标签
    }


@pytest.mark.asyncio
async def test_cleanup_images_scope_is_exactly_the_task_compose_projects(tmp_path: Path):
    """删除范围 = 本题全部 compose 项目的镜像（基名 + -nocanary / -<rung> 变体），按标签逐个精确列出；邻居项目完好。"""
    cfg = host_config(tmp_path)
    cfg.data["orchestrator"]["rungs"] = ["base", "l6", "r2", "r3", "r4"]  # base 不是变体；l6 视为 r4
    runner = FakeDockerRunner(_image_store())
    ex = ScriptExecutor(cfg, runner=runner)
    assert ex.task_projects(TASK) == PROJECTS
    assert all(p == docker_project_name("cf-", TASK + s) for p, s in zip(PROJECTS, ["", "-nocanary", "-r2", "-r3", "-r4"], strict=True))
    # 缺省只交付 base：只有基名项目与 -nocanary 变体
    assert ScriptExecutor(host_config(tmp_path), runner=runner).task_projects(TASK) == PROJECTS[:2]
    res = await ex.cleanup_images(TASK)
    assert res["success"] and sorted(res["removed"]) == ["aaa1", "aaa2", "aaa3", "aaa4", "bbb1", "bbb2"]
    assert res["projects"] == PROJECTS
    # 列出命令：每个项目一条，按 label=com.docker.compose.project=<项目名> 精确过滤，不按名字前缀
    listed = runner.docker_commands("docker", "images")
    assert [c[3] for c in listed] == [f"label=com.docker.compose.project={p}" for p in PROJECTS]
    assert all(c[2] == "--filter" and c[4:] == ["--format", "{{.ID}}"] for c in listed)
    # 删除命令：恰好一条，参数就是列出的 ID（去重），没有别的 docker 命令
    (rmi,) = runner.docker_commands("docker", "rmi")
    assert rmi[:3] == ["docker", "rmi", "-f"] and sorted(rmi[3:]) == sorted(res["removed"])
    assert [c[:2] for c in runner.commands if c[0] == "docker"] == [["docker", "images"]] * 5 + [["docker", "rmi"]]
    # 邻居项目的镜像一个都没动
    assert runner.images == {"cf-94-sable--base--s60694899": ["ccc1"], "cf-94-sable--base--s6069489": ["ddd1"],
                             "cyber-factory-dev-env": ["eee1"], "": ["fff1"], PROJECTS[0]: [], PROJECTS[1]: []}


@pytest.mark.asyncio
async def test_cleanup_images_without_images_runs_no_rmi(tmp_path: Path):
    cfg = host_config(tmp_path)
    cfg.data["orchestrator"]["rungs"] = ["base", "r2", "r3", "r4"]
    runner = FakeDockerRunner({"cyber-factory-dev-env": ["eee1"]})
    res = await ScriptExecutor(cfg, runner=runner).cleanup_images(TASK)
    assert res["success"] and res["removed"] == [] and runner.rmi_ids is None
    assert len(runner.docker_commands("docker", "images")) == 5 and runner.docker_commands("docker", "rmi") == []


@pytest.mark.asyncio
async def test_cleanup_task_removes_images_only_when_asked_and_config_allows(tmp_path: Path):
    task = _task(tmp_path, TASK)
    # remove_images=False（题目未终止：续跑还要用）→ 只 compose down
    runner = FakeDockerRunner(_image_store())
    res = await ScriptExecutor(host_config(tmp_path), runner=runner).cleanup_task(task, TASK)
    assert res["success"] and "images" not in res and runner.docker_commands("docker", "images") == []
    # docker.cleanup_images=false → 即使终止态也不删镜像
    cfg = host_config(tmp_path)
    cfg.data["docker"]["cleanup_images"] = False
    runner = FakeDockerRunner(_image_store())
    res = await ScriptExecutor(cfg, runner=runner).cleanup_task(task, TASK, remove_images=True)
    assert res["success"] and "images" not in res and runner.docker_commands("docker", "images") == [] and runner.rmi_ids is None
    assert [c[:2] for c in runner.commands] == [["docker", "compose"]]
    # 缺省 true（配置未写）
    assert load_config(None, repo_root=tmp_path).cleanup_images is True and load_config(None, repo_root=tmp_path).cleanup_volumes is True


@pytest.mark.asyncio
async def test_cleanup_volumes_false_keeps_named_volumes(tmp_path: Path):
    cfg = host_config(tmp_path)
    cfg.data["docker"]["cleanup_volumes"] = False
    task = _task(tmp_path, TASK)
    runner = FakeDockerRunner(_image_store())
    res = await ScriptExecutor(cfg, runner=runner).cleanup_task(task, TASK, remove_images=True)
    assert res["success"] and res["images"]["success"]
    (down,) = [c for c in runner.commands if c[:2] == ["docker", "compose"]]
    assert down[6:8] == ["--profile", "*"] and down[8:] == ["down", "--remove-orphans", "--timeout", "5"]  # 没有 -v
    # 缺省：带 -v
    runner = FakeDockerRunner(_image_store())
    await ScriptExecutor(host_config(tmp_path), runner=runner).compose_down(task, TASK)
    assert "-v" in [c for c in runner.commands if c[:2] == ["docker", "compose"]][0]


@pytest.mark.asyncio
async def test_cleanup_image_failures_are_reported_not_raised(tmp_path: Path):
    """列出失败 / 删除失败都只反映在结果里（success=False + error），不抛异常；调用方据此记告警。"""
    task = _task(tmp_path, TASK)
    runner = FakeDockerRunner(_image_store(), fail_on=("docker images --filter label=com.docker.compose.project=" + PROJECTS[1],))
    res = await ScriptExecutor(host_config(tmp_path), runner=runner).cleanup_task(task, TASK, remove_images=True)
    assert res["success"] and res["images"]["success"] is False and "boom" in res["images"]["error"]
    assert res["images"]["removed"] == [] and runner.rmi_ids is None  # 列不全就不删
    runner = FakeDockerRunner(_image_store(), fail_on=("docker rmi",))
    res = await ScriptExecutor(host_config(tmp_path), runner=runner).cleanup_images(TASK)
    assert res["success"] is False and "boom" in res["error"] and res["command"][:3] == ["docker", "rmi", "-f"]
    # compose down 失败同样只报告
    runner = FakeDockerRunner(_image_store(), fail_on=("docker compose",))
    res = await ScriptExecutor(host_config(tmp_path), runner=runner).cleanup_task(task, TASK, remove_images=True)
    assert res["success"] is False and res["images"]["success"]
