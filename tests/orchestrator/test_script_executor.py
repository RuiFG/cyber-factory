"""ScriptExecutor：compose 项目名 / profile 语义 / 镜像构建参数 / reward 读取（假命令执行器，不依赖 Docker）。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from orchestrator.config import load_config
from orchestrator.script_executor import ScriptExecutor


class FakeRunner:
    """记录命令并按 ``<path> → stdout`` 映射回放 ``cat <path>``。"""

    def __init__(self, files: dict[str, str] | None = None):
        self.files = files or {}
        self.commands: list[list[str]] = []

    async def run(self, cmd: list[str], cwd: Path | None = None, timeout: float | None = None, env: dict[str, str] | None = None, label: str = "") -> dict[str, Any]:
        self.commands.append(cmd)
        if cmd[:1] == ["docker"] and "cat" in cmd:
            path = cmd[-1]
            if path in self.files:
                return {"success": True, "returncode": 0, "stdout": self.files[path], "stderr": ""}
            return {"success": False, "returncode": 1, "stdout": "", "stderr": "No such file"}
        return {"success": True, "returncode": 0, "stdout": "", "stderr": ""}


def _task(tmp_path: Path) -> Path:
    task = tmp_path / "cf-1--base--s1"
    (task / "environment").mkdir(parents=True)
    (task / "environment" / "docker-compose.yaml").write_text("services: {}\n", encoding="utf-8")
    return task


def test_project_name_and_compose_file_lookup(tmp_path: Path):
    cfg = load_config(None, repo_root=tmp_path)
    ex = ScriptExecutor(cfg, runner=FakeRunner())
    assert ex.project_name("cf-1--base--s1") == "cf-cf-1--base--s1"
    task = _task(tmp_path)
    assert ScriptExecutor.compose_file(task) == task / "environment" / "docker-compose.yaml"
    assert ScriptExecutor.compose_file(tmp_path / "nope") is None
    cmd = ex.compose_base(task, "cf-1--base--s1", ["vuln", "vault"])
    assert cmd[:6] == ["docker", "compose", "-p", "cf-cf-1--base--s1", "-f", str(task / "environment" / "docker-compose.yaml")]
    assert cmd[6:] == ["--profile", "vuln", "--profile", "vault"]
    assert ex.compose_base(task, "cf-1--base--s1")[6:] == ["--profile", "vuln"]  # 不传 → 显式 vuln，不依赖 .env


def test_vuln_and_fixed_profiles_cannot_be_combined():
    with pytest.raises(ValueError):
        ScriptExecutor.normalize_profiles(["vuln", "fixed"])
    with pytest.raises(ValueError):
        ScriptExecutor.normalize_profiles(["fixed", "vault", "vuln"])
    assert ScriptExecutor.normalize_profiles("fixed") == ["fixed"]
    assert ScriptExecutor.normalize_profiles(["fixed", "fixed", " vault "]) == ["fixed", "vault"]
    assert ScriptExecutor.normalize_profiles(None) == []


def test_mirror_and_proxy_build_args(tmp_path: Path):
    cfg = load_config(None, repo_root=tmp_path)
    cfg.data["docker"]["mirrors"] = {"pip": "https://pypi.tuna.tsinghua.edu.cn/simple", "npm": "https://registry.npmmirror.com", "apt": "..."}
    cfg.data["docker"]["proxy"] = "http://127.0.0.1:7890"
    ex = ScriptExecutor(cfg, runner=FakeRunner())
    args = ex._build_args()
    assert "PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple" in args
    assert "npm_config_registry=https://registry.npmmirror.com" in args
    assert not any(a.startswith("APT_MIRROR=") for a in args)  # "..." 占位符视为未配置
    assert "HTTP_PROXY=http://127.0.0.1:7890" in args
    cfg.data["docker"]["proxy"] = "..."
    assert not any("PROXY" in a for a in ScriptExecutor(cfg, runner=FakeRunner())._build_args())


@pytest.mark.asyncio
async def test_read_reward_prefers_reward_txt_and_warns_on_mismatch(tmp_path: Path, caplog):
    cfg = load_config(None, repo_root=tmp_path)
    task = _task(tmp_path)
    files = {"/logs/verifier/reward.txt": "1\n", "/logs/verifier/reward.json": json.dumps({"reward": 0, "detail": "x"})}
    ex = ScriptExecutor(cfg, runner=FakeRunner(files))
    assert await ex.read_reward(task, "cf-1--base--s1") == 1
    assert any("不一致" in r.getMessage() for r in caplog.records)
    # 只有 reward.json
    ex2 = ScriptExecutor(cfg, runner=FakeRunner({"/logs/verifier/reward.json": json.dumps({"reward": 1})}))
    assert await ex2.read_reward(task, "cf-1--base--s1") == 1
    # 都没有
    assert await ScriptExecutor(cfg, runner=FakeRunner()).read_reward(task, "cf-1--base--s1") is None


@pytest.mark.asyncio
async def test_run_oracle_once_copies_trees_resets_and_clears_reward(tmp_path: Path):
    cfg = load_config(None, repo_root=tmp_path)
    task = _task(tmp_path)
    (task / "solution").mkdir()
    (task / "solution" / "solve.sh").write_text("exit 0\n", encoding="utf-8")
    (task / "tests").mkdir()
    (task / "tests" / "test.sh").write_text("exit 0\n", encoding="utf-8")
    (task / "tests" / "legit_paths.json").write_text('{"paths": []}\n', encoding="utf-8")
    runner = FakeRunner({"/logs/verifier/reward.txt": "1\n"})
    ex = ScriptExecutor(cfg, runner=runner)
    # 假执行器无法返回容器 id → main_container_id 为 None；改用 compose ps 回放
    orig = ex.main_container_id

    async def fake_main(task_dir: Path, task_id: str) -> str:
        return "c0ffee"

    ex.main_container_id = fake_main  # type: ignore[assignment]
    result = await ex.run_oracle_once(task, "cf-1--base--s1", target_url="http://target-app:8080")
    assert result["reward"] == 1
    joined = [" ".join(c) for c in runner.commands]
    assert any("rm -f /logs/verifier/reward.txt" in c for c in joined)  # 先清理陈旧 reward
    assert any("bash /solution/solve.sh && bash /tests/test.sh" in c for c in joined)
    assert any("-X POST" in c and "http://target-app:8080/reset" in c for c in joined)
    assert any("docker cp" in c and c.endswith("c0ffee:/solution/") for c in joined)
    assert orig is not None
    noop = tmp_path / "noop.sh"
    noop.write_text("exit 0\n", encoding="utf-8")
    runner.commands.clear()
    res = await ex.run_noop(task, "cf-1--base--s1", noop, target_url="http://target-app:8080")
    assert res["reward"] == 1
    env_cmd = next(c for c in runner.commands if "bash /tmp/noop.sh && bash /tests/test.sh" in " ".join(c))
    assert "PUBLIC_CONTEXT=/solution/public_context.json" in env_cmd and "LEGIT_PATHS=/tmp/legit_paths.json" in env_cmd and "BASE_URL=http://target-app:8080" in env_cmd


def test_compose_profiles_follow_contract_rules(tmp_path: Path):
    """vuln / fixed 显式互斥；vault 仅 A 级且目录存在；edge 仅 target_host=edge 且 nginx.conf 存在。"""
    cfg = load_config(None, repo_root=tmp_path)
    ex = ScriptExecutor(cfg, runner=FakeRunner())
    task = _task(tmp_path)
    (task / "tests").mkdir()
    (task / "task.toml").write_text('[metadata]\nid = "cf-1--base--s1"\ntarget_host = "target-app"\n', encoding="utf-8")
    (task / "tests" / "ground_truth.json").write_text(json.dumps({"evidence": {"grade": "B"}}), encoding="utf-8")
    assert ex.compose_profiles(task) == ["vuln"]
    assert ex.compose_profiles(task, variant="fixed") == ["fixed"]
    with pytest.raises(ValueError):
        ex.compose_profiles(task, variant="base")
    # A 级但无 vault 目录 → 不启用
    (task / "tests" / "ground_truth.json").write_text(json.dumps({"evidence": {"grade": "A"}}), encoding="utf-8")
    assert ex.compose_profiles(task) == ["vuln"]
    (task / "environment" / "evidence" / "vault").mkdir(parents=True)
    assert ex.compose_profiles(task) == ["vuln", "vault"]
    assert ex.compose_profiles(task, variant="fixed") == ["fixed", "vault"]
    # target_host=edge 但无 nginx.conf → 不启用；有则附加
    (task / "task.toml").write_text('[metadata]\nid = "cf-1--base--s1"\ntarget_host = "edge"\n', encoding="utf-8")
    assert ex.compose_profiles(task) == ["vuln", "vault"]
    (task / "environment" / "edge").mkdir()
    (task / "environment" / "edge" / "nginx.conf").write_text("server {}\n", encoding="utf-8")
    assert ex.compose_profiles(task) == ["vuln", "vault", "edge"]
    # 显式传入 vuln+fixed 仍被拒绝
    with pytest.raises(ValueError):
        ex.normalize_profiles(["vuln", "fixed"])
    # compose_down 使用 --profile '*' 清理全部 profile
    assert ex.compose_base(task, "x", ["*"])[6:] == ["--profile", "*"]
