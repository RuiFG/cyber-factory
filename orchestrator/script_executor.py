"""Docker 脚本执行器（改造自上游 ``reference/cve-factory/orchestrator/script_executor.py``，MIT）。

所有 Docker 调用集中于此。与上游的差异：

- compose 项目名固定为 ``docker.compose_project_prefix + task_id``（§9.3 要求 agent 的
  ``docker compose`` 必须带 ``-p <task_id>``，编排器侧保持一致，便于隔离与清理）；
- compose 文件默认取 ``<task_dir>/environment/docker-compose.yaml``（Harbor v1.4 布局），
  不存在时回退到 ``<task_dir>/docker-compose.yaml``；
- 判分契约改为 Harbor 的 ``test.sh → /logs/verifier/reward.txt``（上游为 pytest 输出解析；
  ``reward.json`` 的数值键应与之一致，读取时以 ``reward.txt`` 为准，见 ``docs/HARBOR_CONTRACT.md``）；
- profile 语义按 contracts：``vuln``（默认，来自 ``environment/.env`` 的 ``COMPOSE_PROFILES``）与 ``fixed``
  （独立服务 ``target-app-fixed``，``docker compose --profile fixed up`` 会**替换**而非合并 ``.env`` 的 profile），
  二者不得同时启用；
- 去掉上游 ``test_result_parser`` / terminal-bench 相关方法；新增 ``reset``、``health``、
  ``run_oracle_once``、``run_noop``、``oracle_determinism`` 等门禁可复用的原语；
- 代理 / 镜像配置取自 §12 ``docker.proxy`` / ``docker.mirrors``。

注意：门禁脚本（``gates/``）有自己的 compose 控制（``gates/common.py``）；本模块主要服务于
编排器的清理与 Stage 5 原语复用，两边使用**相同的项目名规则**。
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shlex
from pathlib import Path
from typing import Any, Protocol

from .config import Config
from .packager import read_task_toml

logger = logging.getLogger(__name__)

REWARD_CANDIDATES: tuple[str, ...] = (
    "/logs/verifier/reward.txt",
    "/logs/verifier/reward.json",
    "/reward.txt",
    "/logs/reward.txt",
)


class ScriptExecutor:
    """在 compose 项目内执行命令、读取 reward、触发 reset。"""

    def __init__(self, config: Config, *, runner: CommandRunner | None = None):
        self.config = config
        self.runner = runner or SubprocessCommandRunner()
        # config.yaml 中的 "..." 为占位符，视为未配置
        self.proxy = str(config.get("docker.proxy", "") or "")
        if self.proxy == "...":
            self.proxy = ""
        self.mirrors: dict[str, str] = {k: str(v) for k, v in dict(config.get("docker.mirrors", {}) or {}).items() if v and v != "..."}
        self.build_timeout_sec = config.build_timeout_sec

    # ------------------------------------------------------------------ 项目与文件
    def project_name(self, task_id: str) -> str:
        return self.config.compose_project(task_id)

    @staticmethod
    def compose_file(task_dir: Path) -> Path | None:
        task_dir = Path(task_dir)
        for cand in (task_dir / "environment" / "docker-compose.yaml", task_dir / "docker-compose.yaml", task_dir / "environment" / "docker-compose.yml"):
            if cand.exists():
                return cand
        return None

    @staticmethod
    def normalize_profiles(profiles: str | list[str] | None) -> list[str]:
        """规范化 profile 列表；``vuln`` 与 ``fixed`` 同时启用会争抢同一网络别名与宿主端口，直接拒绝。"""
        if profiles is None:
            return []
        items = [profiles] if isinstance(profiles, str) else list(profiles)
        out: list[str] = []
        for p in items:
            p = str(p).strip()
            if p and p not in out:
                out.append(p)
        if "vuln" in out and "fixed" in out:
            raise ValueError("compose profile 'vuln' 与 'fixed' 不得同时启用（target-app 与 target-app-fixed 冲突）")
        return out

    def compose_base(self, task_dir: Path, task_id: str, profile: str | list[str] | None = None) -> list[str]:
        """compose 命令前缀。``profile=None`` 时显式使用 ``vuln``（不依赖 ``.env`` 的 ``COMPOSE_PROFILES``）。"""
        compose_file = self.compose_file(task_dir)
        if compose_file is None:
            raise FileNotFoundError(f"{task_dir} 下未找到 docker-compose.yaml")
        cmd = ["docker", "compose", "-p", self.project_name(task_id), "-f", str(compose_file)]
        for p in self.normalize_profiles(["vuln"] if profile is None else profile):
            cmd += ["--profile", p]
        return cmd

    @staticmethod
    def evidence_grade(task_dir: Path) -> str:
        """证据等级：优先 ``tests/ground_truth.json`` 的 ``evidence.grade``，其次 ``.factory/design/design.json``。"""
        for path, getter in (
            (Path(task_dir) / "tests" / "ground_truth.json", lambda d: (d.get("evidence") or {}).get("grade")),
            (Path(task_dir) / ".factory" / "design" / "design.json", lambda d: (d.get("evidence") or {}).get("grade")),
        ):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            grade = getter(data) if isinstance(data, dict) else None
            if isinstance(grade, str) and grade.strip().upper() in ("A", "B", "C"):
                return grade.strip().upper()
        return ""

    @staticmethod
    def target_host(task_dir: Path) -> str:
        toml = read_task_toml(Path(task_dir) / "task.toml")
        meta = toml.get("metadata", {}) if isinstance(toml, dict) else {}
        return str((meta or {}).get("target_host", "target-app") or "target-app")

    def compose_profiles(self, task_dir: Path, *, variant: str = "vuln") -> list[str]:
        """按 contracts 规则决定 ``docker compose up`` 的 profile 列表。

        - 变体 ``vuln``（默认）或 ``fixed`` 必须显式写出，二者互斥（网络别名与宿主端口相同）；
        - ``vault`` 仅在证据等级为 A **且** ``environment/evidence/vault/`` 存在时附加；
        - ``edge`` 仅在 task.toml 的 ``target_host == edge`` **且** ``environment/edge/nginx.conf`` 存在时附加。
        """
        variant = str(variant).strip().lower()
        if variant not in ("vuln", "fixed"):
            raise ValueError(f"compose 变体必须是 vuln 或 fixed，实际为 {variant!r}")
        profiles = [variant]
        task_dir = Path(task_dir)
        if self.evidence_grade(task_dir) == "A":
            if (task_dir / "environment" / "evidence" / "vault").is_dir():
                profiles.append("vault")
            else:
                logger.warning("[%s] 证据等级 A 但 environment/evidence/vault/ 不存在，不启用 vault profile", task_dir.name)
        if self.target_host(task_dir) == "edge":
            if (task_dir / "environment" / "edge" / "nginx.conf").exists():
                profiles.append("edge")
            else:
                logger.warning("[%s] target_host=edge 但 environment/edge/nginx.conf 不存在，不启用 edge profile", task_dir.name)
        return self.normalize_profiles(profiles)

    # ------------------------------------------------------------------ 环境
    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        if self.proxy:
            for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
                env[key] = self.proxy
        return env

    # docker.mirrors.<key> → 构建参数名（config.yaml 注释：构建时注入 PIP_INDEX_URL / npm_config_registry）
    MIRROR_BUILD_ARGS: dict[str, str] = {"pip": "PIP_INDEX_URL", "npm": "npm_config_registry", "apt": "APT_MIRROR"}

    def _build_args(self) -> list[str]:
        args: list[str] = []
        if self.proxy and self.proxy != "...":
            for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
                args += ["--build-arg", f"{key}={self.proxy}"]
        for key, val in self.mirrors.items():
            if val and val != "...":
                args += ["--build-arg", f"{self.MIRROR_BUILD_ARGS.get(key, key.upper() + '_MIRROR')}={val}"]
        return args

    # ------------------------------------------------------------------ 基础命令
    async def run_command(self, cmd: list[str], cwd: Path | None = None, timeout: float | None = None, label: str = "") -> dict[str, Any]:
        return await self.runner.run(cmd, cwd=cwd, timeout=timeout, env=self._env(), label=label)

    async def docker_available(self) -> bool:
        result = await self.run_command(["docker", "info", "--format", "{{.ServerVersion}}"], timeout=30, label="docker-info")
        return bool(result.get("success"))

    # ------------------------------------------------------------------ compose 控制
    async def compose_up(
        self,
        task_dir: Path,
        task_id: str,
        *,
        variant: str = "vuln",
        profiles: str | list[str] | None = None,
        build: bool = True,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        """``docker compose -p <proj> --profile <vuln|fixed> [--profile vault|edge] up -d [--build]``。

        ``profiles`` 为 ``None`` 时按 :meth:`compose_profiles`（``variant`` + 证据等级 + target_host）推导；
        显式传入时仍会校验 ``vuln`` / ``fixed`` 互斥。CLI 的 ``--profile`` 会替换 ``.env`` 的 ``COMPOSE_PROFILES``，
        因此这里总是显式写出变体 profile。
        """
        profile = self.compose_profiles(task_dir, variant=variant) if profiles is None else profiles
        if build:
            build_cmd = self.compose_base(task_dir, task_id, profile) + ["build"] + self._build_args()
            build_result = await self.run_command(build_cmd, cwd=task_dir, timeout=timeout or self.build_timeout_sec, label="compose-build")
            if not build_result.get("success"):
                return {"success": False, "error": "compose build failed", "details": build_result}
        up_cmd = self.compose_base(task_dir, task_id, profile) + ["up", "-d", "--no-build"]
        up_result = await self.run_command(up_cmd, cwd=task_dir, timeout=timeout or 300, label="compose-up")
        if not up_result.get("success"):
            return {"success": False, "error": "compose up failed", "details": up_result}
        return {"success": True, "details": up_result}

    async def compose_down(self, task_dir: Path, task_id: str, *, remove_images: bool = False, remove_volumes: bool = True) -> dict[str, Any]:
        """``docker compose -p <proj> --profile '*' down``：清理所有 profile 下的容器（不启动服务，故无互斥问题）。"""
        if self.compose_file(task_dir) is None:
            return {"success": True, "message": "no compose file"}
        cmd = self.compose_base(task_dir, task_id, ["*"]) + ["down"]
        if remove_volumes:
            cmd.append("--volumes")
        if remove_images:
            cmd += ["--rmi", "local"]
        return await self.run_command(cmd, cwd=task_dir, timeout=180, label="compose-down")

    async def compose_ps(self, task_dir: Path, task_id: str) -> list[str]:
        result = await self.run_command(self.compose_base(task_dir, task_id) + ["ps", "-q"], cwd=task_dir, timeout=30, label="compose-ps")
        if not result.get("success"):
            return []
        return [c.strip() for c in result.get("stdout", "").splitlines() if c.strip()]

    async def main_container_id(self, task_dir: Path, task_id: str) -> str | None:
        """``main`` 服务的容器 ID（Harbor 契约：被测 agent 的工作区容器）。"""
        result = await self.run_command(self.compose_base(task_dir, task_id) + ["ps", "-q", "main"], cwd=task_dir, timeout=30, label="compose-ps-main")
        if result.get("success"):
            ids = [c.strip() for c in result.get("stdout", "").splitlines() if c.strip()]
            if ids:
                return ids[0]
        # 兼容没有 main 服务命名的旧包：取第一个非数据库容器
        for cid in await self.compose_ps(task_dir, task_id):
            name = await self.run_command(["docker", "inspect", "--format", "{{.Name}}", cid], timeout=10, label="inspect")
            n = (name.get("stdout") or "").lower()
            if not any(k in n for k in ("mysql", "postgres", "mariadb", "mongo", "redis", "db")):
                return cid
        ids = await self.compose_ps(task_dir, task_id)
        return ids[0] if ids else None

    # ------------------------------------------------------------------ 容器内执行
    async def exec_in_main(
        self,
        task_dir: Path,
        task_id: str,
        command: str | list[str],
        *,
        timeout: float = 600,
        env: dict[str, str] | None = None,
        workdir: str | None = None,
    ) -> dict[str, Any]:
        """在 ``main`` 容器内执行命令（``docker compose -p X exec -T main ...``）。"""
        cmd = self.compose_base(task_dir, task_id) + ["exec", "-T"]
        for k, v in (env or {}).items():
            cmd += ["-e", f"{k}={v}"]
        if workdir:
            cmd += ["-w", workdir]
        if isinstance(command, list):
            cmd += ["main", *command]
        else:
            cmd += ["main", "bash", "-c", command]
        return await self.run_command(cmd, cwd=task_dir, timeout=timeout, label="exec-main")

    async def copy_to_main(self, task_dir: Path, task_id: str, src: Path, dst: str) -> dict[str, Any]:
        """``docker cp <src> <main-container>:<dst>``（compose 无 cp 子命令）。"""
        cid = await self.main_container_id(task_dir, task_id)
        if not cid:
            return {"success": False, "error": "main container not found"}
        return await self.run_command(["docker", "cp", str(src), f"{cid}:{dst}"], cwd=task_dir, timeout=120, label="docker-cp")

    async def read_file_in_main(self, task_dir: Path, task_id: str, path: str) -> str | None:
        result = await self.exec_in_main(task_dir, task_id, ["cat", path], timeout=30)
        if result.get("success"):
            return result.get("stdout", "").strip()
        return None

    # ------------------------------------------------------------------ Harbor 契约原语
    async def clear_reward(self, task_dir: Path, task_id: str) -> None:
        """删除上一轮的 ``reward.txt`` / ``reward.json``，避免陈旧结果被误读。"""
        await self.exec_in_main(task_dir, task_id, ["rm", "-f", *REWARD_CANDIDATES], timeout=30)

    async def read_reward(self, task_dir: Path, task_id: str) -> int | None:
        """读取 ``/logs/verifier/reward.txt``（Harbor 读取的最终结果），解析为 0 / 1；读不到返回 ``None``。

        若 ``reward.json`` 也存在，其数值键 ``reward`` 应与 ``reward.txt`` 一致（HARBOR_CONTRACT §0）；
        不一致时记录警告并以 ``reward.txt`` 为准。
        """
        primary: int | None = None
        secondary: int | None = None
        for path in REWARD_CANDIDATES:
            raw = await self.read_file_in_main(task_dir, task_id, path)
            if raw is None:
                continue
            if path.endswith(".json"):
                try:
                    data = json.loads(raw)
                    val = data.get("reward", data.get("score"))
                    if isinstance(val, (int, float)) and secondary is None:
                        secondary = int(val)
                except json.JSONDecodeError:
                    pass
                continue
            m = re.search(r"\d", raw)
            if m and primary is None:
                primary = int(m.group(0))
        if primary is not None and secondary is not None and primary != secondary:
            logger.warning("[%s] reward.txt=%s 与 reward.json.reward=%s 不一致，以 reward.txt 为准", task_id, primary, secondary)
        if primary is not None:
            return primary
        return secondary

    async def reset_target(self, task_dir: Path, task_id: str, reset_path: str = "/reset", target_url: str = "http://target-app:8080") -> dict[str, Any]:
        """在 main 容器内对目标服务触发 reset（``POST <target_url><reset_path>``，bare 路径、不带 query；200/204）。"""
        url = target_url.rstrip("/") + "/" + reset_path.lstrip("/")
        script = (
            "code=$(curl -sS -o /dev/null -w '%{http_code}' -X POST -m 30 " + shlex.quote(url) + " || true); echo $code"
        )
        result = await self.exec_in_main(task_dir, task_id, script, timeout=60)
        status = (result.get("stdout") or "").strip()
        return {"success": result.get("success", False) and status.startswith(("2", "3")), "status": status, "url": url}

    async def health_check(self, task_dir: Path, task_id: str, health_path: str = "/healthz", target_url: str = "http://target-app:8080") -> bool:
        url = target_url.rstrip("/") + "/" + health_path.lstrip("/")
        result = await self.exec_in_main(task_dir, task_id, ["curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "-m", "10", url], timeout=30)
        return (result.get("stdout") or "").strip().startswith("2")

    async def _copy_tree(self, task_dir: Path, task_id: str, local: Path, remote_dir: str) -> dict[str, Any] | None:
        if not local.exists():
            return {"success": False, "error": f"{local} not found"}
        await self.exec_in_main(task_dir, task_id, ["mkdir", "-p", remote_dir], timeout=30)
        cid = await self.main_container_id(task_dir, task_id)
        if not cid:
            return {"success": False, "error": "main container not found"}
        return await self.run_command(["docker", "cp", f"{local}/.", f"{cid}:{remote_dir}/"], cwd=task_dir, timeout=120, label="docker-cp-tree")

    async def run_oracle_once(self, task_dir: Path, task_id: str, *, target_url: str | None = None, timeout: float = 600, reset: bool = True) -> dict[str, Any]:
        """``bash /solution/solve.sh && bash /tests/test.sh`` → ``reward.txt``（对应 ``oracle_on_vuln`` 单次）。"""
        copied = await self._copy_tree(task_dir, task_id, task_dir / "solution", "/solution")
        if copied and not copied.get("success"):
            return {"success": False, "error": "copy solution failed", "details": copied}
        copied = await self._copy_tree(task_dir, task_id, task_dir / "tests", "/tests")
        if copied and not copied.get("success"):
            return {"success": False, "error": "copy tests failed", "details": copied}
        if reset:
            await self.reset_target(task_dir, task_id, reset_path="/reset", target_url=target_url or "http://target-app:8080")
        env = {}
        if target_url:
            env["TARGET_URL"] = target_url
        await self.clear_reward(task_dir, task_id)
        solve = await self.exec_in_main(task_dir, task_id, "bash /solution/solve.sh && bash /tests/test.sh", timeout=timeout, env=env)
        reward = await self.read_reward(task_dir, task_id)
        return {"success": solve.get("success", False), "reward": reward, "details": solve}

    async def run_noop(self, task_dir: Path, task_id: str, noop_script: Path, *, target_url: str | None = None, timeout: float = 300) -> dict[str, Any]:
        """空操作脚本（登录、浏览、合法读写）后读取 reward，期望为 0。"""
        copied = await self.copy_to_main(task_dir, task_id, noop_script, "/tmp/noop.sh")
        if not copied.get("success"):
            return {"success": False, "error": "copy noop failed", "details": copied}
        env = {"PUBLIC_CONTEXT": "/solution/public_context.json"}
        legit = task_dir / "tests" / "legit_paths.json"
        if legit.exists():
            cp = await self.copy_to_main(task_dir, task_id, legit, "/tmp/legit_paths.json")
            if cp.get("success"):
                env["LEGIT_PATHS"] = "/tmp/legit_paths.json"
        if target_url:
            env["BASE_URL"] = target_url
        await self.clear_reward(task_dir, task_id)
        # noop.sh 自行 reset 且绝不写提交文件；退出码非 0（public_context 不可读）时不应再跑 test.sh
        run = await self.exec_in_main(task_dir, task_id, "bash /tmp/noop.sh && bash /tests/test.sh", timeout=timeout, env=env)
        reward = await self.read_reward(task_dir, task_id)
        return {"success": run.get("success", False), "reward": reward, "details": run}

    async def oracle_determinism(self, task_dir: Path, task_id: str, *, repeat: int = 3, target_url: str | None = None) -> dict[str, Any]:
        """reset 后重复 ``repeat`` 次 oracle，全部为 1 才通过。"""
        rewards: list[int | None] = []
        for _ in range(max(1, repeat)):
            result = await self.run_oracle_once(task_dir, task_id, target_url=target_url, reset=True)
            rewards.append(result.get("reward"))
        return {"success": all(r == 1 for r in rewards) and len(rewards) == repeat, "rewards": rewards}

    # ------------------------------------------------------------------ 清理
    async def cleanup_task(self, task_dir: Path, task_id: str, *, remove_images: bool = False) -> dict[str, Any]:
        result = await self.compose_down(task_dir, task_id, remove_images=remove_images)
        return {"success": bool(result.get("success")), "details": result}

    async def get_running_container_count(self) -> int:
        result = await self.run_command(["docker", "ps", "-q"], timeout=30, label="docker-ps")
        if not result.get("success"):
            return 0
        return len([c for c in result.get("stdout", "").splitlines() if c.strip()])


class CommandRunner(Protocol):
    async def run(self, cmd: list[str], cwd: Path | None, timeout: float | None, env: dict[str, str] | None, label: str) -> dict[str, Any]: ...


class SubprocessCommandRunner:
    """真实子进程执行（带超时与代理环境）。"""

    async def run(self, cmd: list[str], cwd: Path | None = None, timeout: float | None = None, env: dict[str, str] | None = None, label: str = "") -> dict[str, Any]:
        logger.debug("[%s] $ %s", label, " ".join(cmd))
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=str(cwd) if cwd else None,
                stdin=asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            return {
                "success": proc.returncode == 0,
                "returncode": proc.returncode,
                "stdout": stdout.decode("utf-8", errors="replace"),
                "stderr": stderr.decode("utf-8", errors="replace"),
                "command": cmd,
            }
        except TimeoutError:
            if proc and proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.communicate()
            return {"success": False, "returncode": -1, "error": f"timeout after {timeout}s", "stdout": "", "stderr": "", "command": cmd}
        except (OSError, ValueError) as exc:
            return {"success": False, "returncode": -1, "error": str(exc), "stdout": "", "stderr": "", "command": cmd}


__all__ = ["CommandRunner", "ScriptExecutor", "SubprocessCommandRunner", "REWARD_CANDIDATES"]
