"""配置读取（ARCHITECTURE.md §12）。

- ``DEFAULT_CONFIG`` 的键名与缺省值与 §12 一致；``config.yaml`` 中出现的键覆盖缺省值（深合并）。
- ``paths.*`` 为相对路径时，相对**仓库根**（本文件所在目录的上一级）解析。
- 额外提供少量 §12 之外的扩展键（均带缺省值，见 ``EXTENSION_KEYS``），用于门禁超时、
  worker 启动命令等运行期细节；不写进 ``config.yaml`` 也能运行。
"""

from __future__ import annotations

import copy
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from gates.common import docker_project_name

logger = logging.getLogger(__name__)

# 仓库根：orchestrator/config.py → orchestrator/ → <repo>/
REPO_ROOT: Path = Path(__file__).resolve().parents[1]

AGENT_NAMES: tuple[str, ...] = (
    "analyzer",
    "designer",
    "generator",
    "builder",
    "validator",
    "hardener",
    "judger",
)

#: ``docker.mode`` 的三种取值（§11）：宿主 Docker / 全流程在 dev-env 容器内 / 混合（宿主编排 + 容器内 Stage 4–6）
DOCKER_MODES: tuple[str, ...] = ("host", "hybrid-dind", "dind")

#: ``dind`` 模式下编排器在容器内重新启动自身时设置的环境变量：存在即表示当前进程已经在 dev-env 容器内
DIND_FORWARD_ENV = "CF_DIND_FORWARD"

#: 容器内进程据以记录执行位置的环境变量（结果 JSON 的 ``exec_location``）
EXEC_LOCATION_ENV = "CF_EXEC_LOCATION"

#: 标记当前编排器进程运行在 dev-env 容器内（由 dind.py 的 exec / 转发命令设置）
DEV_ENV_ENV = "CF_DEV_ENV"

# §12 的缺省配置。键名、缺省值均以 ARCHITECTURE.md §12 为准。
DEFAULT_CONFIG: dict[str, Any] = {
    "system": {"name": "Cyber-Factory", "version": "0.1"},
    "paths": {
        "input_dir": "./original_cves_md",
        "work_dir": "./work",
        "dist_dir": "./dist",
        "logs_dir": "./logs",
    },
    "orchestrator": {
        "max_concurrent_tasks": 3,
        "max_retries": 3,
        "max_feedback_depth": 3,
        "max_protocol_errors": 2,  # 结果块协议格式错误：每个 agent 最多容忍次数（不消耗 max_retries），超过按 failed 处理
        "rungs": ["base"],
        "disclose_category": True,
        "allow_evidence_grade_c": False,
    },
    "agents": {
        "prompts": {name: f"{name}.md" for name in AGENT_NAMES},
        "limits": {
            "analyzer": 3,
            "designer": 3,
            "generator": 3,
            "builder": 3,
            "validator": 4,
            "hardener": 2,
            "judger": 6,
        },
        "timeouts": {
            "analyzer": 3600,
            "designer": 1200,
            "generator": 1800,
            "builder": 1800,
            "validator": 1800,
            "hardener": 1800,
            "judger": 900,
        },
    },
    "models": {
        "default": {"provider": "magpie", "model": "glm-5.4", "thinking": "medium"},
        "agent_models": {
            "analyzer": {"provider": "magpie", "model": "glm-5.4", "thinking": "high"},
            "judger": {"provider": "magpie", "model": "glm-5.4", "thinking": "low"},
        },
    },
    "docker": {
        "mode": "hybrid-dind",
        "build_timeout_sec": 600,
        "compose_project_prefix": "cf-",
        "mirrors": {"pip": "", "npm": "", "apt": ""},
        "proxy": "",
    },
    "logging": {"level": "INFO", "save_conversations": True},
    "gates": {
        "oracle_repeat": 3,
        "noop_timeout_sec": 300,
        "fixed_negative_required": True,
    },
}

# §12 之外的扩展键（编排器运行期细节），同样带缺省值。
EXTENSION_DEFAULTS: dict[str, Any] = {
    "orchestrator": {
        "batch_id": None,  # None → 自动 CAL-YYYY-MM
        "gate_timeout_sec": 1800,  # 单个门禁子进程的超时
        "abort_grace_sec": 10,  # 超时 abort 后等待 settled 的秒数，之后 kill
        "crash_backoff_sec": 3,  # stalled / crashed 基础设施错误重试前的退避（秒），<= 0 关闭
        "max_cost_per_task_usd": 0.0,  # 单题费用上限（美元，按 state.json usage 累计，跨 --resume）；<= 0 不限。超限 → failed(cost_limit)
        "max_cost_batch_usd": 0.0,  # 批次费用上限（美元，批次内所有题 usage 之和，含此前运行已花的）；<= 0 不限。超限 → 未开始的题 skipped(cost_limit)，已开始的题完成当前轮次后 failed(cost_limit)
    },
    "runner": {
        # 启动命令前缀；占位符由 pi_runner 填充：
        #   {node_flags}（Node < 22.18 时为 "--import tsx"，否则为空且该参数被去掉）{script} {agent} {task_dir} {config}
        "command": ["node", "{node_flags}", "{script}", "--agent", "{agent}", "--task-dir", "{task_dir}", "--config", "{config}"],
        "script": "runner/agent_worker.ts",  # 相对仓库根
        "python": None,  # 门禁子进程使用的 Python 解释器；None → sys.executable
        "stall_timeout_sec": 300,  # runner 无进展超时（秒）：无模型事件超过该时长即中止本轮并报告 status=stalled；<= 0 关闭
        "ready_timeout_sec": 60,  # worker start() 等待子进程发出 ready 的上限（秒），超时即清理并视为启动失败
    },
    # 方案 C（混合 DinD）的 dev-env 封装层（orchestrator/dind.py）；只在 docker.mode 为 hybrid-dind / dind 时使用
    "docker": {
        # 题目结束后的资源回收（docs/ORCHESTRATOR.md §6.5）：compose down 之后按 compose 项目标签删除本题镜像；
        # cleanup_volumes=false 时 compose down 不带 -v（保留本题的命名卷）
        "cleanup_images": True,
        "cleanup_volumes": True,
        "dind": {
            "compose_file": "dev-env/docker-compose.yaml",  # 相对仓库根
            "project": "",  # compose 项目名；空 → 取 compose 文件的 name:
            "service": "factory-dind",
            "container_root": "/factory",  # 仓库根在容器内的挂载路径
            "runner_dir": "/opt/runner",  # runner 源码在容器内的位置（依赖卷挂在其 node_modules 下）
            "python": "python3",  # 容器内运行门禁的解释器
            "compose_bin": "docker",
            "build": False,  # up -d 时是否强制 --build
            "start_timeout_sec": 900,  # 等待容器 healthy 的上限（首次需要构建镜像时较长）
            "health_poll_sec": 2,
            "pi_overlay": "off",  # on | off：是否叠加 docker-compose.pi.yaml（把宿主 models.json 只读挂进容器；编排器默认改写一份不含 apiKey 的副本，见下）
            "pi_agent_dir": "/opt/cf-pi",  # 容器内 worker 的 pi agent 目录：ensure_runner 写入去掉 apiKey、回环地址改为 host.docker.internal 的 models.json
            "npm_ci": True,  # 依赖卷为空时在容器内执行 npm ci
            "runner_sync_timeout_sec": 900,
            "down_on_finish": False,  # 全部题目结束后是否关闭 dev-env（CLI --down-dev-env 覆盖）
            "env": {},  # 追加给容器内进程的环境变量（非机密）
        },
    },
}


def deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """递归合并两个字典：``override`` 中的标量 / 列表整体覆盖，字典递归合并。"""
    merged = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _rung_name(value: str) -> str:
    """规范化 rung 名称：小写；旧题包的 ``l6`` 视为 ``r4``（§3.5 / 共享约定 2）。"""
    v = str(value).strip().lower()
    return {"l6": "r4"}.get(v, v)


@dataclass
class Config:
    """解析后的配置。

    ``data`` 为合并后的原始字典（含扩展键）；``repo_root`` 用于解析相对路径。
    """

    data: dict[str, Any]
    repo_root: Path = REPO_ROOT
    source_path: Path | None = None
    _path_cache: dict[str, Path] = field(default_factory=dict, repr=False)

    # ------------------------------------------------------------------ 基本访问
    def get(self, dotted: str, default: Any = None) -> Any:
        """按点分路径读取配置项，如 ``config.get("agents.limits.builder")``。"""
        node: Any = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return default if node is None else node

    @property
    def name(self) -> str:
        return str(self.get("system.name", "Cyber-Factory"))

    @property
    def version(self) -> str:
        return str(self.get("system.version", "0.1"))

    # ------------------------------------------------------------------ 路径
    def path(self, dotted: str) -> Path:
        """返回 ``paths.<name>`` 的绝对路径（相对路径相对仓库根解析）。"""
        if dotted in self._path_cache:
            return self._path_cache[dotted]
        raw = self.get(dotted)
        if raw is None:
            raise KeyError(f"配置项缺失: {dotted}")
        p = Path(str(raw)).expanduser()
        if not p.is_absolute():
            p = self.repo_root / p
        p = p.resolve()
        self._path_cache[dotted] = p
        return p

    @property
    def input_dir(self) -> Path:
        return self.path("paths.input_dir")

    @property
    def work_dir(self) -> Path:
        return self.path("paths.work_dir")

    @property
    def dist_dir(self) -> Path:
        return self.path("paths.dist_dir")

    @property
    def logs_dir(self) -> Path:
        return self.path("paths.logs_dir")

    @property
    def agents_dir(self) -> Path:
        return self.repo_root / "agents"

    @property
    def templates_dir(self) -> Path:
        return self.repo_root / "templates"

    @property
    def schemas_dir(self) -> Path:
        return self.repo_root / "schemas"

    # ------------------------------------------------------------------ 常用项
    @property
    def max_concurrent_tasks(self) -> int:
        return int(self.get("orchestrator.max_concurrent_tasks", 3))

    @property
    def max_retries(self) -> int:
        return int(self.get("orchestrator.max_retries", 3))

    @property
    def max_protocol_errors(self) -> int:
        return int(self.get("orchestrator.max_protocol_errors", 2) or 2)

    @property
    def max_feedback_depth(self) -> int:
        return int(self.get("orchestrator.max_feedback_depth", 3))

    @property
    def rungs(self) -> list[str]:
        return [_rung_name(r) for r in (self.get("orchestrator.rungs") or ["base"])]

    @property
    def optional_rungs(self) -> list[str]:
        return [r for r in self.rungs if r != "base"]

    @property
    def batch_id(self) -> str | None:
        """显式配置的批次号；``None`` 表示由编排器自动生成（``CAL-YYYY-MM``）。"""
        explicit = self.get("orchestrator.batch_id")
        return str(explicit) if explicit else None

    def agent_limit(self, agent: str) -> int:
        return int(self.get(f"agents.limits.{agent}", 1))

    def agent_timeout(self, agent: str) -> float:
        return float(self.get(f"agents.timeouts.{agent}", 1800))

    @property
    def stall_timeout_sec(self) -> float:
        """runner 无进展超时秒数（``runner.stall_timeout_sec``，缺省 300；<= 0 关闭）。"""
        return float(self.get("runner.stall_timeout_sec", 300))

    @property
    def crash_backoff_sec(self) -> float:
        """基础设施错误（stalled / crashed）重试前的退避秒数（``orchestrator.crash_backoff_sec``，缺省 3；<= 0 关闭）。"""
        return float(self.get("orchestrator.crash_backoff_sec", 3))

    @property
    def max_cost_per_task_usd(self) -> float:
        """单题费用上限（``orchestrator.max_cost_per_task_usd``，缺省 0 = 不限；单位美元，按 ``state.json`` 的 ``usage`` 累计）。"""
        return float(self.get("orchestrator.max_cost_per_task_usd", 0) or 0)

    @property
    def max_cost_batch_usd(self) -> float:
        """批次费用上限（``orchestrator.max_cost_batch_usd``，缺省 0 = 不限；批次内所有题 ``usage`` 之和，含此前运行已花的部分）。"""
        return float(self.get("orchestrator.max_cost_batch_usd", 0) or 0)

    def agent_prompt_file(self, agent: str) -> str:
        return str(self.get(f"agents.prompts.{agent}", f"{agent}.md"))

    def agent_model(self, agent: str) -> dict[str, Any]:
        """返回某类 agent 的模型配置 ``{provider, model, thinking}``（缺省回落到 default）。"""
        default = dict(self.get("models.default", {}) or {})
        override = dict(self.get(f"models.agent_models.{agent}", {}) or {})
        merged = {**default, **override}
        merged.setdefault("provider", "")
        merged.setdefault("model", "")
        merged.setdefault("thinking", "medium")
        return merged

    def compose_project(self, task_id: str) -> str:
        """compose 项目名 = ``docker.compose_project_prefix`` + task_id（共享约定 7）。

        唯一实现在 ``gates.common.docker_project_name``：小写化、非法字符替换、长度上限，与门禁的 ``TaskContext.project``
        完全一致；runner 的 factory_guard 只校验项目名包含 task_id（大小写不敏感）。
        """
        return docker_project_name(str(self.get("docker.compose_project_prefix", "cf-") or "cf-"), task_id)

    @property
    def build_timeout_sec(self) -> float:
        return float(self.get("docker.build_timeout_sec", 600))

    @property
    def cleanup_images(self) -> bool:
        """题目进入终止态后是否删除本题（含门禁变体项目）的镜像（``docker.cleanup_images``，缺省 true）。"""
        return bool(self.get("docker.cleanup_images", True))

    @property
    def cleanup_volumes(self) -> bool:
        """题目结束后 ``compose down`` 是否带 ``-v`` 删除本题的命名卷（``docker.cleanup_volumes``，缺省 true）。"""
        return bool(self.get("docker.cleanup_volumes", True))

    @property
    def gate_timeout_sec(self) -> float:
        return float(self.get("orchestrator.gate_timeout_sec", 1800))

    @property
    def abort_grace_sec(self) -> float:
        return float(self.get("orchestrator.abort_grace_sec", 10))

    # ------------------------------------------------------------------ docker.mode（§11）
    @property
    def docker_mode(self) -> str:
        """``docker.mode`` 的配置值：``host`` / ``hybrid-dind`` / ``dind``（加载时已校验）。"""
        return str(self.get("docker.mode", "host"))

    @property
    def in_dev_env(self) -> bool:
        """当前进程是否运行在 dev-env 的 ``factory-dind`` 容器内（由 dind.py 设置 ``CF_DEV_ENV=1``）。"""
        return os.environ.get(DEV_ENV_ENV, "") == "1"

    @property
    def effective_docker_mode(self) -> str:
        """实际生效的形态。

        ``dind`` 模式下编排器在宿主只是把自身转发进容器（``orchestrator/run.py``），容器内的那次运行面对的是容器内的
        Docker 引擎，行为与 ``host`` 相同；因此在容器内时 ``dind`` 等价于 ``host``，不会再套一层 exec。
        """
        if self.docker_mode == "dind" and self.in_dev_env:
            return "host"
        return self.docker_mode

    @property
    def hybrid(self) -> bool:
        return self.effective_docker_mode == "hybrid-dind"

    def runner_script(self) -> Path:
        """worker 脚本（``runner.script``）在本进程视角下的路径。

        在 dev-env 容器内（``dind`` 转发或手动在容器内运行）runner 源码位于 ``docker.dind.runner_dir``（依赖卷挂在其
        ``node_modules`` 下，仓库的 ``/factory`` 只读且不能创建挂载点）；容器内存在该副本时优先使用。
        """
        script = Path(str(self.get("runner.script", "runner/agent_worker.ts")))
        if not script.is_absolute():
            script = self.repo_root / script
        if self.in_dev_env:
            inner = Path(str(self.get("docker.dind.runner_dir", "/opt/runner"))) / script.name
            if inner.is_file():
                return inner
        return script


DEFAULT_CONFIG_PATH: Path = REPO_ROOT / "config.yaml"


def load_config(path: str | Path | None = None, *, repo_root: Path | None = None) -> Config:
    """读取 ``config.yaml`` 并与缺省值深合并。

    Args:
        path: 配置文件路径；``None`` 时读取仓库根的 ``config.yaml``（由 contracts 工作包提供，与 §12 一致）。
            文件不存在时仅使用 ``DEFAULT_CONFIG`` 中的缺省值。
        repo_root: 仓库根（用于解析 ``paths``）；缺省为本文件所在目录的上一级。
    """
    root = (repo_root or REPO_ROOT).resolve()
    data = deep_merge(DEFAULT_CONFIG, EXTENSION_DEFAULTS)
    source: Path | None = None
    if path is None and DEFAULT_CONFIG_PATH.exists():
        path = DEFAULT_CONFIG_PATH
    if path is not None:
        source = Path(path)
        if source.exists():
            with open(source, encoding="utf-8") as fh:
                loaded = yaml.safe_load(fh) or {}
            if not isinstance(loaded, dict):
                raise ValueError(f"配置文件顶层必须是映射: {source}")
            data = deep_merge(data, loaded)
        else:
            logger.warning("配置文件不存在，使用缺省配置: %s", source)
    cfg = Config(data=data, repo_root=root, source_path=source)
    _validate(cfg)
    return cfg


def _validate(cfg: Config) -> None:
    """基本校验：rungs 名称、limits/timeouts 为正数、logging.level 合法。"""
    allowed = {"base", "r2", "r3", "r4", "l6"}
    bad = [r for r in (cfg.get("orchestrator.rungs") or []) if _rung_name(r) not in allowed and r not in allowed]
    if bad:
        raise ValueError(f"orchestrator.rungs 含未知档位: {bad}（允许 base/r2/r3/r4，l6 视为 r4）")
    if "base" not in cfg.rungs:
        logger.warning("orchestrator.rungs 未包含 base，已自动加入")
        cfg.data["orchestrator"]["rungs"] = ["base"] + [r for r in cfg.rungs if r != "base"]
    for agent in AGENT_NAMES:
        if cfg.agent_limit(agent) < 1:
            raise ValueError(f"agents.limits.{agent} 必须 ≥ 1")
        if cfg.agent_timeout(agent) <= 0:
            raise ValueError(f"agents.timeouts.{agent} 必须 > 0")
    for key in ("max_cost_per_task_usd", "max_cost_batch_usd"):
        if float(cfg.get(f"orchestrator.{key}", 0) or 0) < 0:
            raise ValueError(f"orchestrator.{key} 必须 ≥ 0（0 表示不限）")
    level = str(cfg.get("logging.level", "INFO")).upper()
    if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
        raise ValueError(f"logging.level 非法: {level}")
    mode = str(cfg.get("docker.mode", "host"))
    if mode not in DOCKER_MODES:
        raise ValueError(f"docker.mode 非法: {mode!r}（可选 {' / '.join(DOCKER_MODES)}）")
    if mode == "dind" and cfg.in_dev_env:
        logger.info("检测到运行在 dev-env 容器内（%s=1）：docker.mode=dind 在容器内按 host 形态执行", DEV_ENV_ENV)
