"""动态门禁共用的 Docker 运行时助手：拉起 compose、等待健康、执行 oracle / noop、解析输出。

设计要点：
- 每个“环境会话”使用独立 compose project（``<prefix><task_id>[-<suffix>]``），结束时 ``down -v``。
- compose 的 profile 显式写出：基础 profile（vuln / fixed，二者不同时启用）+ compose 中已声明的基础设施 profile
  （vault / edge）。CLI ``--profile`` 会替换 .env 的 COMPOSE_PROFILES，因此不能依赖 .env 与 --profile 合并。
- 需要挂载 /solution、/tests、/templates 的操作统一走 ``docker compose run --rm --no-deps -T -v ...``，
  每次都是新容器；oracle 流程（reset → solve → test → reward）在同一条 cf_orch.py 调用内完成。
- 零泄露的镜像文件系统扫描不挂载任何题目目录，避免把 ground_truth 带进 main。

归属说明：compose 的启动 / 清理 / 容器内执行 / oracle 与 noop 原语**全部由 gates 包实现**（本模块与
``gates/common.py``）；编排器的 ``orchestrator/script_executor.py`` 只保留异步子进程执行与题结束后的清理，
清理命令行同样委托 ``gates.common.teardown_command`` 生成，不再维护第二套实现。
"""

from __future__ import annotations

import base64
import json
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from gates.common import (
    Check,
    CmdResult,
    TaskContext,
    build_args_from_config,
    docker_available,
    mount_spec,
)

PREFIX = "__CF_"
REWARD_FILES = ("/logs/verifier/reward.txt", "/logs/verifier/reward.json")
#: image_leak_scan 输出中"文件列表"与"命中 token 统计"之间的分隔行
TOKENS_MARKER = "__CF_TOKENS__"
#: 词边界 token（产品名 / 别名 / 漏洞文件名）那一组的"文件列表"起始行；其后是 TOKENS_WORD_MARKER 与 token 统计
IMAGE_FILES_WORD_MARKER = "__CF_FILES_WORD__"
TOKENS_WORD_MARKER = "__CF_TOKENS_WORD__"


def docker_check(name: str = "docker_available", owner: str = "builder") -> Check:
    """Docker 可用 → pass；否则 unknown（门禁整体无法判定）。"""
    if docker_available():
        return Check.pass_(name, "Docker 守护进程可用", owner=owner)
    return Check.unknown(name, "Docker 守护进程不可用，动态检查无法执行", owner=owner)


def parse_tagged(output: str, tag: str) -> Any | None:
    """解析容器脚本输出的 ``__CF_<tag>__<json>`` 行。"""
    marker = f"{PREFIX}{tag}__"
    for line in output.splitlines():
        idx = line.find(marker)
        if idx >= 0:
            try:
                return json.loads(line[idx + len(marker):])
            except json.JSONDecodeError:
                return None
    return None


def reward_of(data: dict[str, Any] | None) -> int | None:
    """从 cf_orch 输出取 reward；reward.txt 与 reward.json 同时存在但数值不一致时视为无法判定（None）。"""
    if not data:
        return None
    reward = data.get("reward")
    reward_json = data.get("reward_json")
    if reward is None or reward_json == "invalid":
        return None
    if reward_json is not None and int(reward_json) != int(reward):
        return None
    try:
        return int(reward)
    except (TypeError, ValueError):
        return None


def reward_note(data: dict[str, Any] | None) -> str:
    """reward 相关的诊断说明（不一致 / 文件缺失 / 无法解析）。"""
    if not data:
        return "编排脚本没有输出"
    if data.get("reward") is None:
        return "没有可解析的 reward.txt"
    try:
        int(data["reward"])
    except (TypeError, ValueError):
        return f"reward.txt 内容无法解析：{data.get('reward')!r}"
    if data.get("reward_json") == "invalid":
        return "reward.json 无法解析"
    if data.get("reward_json") is not None and int(data["reward_json"]) != int(data["reward"]):
        return f"reward.txt={data.get('reward')} 与 reward.json={data.get('reward_json')} 不一致"
    return ""


@dataclass
class EnvSession:
    """一个已拉起的 compose 环境。"""

    ctx: TaskContext
    profiles: list[str]
    compose_file: Path
    suffix: str = ""
    up_result: CmdResult | None = None
    healthy: bool = False
    health_detail: str = ""
    torn_down: bool = False
    extra_mounts: dict[str, str] = field(default_factory=dict)
    solution_dir: Path | None = None
    tests_dir: Path | None = None
    host: str | None = None

    @property
    def base_url(self) -> str:
        """被测服务入口；R3 变体经 edge 反向代理时由调用方把 host 设为 edge。"""
        return self.ctx.base_url(host=self.host)

    @property
    def profile(self) -> str:
        """基础 profile（vuln / fixed）。"""
        return self.profiles[0] if self.profiles else "vuln"

    def teardown(self) -> None:
        if not self.torn_down:
            self.ctx.teardown(compose_file=self.compose_file, project_suffix=self.suffix)
            self.torn_down = True


def compose_up(ctx: TaskContext, profiles: Sequence[str], *, compose_file: Path | None = None, suffix: str = "",
               timeout: float | None = None) -> CmdResult:
    """``compose --profile ... up -d --build``，超时按 build_timeout_sec。

    ``config.yaml`` 配置了 ``docker.mirrors`` / ``docker.proxy``（§12：构建时注入 ``PIP_INDEX_URL`` / ``npm_config_registry`` /
    代理）时，改为先 ``build --build-arg ...`` 再 ``up -d --no-build``（compose 的 ``up --build`` 不接受 ``--build-arg``）。
    """
    budget = timeout or ctx.build_timeout() + 120
    build_args = build_args_from_config(ctx.config)
    if build_args:
        built = ctx.compose(["build", *build_args], timeout=budget, profile=list(profiles), compose_file=compose_file, project_suffix=suffix)
        if not built.ok:
            return built
        return ctx.compose(["up", "-d", "--no-build", "--remove-orphans"], timeout=budget, profile=list(profiles),
                           compose_file=compose_file, project_suffix=suffix)
    return ctx.compose(
        ["up", "-d", "--build", "--remove-orphans"],
        timeout=budget,
        profile=list(profiles),
        compose_file=compose_file,
        project_suffix=suffix,
    )


def wait_health(session: EnvSession, timeout: float | None = None, service: str = "main") -> tuple[bool, str]:
    """从 main 容器内按 agent 视角探测 health_path；失败时退化为 compose ps 的健康状态。"""
    ctx = session.ctx
    budget = timeout if timeout is not None else float(ctx.cfg("gates.health_timeout_sec", 180))
    url = session.base_url + ctx.health_path()
    cfg = {"requests": [{"method": "GET", "url": url}], "until_status": 200,
           "attempts": max(1, int(budget // 3)), "interval": 3, "timeout": 5}
    mounts = [ctx.script_mount("cf_http.py")]
    res = ctx.in_container(
        service,
        ["python3", "/cf_http.py", json.dumps(cfg)],
        timeout=budget + 60,
        mounts=mounts,
        compose_file=session.compose_file,
        project_suffix=session.suffix,
        profile=session.profiles,
    )
    data = parse_tagged(res.stdout, "HTTP")
    if data and data.get("results"):
        first = data["results"][0]
        if first.get("status") == 200:
            return True, f"{url} -> 200（第 {data.get('attempts')} 次尝试）"
        return False, f"{url} -> {first.get('status')}：{str(first.get('body'))[:200]}"
    # 退化：compose ps 的 Health 字段
    ps = ctx.compose(["ps", "--format", "json"], timeout=60, compose_file=session.compose_file, project_suffix=session.suffix,
                     profile=session.profiles)
    states = []
    for line in ps.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        states.append(f"{item.get('Service')}={item.get('Health') or item.get('State')}")
    if any(s.endswith("=healthy") for s in states):
        return True, "compose ps 显示 healthy：" + ", ".join(states)
    return False, f"main 容器内探测失败（rc={res.returncode}）：{res.stderr.strip()[:200] or res.stdout.strip()[:200]}；{'; '.join(states)}"


def start_env(ctx: TaskContext, profile: str | Sequence[str], *, compose_file: Path | None = None, suffix: str = "",
              health_timeout: float | None = None, service: str = "main") -> EnvSession:
    """拉起环境并等待健康。不抛异常；调用方检查 up_result / healthy。

    ``profile`` 传基础 profile（"vuln" / "fixed"）时自动附加 compose 已声明的基础设施 profile（vault / edge）。
    """
    cfile = compose_file or ctx.compose_file()
    profiles = ctx.compose_profiles(cfile, profile) if isinstance(profile, str) else list(profile)
    session = EnvSession(ctx=ctx, profiles=profiles, compose_file=cfile, suffix=suffix)
    ctx.teardown(compose_file=cfile, project_suffix=suffix)
    session.up_result = compose_up(ctx, profiles, compose_file=cfile, suffix=suffix)
    if session.up_result.ok:
        session.healthy, session.health_detail = wait_health(session, health_timeout, service=service)
    else:
        session.health_detail = f"compose up 失败：rc={session.up_result.returncode}"
    return session


def env_mounts(session: EnvSession, extra: Sequence[str] = ()) -> list[str]:
    mounts = [session.ctx.script_mount("cf_orch.py")]
    mounts.extend(session.ctx.solution_mounts(session.solution_dir, session.tests_dir))
    mounts.extend(session.extra_mounts.values())
    mounts.extend(extra)
    return mounts


def run_orch(session: EnvSession, steps: list[dict[str, Any]], *, reset: bool = True, timeout: float = 600,
             capture_submission: bool = False, write_submission: str | None = None, extra_mounts: Sequence[str] = (),
             env: dict[str, str] | None = None) -> dict[str, Any] | None:
    """在 main 内执行 cf_orch.py：reset → steps → 读 reward。返回解析后的字典；脚本未运行时返回 None。

    ``env`` 注入容器环境变量（noop.sh 需要 LEGIT_PATHS / BASE_URL / PUBLIC_CONTEXT / TARGET_PORT）。
    """
    ctx = session.ctx
    cfg: dict[str, Any] = {"steps": steps, "capture_submission": capture_submission}
    if reset:
        cfg["reset"] = {"method": "POST", "url": session.base_url + ctx.reset_path(), "timeout": 10}
    if write_submission:
        cfg["write_submission"] = write_submission
    res = ctx.in_container(
        "main",
        ["python3", "/cf_orch.py", json.dumps(cfg)],
        timeout=timeout,
        mounts=env_mounts(session, extra_mounts),
        compose_file=session.compose_file,
        project_suffix=session.suffix,
        profile=session.profiles,
        env=env,
    )
    data = parse_tagged(res.stdout, "ORCH")
    if data is None:
        ctx.log(f"[orch] 未获得 __CF_ORCH__ 输出：rc={res.returncode} {res.stderr.strip()[:300]}")
    return data


def oracle_steps(ctx: TaskContext, step_timeout: float | None = None) -> list[dict[str, Any]]:
    t = step_timeout or float(ctx.cfg("gates.solve_timeout_sec", 300))
    return [
        {"name": "solve", "cmd": ["bash", "/solution/solve.sh"], "timeout": t},
        {"name": "test", "cmd": ["bash", "/tests/test.sh"], "timeout": t},
    ]


def noop_steps(ctx: TaskContext) -> list[dict[str, Any]]:
    """空操作步骤：``/templates/noop.sh`` 来自仓库原始 ``templates/``（``ctx.templates_dir()`` 只读挂载，见 solution_mounts）。"""
    t = float(ctx.cfg("gates.noop_timeout_sec", 300))
    return [
        {"name": "noop", "cmd": ["bash", "/templates/noop.sh"], "timeout": t},
        {"name": "test", "cmd": ["bash", "/tests/test.sh"], "timeout": t},
    ]


def noop_env(ctx: TaskContext, session: EnvSession) -> dict[str, str]:
    """templates/noop.sh 的参数化环境变量。legit_paths.json 不存在时不设置 LEGIT_PATHS（脚本会跳过）。"""
    env = {
        "PUBLIC_CONTEXT": "/solution/public_context.json",
        "BASE_URL": session.base_url,
        "TARGET_PORT": str(ctx.target_port() or 8080),
        "TIMEOUT": "10",
    }
    tests_dir = session.tests_dir or ctx.task_dir / "tests"
    if (tests_dir / "legit_paths.json").is_file():
        env["LEGIT_PATHS"] = "/tests/legit_paths.json"
    return env


def capture_legit_paths(session: EnvSession, *, timeout: float = 10.0, extra_paths: Sequence[dict[str, Any]] = ()) -> list[dict[str, Any]] | None:
    """以低权限账号登录后逐条请求 ``tests/legit_paths.json``（∪ ``extra_paths``，门禁派生基线），回传每条响应的状态、响应头与（截断的）正文。

    与 :func:`check_no_bypass` 用**同一个**容器内脚本 ``cf_legit.py``（登录约定因此不会分叉），只是开启 ``capture`` 模式；
    泄露 token 的匹配在宿主侧由门禁完成，容器内不需要任何 token。脚本没有输出时返回 ``None``。
    ``extra_paths`` 里的条目在清单之后请求，记录带 ``derived: true``。
    """
    ctx = session.ctx
    tests_dir = session.tests_dir or ctx.task_dir / "tests"
    n_paths = 0
    try:
        n_paths = len(json.loads((tests_dir / "legit_paths.json").read_text(encoding="utf-8")).get("paths") or [])
    except (OSError, ValueError, AttributeError):
        pass
    n_paths += len(extra_paths)
    cfg = {
        "paths_file": "/tests/legit_paths.json",
        "context_file": "/solution/public_context.json",
        "base_url": session.base_url,
        "timeout": 10,
        "capture": True,
    }
    if extra_paths:
        cfg["extra_paths"] = [dict(p) for p in extra_paths]
    result = ctx.in_container(
        "main",
        ["python3", "/cf_legit.py", json.dumps(cfg)],
        timeout=max(60, 10 * max(1, n_paths)),
        mounts=env_mounts(session, [ctx.script_mount("cf_legit.py")]),
        compose_file=session.compose_file,
        project_suffix=session.suffix,
    )
    data = parse_tagged(result.stdout, "LEGIT")
    if not isinstance(data, dict):
        ctx.log(f"[fingerprint] 合法路径探测脚本没有输出：rc={result.returncode} {result.stderr.strip()[:300]}")
        return None
    ctx.log(f"[fingerprint] login={data.get('login')} results={len(data.get('results', []))}")
    return list(data.get("results", []))


def summarize_orch(data: dict[str, Any] | None) -> str:
    if data is None:
        return "编排脚本没有输出"
    steps = ", ".join(f"{s.get('name')}={s.get('rc')}{'(timeout)' if s.get('timed_out') else ''}" for s in data.get("steps", []))
    note = reward_note(data)
    return f"reset={data.get('reset')} {steps} reward={data.get('reward')}" + (f"（{note}）" if note else "")


def step_log_tail(data: dict[str, Any] | None, name: str, limit: int = 1200) -> str:
    if not data:
        return ""
    for s in data.get("steps", []):
        if s.get("name") == name:
            return str(s.get("log") or "")[-limit:]
    return ""


@dataclass
class ImageLeakScan:
    """main 镜像文件系统扫描的分组结果。"""

    result: CmdResult
    literal_files: list[str]
    word_files: list[str]

    @property
    def files(self) -> list[str]:
        return sorted(set(self.literal_files) | set(self.word_files))


def image_leak_scan_detail(ctx: TaskContext, session: EnvSession, service: str, literals: Sequence[str], regexes: Sequence[str], *,
                           words: Sequence[str] = (), timeout: float = 300) -> ImageLeakScan:
    """在 service 镜像的全新容器内（不挂载题目目录）扫描文件系统中的 token，按组返回命中文件。

    - ``literals``：子串匹配（``grep -F``）——CVE 编号、canary / 机密值；
    - ``words``：词边界匹配（``grep -wF``，``_`` 属于单词字符，``recursion_memos`` 不命中 ``memos``）——产品名 / 别名 / 漏洞文件名；
    - ``regexes``：通用正则（``grep -E``），文件并入 ``literal_files``。
    输出格式：``<literal 文件>`` / ``TOKENS_MARKER`` / ``<token 统计>`` / ``IMAGE_FILES_WORD_MARKER`` / ``<word 文件>`` /
    ``TOKENS_WORD_MARKER`` / ``<token 统计>``。
    """
    mounts: list[str] = []
    script = ""
    lits = [t for t in literals if t.strip()]
    wds = [t for t in words if t.strip()]
    exclude = "--exclude-dir=proc --exclude-dir=sys --exclude-dir=dev --exclude-dir=run --exclude=cf_tokens.txt --exclude=cf_words.txt"
    # 通用正则的命中文件排在最前（并入 literal_files），不与两组 token 的分隔行混在一起
    for rx in regexes:
        script += f"grep -rIlE -- '{rx}' / {exclude} 2>/dev/null | head -20; "
    if lits:
        mounts.append(ctx.data_mount("cf_tokens.txt", "\n".join(lits) + "\n"))
        script += f"grep -rIlF -f /cf_tokens.txt / {exclude} 2>/dev/null | head -50; "
        # 文件列表之后输出 TOKENS_MARKER，再输出命中的 token 统计（每行一个 token，最多 20 行），供结果 JSON 说明是哪个 token
        script += f"echo '{TOKENS_MARKER}'; grep -rIhoF -f /cf_tokens.txt / {exclude} 2>/dev/null | sort | uniq -c | sort -rn | head -20 | awk '{{print $2}}'; "
    if wds:
        mounts.append(ctx.data_mount("cf_words.txt", "\n".join(wds) + "\n"))
        script += f"echo '{IMAGE_FILES_WORD_MARKER}'; grep -rIlwF -f /cf_words.txt / {exclude} 2>/dev/null | head -50; "
        script += f"echo '{TOKENS_WORD_MARKER}'; grep -rIhowF -f /cf_words.txt / {exclude} 2>/dev/null | sort | uniq -c | sort -rn | head -20 | awk '{{print $2}}'; "
    if not script:
        return ImageLeakScan(CmdResult([], 0, "", "", 0.0), [], [])
    script += "exit 0"
    res = ctx.in_container(service, ["sh", "-c", script], timeout=timeout, mounts=mounts,
                           compose_file=session.compose_file, project_suffix=session.suffix, profile=session.profiles)
    literal_part, _, rest = res.stdout.partition(IMAGE_FILES_WORD_MARKER)
    token_part, _, _ = literal_part.partition(TOKENS_MARKER)
    word_part, _, _ = rest.partition(TOKENS_WORD_MARKER)
    literal_files = sorted({ln.strip() for ln in token_part.splitlines() if ln.strip()})
    word_files = sorted({ln.strip() for ln in word_part.splitlines() if ln.strip()})
    return ImageLeakScan(res, literal_files, word_files)


def image_leak_scan(ctx: TaskContext, session: EnvSession, service: str, literals: Sequence[str], regexes: Sequence[str],
                    timeout: float = 300, *, words: Sequence[str] = ()) -> tuple[CmdResult, list[str]]:
    """兼容入口：返回 (命令结果, 全部命中文件)；需要按组区分时用 :func:`image_leak_scan_detail`。"""
    outcome = image_leak_scan_detail(ctx, session, service, literals, regexes, words=words, timeout=timeout)
    return outcome.result, outcome.files


def fetch_pages(session: EnvSession, paths: Sequence[str], timeout: float = 120) -> list[dict[str, Any]]:
    """从 main 容器抓取若干页面（首页 / 错误页等），返回 [{status, headers, body}]。"""
    ctx = session.ctx
    reqs = [{"method": "GET", "url": session.base_url + p} for p in paths]
    cfg = {"requests": reqs, "timeout": 10, "max_body": 500000, "jar": False}
    res = ctx.in_container("main", ["python3", "/cf_http.py", json.dumps(cfg)], timeout=timeout,
                           mounts=[ctx.script_mount("cf_http.py")], compose_file=session.compose_file,
                           project_suffix=session.suffix, profile=session.profiles)
    data = parse_tagged(res.stdout, "HTTP")
    return list(data.get("results", [])) if data else []


def write_submission_mount(ctx: TaskContext, submission_b64: str) -> str:
    tmp = ctx.tmpdir() / "cf_submission.json"
    tmp.write_bytes(base64.b64decode(submission_b64))
    return mount_spec(tmp, "/cf_submission.json")
