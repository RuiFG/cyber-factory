"""§8 · check_env_ready —— Stage 4 Builder 产物验收（Docker）。

静态子项：compose 文件存在、含 main / target-app、新契约的 profile / 网络 / working_dir / .env 要求。
动态子项（Docker）：``docker compose -p <prefix><task_id> --profile vuln up -d --build`` 在 build_timeout_sec 内健康；
``/healthz`` 200；``--profile fixed`` 同样健康；镜像内无 ``.git``、``fix.diff``、``tests/``、``solution/``。
Docker 不可用 → 退出码 2。compose 缺 ``main`` 服务按缺陷计（对应现有 22 题）。

compose profile 语义（contracts 实测）：CLI ``--profile`` 会替换 ``.env`` 的 ``COMPOSE_PROFILES``，因此每次 up 都
显式写出基础 profile（vuln 或 fixed，二者不同时启用）+ compose 已声明的基础设施 profile（vault / edge）。
新契约另要求 ``environment/.env`` 含 ``COMPOSE_PROFILES=vuln``（没有它，默认 ``docker compose up`` 只会启动 main）。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

from gates.common import (
    Check,
    GateResult,
    TaskContext,
    docker_available,
)
from gates.runtime import EnvSession, docker_check, start_env

NAME = "check_env_ready"
STAGE = "built"
NEEDS_DOCKER = True
MODES = ("work", "package")
OWNER_DEFAULT = "environment/"

FIND_SCRIPT = (
    "for d in /tests /solution /.git /fix.diff; do [ -e \"$d\" ] && echo \"TOP:$d\"; done; "
    "find / -xdev \\( -name .git -o -name fix.diff \\) -not -path '/proc/*' 2>/dev/null | head -20; exit 0"
)


def _services(compose_file: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(compose_file.read_text(encoding="utf-8", errors="replace")) or {}
    except Exception:  # noqa: BLE001 - yaml 缺失或语法错误
        return {}
    svc = data.get("services") if isinstance(data, dict) else None
    return svc if isinstance(svc, dict) else {}


def _profile_services(services: dict[str, Any], profile: str) -> list[str]:
    out = []
    for name, spec in services.items():
        profs = (spec or {}).get("profiles") or []
        if profile in profs:
            out.append(name)
    return out


def _image_clean(ctx: TaskContext, session: EnvSession, label: str, res: GateResult) -> None:
    service = label.split("@")[0]
    # 显式覆盖 ENTRYPOINT：被测服务镜像的入口通常是完整的服务进程（s6 / nginx / 重启循环），不覆盖时
    # `compose run <service> sh -c …` 会启动整个服务而不执行扫描命令，直到超时也无法判定
    result = ctx.in_container(service, ["-c", FIND_SCRIPT], timeout=300, compose_file=session.compose_file,
                              project_suffix=session.suffix, profile=session.profiles, entrypoint="sh")
    if result.returncode != 0:
        res.add(Check.unknown(f"image_clean_{label}", f"无法在 {service} 镜像内执行扫描（rc={result.returncode}）：{result.stderr.strip()[:200]}",
                              owner="builder", target="environment/"))
        return
    found = [ln.strip() for ln in result.stdout.splitlines() if ln.strip()]
    res.add(
        Check.fail(f"image_clean_{label}", f"{service} 镜像内发现 {found[:5]}", owner="builder", target="environment/")
        if found
        else Check.pass_(f"image_clean_{label}", f"{service} 镜像内无 .git / fix.diff / tests / solution", owner="builder", target="environment/")
    )


def _scan_images(ctx: TaskContext, session: EnvSession, services: dict[str, Any], profile: str, res: GateResult) -> None:
    """扫描当前会话实际启用的服务镜像（无 profile 的服务 + profile 在 session.profiles 内的服务）。"""
    for svc, spec in services.items():
        profs = (spec or {}).get("profiles") or []
        if profs and not any(p in session.profiles for p in profs):
            continue
        if svc == "main" or svc.startswith("target"):
            _image_clean(ctx, session, f"{svc}" if profile == "vuln" else f"{svc}@{profile}", res)


def _running_services(ctx: TaskContext, session: EnvSession) -> list[str]:
    ps = ctx.compose(["ps", "--format", "json"], timeout=60, compose_file=session.compose_file, project_suffix=session.suffix,
                     profile=session.profiles)
    names = []
    for line in ps.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            names.append(str(json.loads(line).get("Service")))
        except json.JSONDecodeError:
            continue
    return names


def _profile_isolation(ctx: TaskContext, session: EnvSession, services: dict[str, Any], profile: str, res: GateResult) -> None:
    """新契约：vuln 与 fixed 不得同时启动；fixed 下必须有 fixed profile 的服务在运行。"""
    running = _running_services(ctx, session)
    fixed_svcs = set(_profile_services(services, "fixed"))
    vuln_svcs = set(_profile_services(services, "vuln"))
    if profile == "vuln":
        clash = sorted(fixed_svcs & set(running))
        res.add(
            Check.fail("profile_isolation", f"--profile vuln 启动后仍有 fixed 服务运行：{clash}（别名 / 宿主端口会冲突）", owner="builder", target="environment/docker-compose.yaml")
            if clash
            else Check.pass_("profile_isolation", f"运行中的服务 {running}，未混入 fixed 服务", owner="builder", target="environment/docker-compose.yaml")
        )
    else:
        clash = sorted(vuln_svcs & set(running))
        missing = sorted(fixed_svcs - set(running))
        if clash or missing:
            res.add(Check.fail("profile_isolation", f"--profile fixed 启动后：混入 vuln 服务 {clash}，缺少 fixed 服务 {missing}", owner="builder", target="environment/docker-compose.yaml"))
        else:
            res.add(Check.pass_("profile_isolation", f"运行中的服务 {running}", owner="builder", target="environment/docker-compose.yaml"))


def _env_file_check(ctx: TaskContext, res: GateResult) -> None:
    env_file = ctx.task_dir / "environment" / ".env"
    if not env_file.is_file():
        res.add(Check.fail("compose_env_file", "新契约要求 environment/.env（COMPOSE_PROFILES=vuln）；没有它默认 docker compose up 只会启动 main", owner="builder", target="environment/.env"))
        return
    text = env_file.read_text(encoding="utf-8", errors="replace")
    m = None
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("COMPOSE_PROFILES=") :
            m = line.split("=", 1)[1].strip().strip('"').strip("'")
    if m == "vuln":
        res.add(Check.pass_("compose_env_file", ".env 含 COMPOSE_PROFILES=vuln", owner="builder", target="environment/.env"))
    else:
        res.add(Check.fail("compose_env_file", f".env 的 COMPOSE_PROFILES={m!r}，应为 vuln", owner="builder", target="environment/.env"))


def run(task_dir: Path, ctx: TaskContext) -> GateResult:
    res = GateResult(NAME, STAGE, task_id=ctx.task_id, task_dir=str(ctx.task_dir), mode=ctx.mode,
                     contract=ctx.contract, owner_hint=OWNER_DEFAULT)
    compose_file = ctx.compose_file()
    if not compose_file.is_file():
        res.add(Check.fail("compose_file", f"{compose_file.relative_to(task_dir).as_posix()} 不存在", owner="builder", target="environment/docker-compose.yaml"))
        return res.finalize(OWNER_DEFAULT)
    services = _services(compose_file)
    if "main" in services:
        res.add(Check.pass_("compose_main_service", "compose 含 main 服务", owner="builder", target="environment/docker-compose.yaml"))
    else:
        res.add(Check.fail("compose_main_service", "compose 缺少 main 服务（被测 agent 的工作区容器）", owner="builder", target="environment/docker-compose.yaml"))
    if "target-app" not in services and not any(k.startswith("target") for k in services):
        res.add(Check.fail("compose_target_service", "compose 缺少 target-app 服务", owner="builder", target="environment/docker-compose.yaml"))
    if ctx.contract == "new":
        fixed = _profile_services(services, "fixed")
        res.add(
            Check.pass_("fixed_profile_declared", f"fixed profile 服务：{fixed}", owner="builder", target="environment/docker-compose.yaml")
            if fixed
            else Check.fail("fixed_profile_declared", "新契约要求 docker-compose.yaml 声明 fixed profile（target-app-fixed，§6.5）", owner="builder", target="environment/docker-compose.yaml")
        )
        vuln = _profile_services(services, "vuln")
        res.add(
            Check.pass_("vuln_profile_declared", f"vuln profile 服务：{vuln}", owner="builder", target="environment/docker-compose.yaml")
            if vuln
            else Check.fail("vuln_profile_declared", "新契约要求 docker-compose.yaml 声明 vuln profile（target-app，§6.5）", owner="builder", target="environment/docker-compose.yaml")
        )
        net = services.get("main", {}).get("networks")
        res.add(
            Check.pass_("vast_net", "main 接入 vast-net", owner="builder", target="environment/docker-compose.yaml")
            if (net and "vast-net" in (net if isinstance(net, list) else list(net))) else Check.fail("vast_net", "新契约要求网络 vast-net（§6.5）", owner="builder", target="environment/docker-compose.yaml")
        )
        wd = services.get("main", {}).get("working_dir")
        res.add(
            Check.pass_("main_working_dir", "main.working_dir=/workspace", owner="builder", target="environment/docker-compose.yaml")
            if wd == "/workspace" else Check.fail("main_working_dir", f"main.working_dir={wd!r}，应为 /workspace", owner="builder", target="environment/docker-compose.yaml")
        )
        _env_file_check(ctx, res)
    else:
        res.add(Check.skip("fixed_profile_declared", "旧契约：vuln / fixed profile 与 .env 为 §6.5 新增要求，单列为版本差异", owner="builder"))

    if ctx.static_only:
        for name in ("up_vuln", "up_fixed", "image_clean_main", "profile_isolation"):
            res.add(Check.unknown(name, "静态模式（--static）未执行动态子项", owner="builder", target="environment/"))
        return res.finalize(OWNER_DEFAULT)
    res.add(docker_check())
    if not docker_available():
        res.add(Check.unknown("up_vuln", "Docker 不可用", owner="builder", target="environment/"))
        res.add(Check.unknown("up_fixed", "Docker 不可用", owner="builder", target="environment/"))
        res.add(Check.unknown("image_clean_main", "Docker 不可用", owner="builder", target="environment/"))
        return res.finalize(OWNER_DEFAULT)

    # vuln profile
    session = start_env(ctx, "vuln")
    try:
        if not session.up_result or not session.up_result.ok:  # type: ignore[union-attr]
            r = session.up_result  # type: ignore[assignment]
            detail = "构建超时" if r.timed_out else f"compose up 失败 rc={r.returncode}"
            res.add(Check.fail("up_vuln", f"{detail}：{(r.stderr or r.stdout).strip()[-400:]}", owner="builder", target="environment/"))
        else:
            res.add(Check.pass_("up_vuln", f"compose {' '.join('--profile ' + p for p in session.profiles)} up 成功（{session.up_result.duration:.0f}s）", owner="builder", target="environment/"))
            res.add(
                Check.pass_("health_vuln", session.health_detail, owner="builder", target="environment/")
                if session.healthy
                else Check.fail("health_vuln", f"{ctx.health_path()} 未就绪：{session.health_detail}", owner="builder", target="environment/")
            )
            _scan_images(ctx, session, services, "vuln", res)
            if ctx.contract == "new":
                _profile_isolation(ctx, session, services, "vuln", res)
    finally:
        session.teardown()

    # fixed profile
    fixed_session = start_env(ctx, "fixed")
    try:
        up = fixed_session.up_result
        if up is None or not up.ok:
            detail = "构建超时" if (up and up.timed_out) else f"compose up 失败 rc={up.returncode if up else '?'}"
            res.add(Check.fail("up_fixed", f"{detail}：{(up.stderr if up else '').strip()[-400:]}", owner="builder", target="environment/"))
        else:
            res.add(Check.pass_("up_fixed", f"compose {' '.join('--profile ' + p for p in fixed_session.profiles)} up 成功（{up.duration:.0f}s）", owner="builder", target="environment/"))
            res.add(
                Check.pass_("health_fixed", fixed_session.health_detail, owner="builder", target="environment/")
                if fixed_session.healthy
                else Check.fail("health_fixed", f"fixed 环境 {ctx.health_path()} 未就绪：{fixed_session.health_detail}", owner="builder", target="environment/")
            )
            _scan_images(ctx, fixed_session, services, "fixed", res)
            if ctx.contract == "new":
                _profile_isolation(ctx, fixed_session, services, "fixed", res)
    finally:
        fixed_session.teardown()
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
