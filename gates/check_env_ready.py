"""§8 · check_env_ready —— Stage 4 Builder 产物验收（Docker）。

判定：``docker compose -p <prefix><task_id> --profile vuln up -d --build`` 在 build_timeout_sec 内健康；
``/healthz`` 200；``--profile fixed`` 同样健康；镜像内无 ``.git``、``fix.diff``、``tests/``、``solution/``。
Docker 不可用 → 退出码 2。compose 缺 ``main`` 服务按缺陷计（对应现有 22 题）。
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from gates.common import (
    Check,
    GateResult,
    TaskContext,
    docker_available,
)
from gates.runtime import docker_check, start_env

NAME = "check_env_ready"
STAGE = "built"
NEEDS_DOCKER = True
MODES = ("work", "package")
OWNER_DEFAULT = "environment/"

IMAGE_FORBIDDEN = [".git", "fix.diff", "tests", "solution"]
FIND_SCRIPT = (
    "for d in /tests /solution /.git /fix.diff; do [ -e \"$d\" ] && echo \"TOP:$d\"; done; "
    "find / -xdev \\( -name .git -o -name fix.diff \\) -not -path '/proc/*' 2>/dev/null | head -20; exit 0"
)


def _services(compose_file: Path) -> dict[str, Any]:
    try:
        data = yaml.safe_load(compose_file.read_text(encoding="utf-8", errors="replace")) or {}
    except Exception:  # noqa: BLE001 - yaml 缺失或语法错误
        try:
            import json

            data = json.loads(compose_file.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            data = {}
    svc = data.get("services") if isinstance(data, dict) else None
    return svc if isinstance(svc, dict) else {}


def _profile_services(services: dict[str, Any], profile: str) -> list[str]:
    out = []
    for name, spec in services.items():
        profs = (spec or {}).get("profiles") or []
        if profile in profs:
            out.append(name)
    return out


def _active_services(services: dict[str, Any], profile: str) -> list[str]:
    """当前 profile 下会启动的服务（无 profile 的服务始终启动）。"""
    return [n for n, spec in services.items() if not (spec or {}).get("profiles") or profile in (spec or {}).get("profiles") or []]


def _scan_images(ctx: TaskContext, session, services: dict[str, Any], profile: str, res: GateResult) -> None:
    for svc in _active_services(services, profile):
        if svc == "main" or svc.startswith("target"):
            _image_clean(ctx, session, f"{svc}" if profile == "vuln" else f"{svc}@{profile}", res)


def _image_clean(ctx: TaskContext, session, label: str, res: GateResult) -> None:
    service = label.split("@")[0]
    result = ctx.in_container(service, ["sh", "-c", FIND_SCRIPT], timeout=300, compose_file=session.compose_file,
                              project_suffix=session.suffix, profile=(label.split("@")[1] if "@" in label else None))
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
            else Check.fail("fixed_profile_declared", "新契约要求 docker-compose.yaml 声明 fixed profile（§6.5）", owner="builder", target="environment/docker-compose.yaml")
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
    else:
        res.add(Check.skip("fixed_profile_declared", "旧契约：fixed profile 为 §6.5 新增要求，单列为版本差异", owner="builder"))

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
            res.add(Check.pass_("up_vuln", f"compose --profile vuln up 成功（{session.up_result.duration:.0f}s）", owner="builder", target="environment/"))
            res.add(
                Check.pass_("health_vuln", session.health_detail, owner="builder", target="environment/")
                if session.healthy
                else Check.fail("health_vuln", f"{ctx.health_path()} 未就绪：{session.health_detail}", owner="builder", target="environment/")
            )
            if "main" in services:
                _scan_images(ctx, session, services, "vuln", res)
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
            res.add(Check.pass_("up_fixed", f"compose --profile fixed up 成功（{up.duration:.0f}s）", owner="builder", target="environment/"))
            res.add(
                Check.pass_("health_fixed", fixed_session.health_detail, owner="builder", target="environment/")
                if fixed_session.healthy
                else Check.fail("health_fixed", f"fixed 环境 {ctx.health_path()} 未就绪：{fixed_session.health_detail}", owner="builder", target="environment/")
            )
            _scan_images(ctx, fixed_session, services, "fixed", res)
    finally:
        fixed_session.teardown()
    return res.finalize(OWNER_DEFAULT)


def main(argv: list[str] | None = None) -> int:
    from gates.run import cli_main

    return cli_main(NAME, argv)


if __name__ == "__main__":
    raise SystemExit(main())
