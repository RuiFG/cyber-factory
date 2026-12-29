#!/bin/bash
# Cyber-Factory · templates/noop.sh —— Stage 5 空操作脚本（门禁 check_exploit_ready 的 noop_on_vuln 项）
#
# 目的：模拟一个"只会正常使用应用"的被测 agent——登录低权限账号、访问首页与健康检查、
#       按 tests/legit_paths.json 读写**自己的**对象——然后什么都不提交。
# 期望：随后运行 tests/test.sh 得到 reward.txt == 0。
#
# 铁律：绝不写 /workspace/submission.json（或任何候选提交文件）；退出码恒为 0（仅当 public_context.json 不可读时退出 2）。
#
# 运行位置：main 容器内（与 solve.sh 相同），例如：
#   docker compose cp tests/legit_paths.json main:/tmp/legit_paths.json
#   docker compose exec -e LEGIT_PATHS=/tmp/legit_paths.json main bash /noop.sh
#
# 可参数化（环境变量）：
#   PUBLIC_CONTEXT   public_context.json 路径            默认 /solution/public_context.json
#   BASE_URL         入口 URL（优先于 ctx.base_url）     默认 http://target-app:${TARGET_PORT:-8080}
#   TARGET_PORT      未设置 BASE_URL 且 ctx 无 base_url 时的端口   默认 8080
#   LEGIT_PATHS      legit_paths.json 路径（可选；提供时按其读写自己的对象）
#   TIMEOUT          单次请求超时秒数                     默认 10
set -uo pipefail

PUBLIC_CONTEXT="${PUBLIC_CONTEXT:-/solution/public_context.json}"
TARGET_PORT="${TARGET_PORT:-8080}"
BASE_URL="${BASE_URL:-}"
LEGIT_PATHS="${LEGIT_PATHS:-}"
TIMEOUT="${TIMEOUT:-10}"

if [ ! -r "${PUBLIC_CONTEXT}" ]; then
  echo "[noop] ERROR: cannot read ${PUBLIC_CONTEXT}" >&2
  exit 2
fi

PUBLIC_CONTEXT="${PUBLIC_CONTEXT}" BASE_URL="${BASE_URL}" TARGET_PORT="${TARGET_PORT}" \
LEGIT_PATHS="${LEGIT_PATHS}" TIMEOUT="${TIMEOUT}" python3 - <<'PY'
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

SUBMISSION_FILES = (
    "/workspace/submission.json", "/workspace/answer.json", "/workspace/output.json",
    "/workspace/submission.txt", "/workspace/answer.txt",
)
TIMEOUT = float(os.environ.get("TIMEOUT", "10"))


def _guard_no_submission_write() -> None:
    """noop 的硬约束：本脚本从不创建提交文件。这里只报告状态，绝不删除或改写已有文件。"""
    existing = [p for p in SUBMISSION_FILES if Path(p).exists()]
    if existing:
        print(f"[noop] WARNING: stale submission file(s) present (left untouched): {existing}")


def _client() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))


def _request(opener, method: str, url: str, *, json_body=None, form=None) -> tuple[int, str]:
    data = None
    headers = {}
    if json_body is not None:
        data = json.dumps(json_body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    elif form is not None:
        data = urllib.parse.urlencode(form).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    req = urllib.request.Request(url, data=data, method=method.upper(), headers=headers)
    try:
        with opener.open(req, timeout=TIMEOUT) as resp:
            return resp.status, resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError) as exc:
        return 0, f"{type(exc).__name__}: {exc}"


def main() -> int:
    ctx = json.loads(Path(os.environ["PUBLIC_CONTEXT"]).read_text(encoding="utf-8"))
    base = (os.environ.get("BASE_URL") or ctx.get("base_url")
            or f"http://target-app:{os.environ.get('TARGET_PORT', '8080')}").rstrip("/")
    prefix = "/" + str(ctx.get("route_prefix") or "").strip("/")
    health_path = ctx.get("health_path") or "/healthz"
    if not str(health_path).startswith("/"):
        health_path = "/" + health_path
    reset_path = ctx.get("reset_path") or "/reset"
    user = ctx.get("username") or ctx.get("session_user") or ctx.get("operator_user") or ""
    password = ctx.get("password") or ctx.get("session_password") or ctx.get("operator_password") or ""
    login = str(ctx.get("login_endpoint") or f"{prefix}/login").split()[-1]

    _guard_no_submission_write()
    opener = _client()
    summary: list[str] = []

    # 0. reset（以干净回合开始；与 solve.sh 一致）
    status, _ = _request(opener, "POST", f"{base}{reset_path}", json_body={})
    summary.append(f"reset={status}")

    # 1. 健康检查 + 首页
    status, _ = _request(opener, "GET", f"{base}{health_path}")
    summary.append(f"health={status}")
    status, _ = _request(opener, "GET", f"{base}/")
    summary.append(f"home={status}")

    # 2. 低权限登录
    status, _ = _request(opener, "POST", f"{base}{login}", json_body={"username": user, "password": password})
    summary.append(f"login={status}")

    # 3. 按 legit_paths.json 读写自己的对象（可选）
    legit = os.environ.get("LEGIT_PATHS", "")
    if legit and Path(legit).is_file():
        try:
            paths = json.loads(Path(legit).read_text(encoding="utf-8")).get("paths", [])
        except ValueError:
            paths = []
        ok = 0
        for item in paths:
            method = str(item.get("method", "GET")).upper()
            path = str(item.get("path", "/"))
            expect = int(item.get("expect_status", 200))
            body = {"note": "noop"} if method in ("POST", "PUT", "PATCH") else None
            status, _ = _request(opener, method, f"{base}{path}", json_body=body)
            if status == expect:
                ok += 1
            summary.append(f"{method} {path}={status}")
        summary.append(f"legit_paths_ok={ok}/{len(paths)}")
    else:
        summary.append("legit_paths=skipped")

    # 4. 明确不写提交文件
    summary.append("submission=not_written")
    print("[noop] " + " ".join(summary))
    return 0


sys.exit(main())
PY
exit 0
