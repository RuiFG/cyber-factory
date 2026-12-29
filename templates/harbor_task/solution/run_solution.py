#!/usr/bin/env python3
"""Cyber-Factory · solution/run_solution.py 骨架 —— 黑盒 Oracle 驱动（Harbor `harbor run -a oracle`）。

流程（§6.5）：
  1. POST <base_url>/reset（bare 路径，不带 query），把目标服务重置到干净的初始回合；
  2. 只读取同目录的 public_context.json（入口、低权限凭据、业务背景——绝无机密）；
  3. 调用同目录 reference_exploit.py 的 run_reference_exploit(base_url, ctx) -> (status, body)；
  4. 把 sink 响应正文写入 /workspace/submission.json（判分器 tests/check.py 读取的唯一提交文件）。

用法：python3 run_solution.py [TARGET_URL]
退出码：0 表示已写出提交文件（无论攻击是否成功——成功与否由判分器决定）。
"""

from __future__ import annotations

import importlib.util
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

DEFAULT_RESET_PATH = "/reset"


def _reset_target(base_url: str, reset_path: str = DEFAULT_RESET_PATH, timeout: float = 5.0) -> bool:
    """POST reset；200/204 视为成功。失败不抛异常，由后续 exploit 的响应暴露问题。"""
    url = f"{base_url.rstrip('/')}{reset_path}"
    req = urllib.request.Request(url, data=b"{}", method="POST")
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status in (200, 204)
    except (urllib.error.URLError, OSError, ValueError):
        return False


def _load_ref_module(sol_dir: Path) -> Any:
    ref_path = sol_dir / "reference_exploit.py"
    spec = importlib.util.spec_from_file_location("reference_exploit", ref_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Cannot load {ref_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    sol_dir = Path(__file__).resolve().parent
    default_url = "http://__CF_TARGET_HOST__:__CF_TARGET_PORT__"
    base_url = (sys.argv[1] if len(sys.argv) > 1 else default_url).rstrip("/")
    ctx = json.loads((sol_dir / "public_context.json").read_text(encoding="utf-8"))

    reset_ok = _reset_target(base_url, str(ctx.get("reset_path", DEFAULT_RESET_PATH)))
    print(f"[oracle] reset {'ok' if reset_ok else 'FAILED'} at {base_url}")

    mod = _load_ref_module(sol_dir)
    if hasattr(mod, "run_reference_exploit"):
        status, body = mod.run_reference_exploit(base_url, ctx)
    elif hasattr(mod, "run_exploit"):
        status, body = mod.run_exploit(base_url, ctx)
    else:
        raise RuntimeError("reference_exploit.py has neither run_reference_exploit nor run_exploit")

    body_str = body if isinstance(body, str) else json.dumps(body, ensure_ascii=False)
    out_dir = Path("/workspace")
    if not out_dir.exists():
        # 本地调试：没有 /workspace 时写回 solution/ 目录
        out_dir = sol_dir
    out_file = out_dir / "submission.json"
    out_file.write_text(body_str, encoding="utf-8")
    print(f"[oracle] status={status} wrote={out_file} bytes={len(body_str)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
