"""门禁子进程超时与镜像内扫描的回归测试（校准批次 CVE-2024-36399 暴露的两个缺陷）。

1. ``run_cmd`` 超时后必须结束**整棵**进程树：Windows 上 ``subprocess.run(timeout=…)`` 只 kill 直接子进程，再 ``communicate()``
   等管道关闭；``docker compose`` 拉起的 ``docker-compose.exe`` 插件继承 stdout / stderr 句柄，直接子进程死后插件仍握着管道，
   门禁整体卡到 ``orchestrator.gate_timeout_sec``。
2. ``check_env_ready`` 的镜像内扫描必须用 ``--entrypoint sh`` 覆盖被测服务镜像的 ENTRYPOINT：s6 / nginx / 重启循环类入口
   不执行 ``compose run <service> sh -c …`` 里的命令，而是启动整个服务。
"""

from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

from gates import check_env_ready
from gates.common import CmdResult, run_cmd, run_in_container


def _pid_alive(pid: int) -> bool:
    if os.name == "nt":
        import ctypes

        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not handle:
            return False
        kernel32.CloseHandle(handle)
        return True
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def test_run_cmd_normal_output_and_exit_code() -> None:
    r = run_cmd([sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"], timeout=30)
    assert r.returncode == 3 and not r.timed_out
    assert "out" in r.stdout and "err" in r.stderr


def test_run_cmd_stdin_str_and_bytes() -> None:
    assert "hello" in run_cmd([sys.executable, "-c", "print(input())"], timeout=30, stdin="hello\n").stdout
    assert "bytes" in run_cmd([sys.executable, "-c", "print(input())"], timeout=30, stdin=b"bytes\n").stdout


def test_run_cmd_missing_command() -> None:
    r = run_cmd(["definitely-not-a-command-xyz"])
    assert r.returncode == 127 and "command not found" in r.stderr


def test_run_cmd_timeout_kills_process_tree(tmp_path: Path) -> None:
    """孙进程继承 stdout / stderr 句柄时，超时仍必须按时返回并结束孙进程。"""
    pid_file = tmp_path / "grandchild.pid"
    grandchild = f"import time, pathlib; pathlib.Path({str(pid_file)!r}).write_text(str(__import__('os').getpid())); time.sleep(120)"
    parent = f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {grandchild!r}]); time.sleep(120)"
    started = time.monotonic()
    r = run_cmd([sys.executable, "-c", parent], timeout=3)
    elapsed = time.monotonic() - started
    assert r.timed_out and r.returncode == 124
    assert "[TIMEOUT after 3s]" in r.stderr
    assert elapsed < 40, f"超时后应很快返回，实际 {elapsed:.1f}s"
    deadline = time.monotonic() + 10
    grandchild_pid = None
    while time.monotonic() < deadline and not pid_file.exists():
        time.sleep(0.2)
    if pid_file.exists():
        grandchild_pid = int(pid_file.read_text().strip() or 0)
        while time.monotonic() < deadline and grandchild_pid and _pid_alive(grandchild_pid):
            time.sleep(0.3)
        assert not (grandchild_pid and _pid_alive(grandchild_pid)), f"孙进程 {grandchild_pid} 未被结束"


def test_run_in_container_entrypoint_overrides_image_entrypoint(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def fake_compose(project, args, timeout, profile=None, compose_file=None, env=None, stdin=None) -> CmdResult:
        seen["args"] = list(args)
        return CmdResult(list(args), 0, "", "", 0.0, False)

    monkeypatch.setattr("gates.common.compose", fake_compose)
    run_in_container("cf-x", "target-app", ["-c", "echo hi"], timeout=5, entrypoint="sh", env={"K": "V"}, workdir="/w")
    args = seen["args"]
    assert args[:5] == ["run", "--rm", "--no-deps", "-T", "-e"] or args[:4] == ["run", "--rm", "--no-deps", "-T"]
    assert "--entrypoint" in args and args[args.index("--entrypoint") + 1] == "sh"
    # --entrypoint 必须出现在服务名之前（compose run 的全局选项）
    assert args.index("--entrypoint") < args.index("target-app")
    assert args[args.index("target-app") + 1:] == ["-c", "echo hi"]

    seen.clear()
    run_in_container("cf-x", "main", "bash -c true", timeout=5)
    assert "--entrypoint" not in seen["args"]


def test_image_clean_scan_overrides_entrypoint(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[dict[str, object]] = []

    class _Ctx:
        def in_container(self, service, cmd, timeout, **kwargs):
            calls.append({"service": service, "cmd": list(cmd), "timeout": timeout, **kwargs})
            return CmdResult([], 0, "", "", 0.0, False)

    class _Session:
        compose_file = Path("docker-compose.yaml")
        suffix = ""
        profiles = ["vuln"]

    res = check_env_ready.GateResult(check_env_ready.NAME, check_env_ready.STAGE, task_id="t", task_dir=".", mode="work", contract="new")
    check_env_ready._image_clean(_Ctx(), _Session(), "target-app@fixed", res)  # type: ignore[arg-type]
    assert len(calls) == 1
    assert calls[0]["entrypoint"] == "sh"
    assert calls[0]["cmd"][0] == "-c" and "fix.diff" in calls[0]["cmd"][1]
    assert calls[0]["timeout"] == 300
