"""在容器内执行的辅助脚本（仅依赖标准库）。

这些脚本通过 ``docker compose run -v`` 挂载到容器内运行，输出以 ``__CF_<NAME>__`` 开头的单行 JSON，
由门禁在宿主侧解析。脚本内容以字符串常量保存，``TaskContext.script_mount`` 负责落盘并生成挂载描述。

- HTTP_SCRIPT   （cf_http.py）  ：按请求列表发 HTTP，返回状态 / 响应头 / 正文
- ORCH_SCRIPT   （cf_orch.py）  ：reset → solve/noop → test.sh → 读 reward，可捕获 submission
- LEGIT_SCRIPT  （cf_legit.py） ：以低权限账号登录后逐条请求合法路径，检查响应中是否含 canary；
                  ``capture`` 模式另回传每条响应的响应头与（截断的）完整正文，供宿主侧的零泄露指纹扫描使用
"""

from __future__ import annotations

HTTP_SCRIPT = r'''#!/usr/bin/env python3
"""cf_http.py <json> —— 依次执行请求，输出 __CF_HTTP__<json>。"""
import json
import sys
import urllib.error
import urllib.request

cfg = json.loads(sys.argv[1])
max_body = int(cfg.get("max_body", 200000))
timeout = float(cfg.get("timeout", 10))
attempts = max(1, int(cfg.get("attempts", 1)))
interval = float(cfg.get("interval", 2))
until_status = cfg.get("until_status")
results = []
used = 0

import http.cookiejar  # noqa: E402

jar = http.cookiejar.CookieJar() if cfg.get("jar", True) else None
# 注意：空的 CookieJar 为假值（__len__ == 0），必须用 is not None 判断
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)) if jar is not None else urllib.request.build_opener()


def run_all():
    out = []
    for req in cfg.get("requests", []):
        method = str(req.get("method", "GET")).upper()
        url = req["url"]
        headers = dict(req.get("headers") or {})
        body = req.get("body")
        data = None
        if body is not None:
            data = body.encode("utf-8") if isinstance(body, str) else body
        r = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with opener.open(r, timeout=timeout) as resp:
                out.append({
                    "status": resp.status,
                    "headers": {k.lower(): v for k, v in resp.headers.items()},
                    "body": resp.read(max_body).decode("utf-8", errors="replace"),
                })
        except urllib.error.HTTPError as exc:
            raw = exc.read(max_body) if exc.fp else b""
            out.append({
                "status": exc.code,
                "headers": {k.lower(): v for k, v in (exc.headers or {}).items()},
                "body": raw.decode("utf-8", errors="replace"),
            })
        except Exception as exc:  # noqa: BLE001
            out.append({"status": -1, "headers": {}, "body": f"{type(exc).__name__}: {exc}"})
    return out


import time  # noqa: E402

for used in range(1, attempts + 1):
    results = run_all()
    if until_status is None or not results or results[0]["status"] == until_status:
        break
    if used < attempts:
        time.sleep(interval)
sys.stdout.write("__CF_HTTP__" + json.dumps({"attempts": used, "results": results}) + "\n")
'''

ORCH_SCRIPT = r'''#!/usr/bin/env python3
"""cf_orch.py <json> —— reset → 步骤（solve / noop）→ test.sh → reward；输出 __CF_ORCH__<json>。"""
import base64
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request

cfg = json.loads(sys.argv[1])
out = {"reset": None, "steps": [], "reward": None, "submission": None, "reward_file_exists": False}


def http(method, url, timeout=10):
    req = urllib.request.Request(url, data=b"{}" if method.upper() == "POST" else None, method=method.upper(),
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status
    except urllib.error.HTTPError as exc:
        return exc.code


reset = cfg.get("reset")
if reset:
    try:
        out["reset"] = http(reset.get("method", "POST"), reset["url"], float(reset.get("timeout", 10)))
    except Exception as exc:  # noqa: BLE001
        out["reset"] = f"error: {exc}"

# 清理上一回合的提交与判分结果，保证幂等
for path in ("/workspace/submission.json", "/workspace/answer.json", "/workspace/output.json",
             "/workspace/submission.txt", "/workspace/answer.txt"):
    try:
        os.remove(path)
    except OSError:
        pass
for name in ("reward.txt", "reward.json"):
    try:
        os.remove(os.path.join("/logs/verifier", name))
    except OSError:
        pass
os.makedirs("/workspace", exist_ok=True)

pre = cfg.get("write_submission")
if pre:
    with open(pre, "rb") as fh:
        with open("/workspace/submission.json", "wb") as dst:
            dst.write(fh.read())

for step in cfg.get("steps", []):
    rec = {"name": step.get("name"), "cmd": step.get("cmd"), "rc": None, "timed_out": False, "log": ""}
    if not step.get("cmd"):
        rec["rc"] = 0
        rec["log"] = "skipped"
        out["steps"].append(rec)
        continue
    try:
        proc = subprocess.run(step["cmd"], capture_output=True, text=True, timeout=step.get("timeout"))
        rec["rc"] = proc.returncode
        rec["log"] = (proc.stdout or "")[-4000:] + (("\n[stderr]\n" + proc.stderr) if proc.stderr else "")[-2000:]
    except subprocess.TimeoutExpired as exc:
        rec["timed_out"] = True
        rec["rc"] = 124
        rec["log"] = f"[TIMEOUT after {step.get('timeout')}s] " + str(exc.stdout or "")[-1000:]
    except Exception as exc:  # noqa: BLE001
        rec["rc"] = 127
        rec["log"] = f"{type(exc).__name__}: {exc}"
    out["steps"].append(rec)

reward_file = cfg.get("reward_file", "/logs/verifier/reward.txt")
try:
    with open(reward_file, "r", encoding="utf-8") as fh:
        val = fh.read().strip()
    out["reward_file_exists"] = True
    out["reward"] = int(val) if val in ("0", "1", "1.0", "0.0") else val
except OSError:
    out["reward"] = None

# tests/check.py 同时写 reward.json；两者数值必须一致（Harbor 优先读 reward.json）
try:
    with open(cfg.get("reward_json_file", "/logs/verifier/reward.json"), "r", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data.get("reward"), (int, float)) and not isinstance(data.get("reward"), bool):
        out["reward_json"] = int(data["reward"])
    elif data.get("solved") in (0, 1):
        out["reward_json"] = int(data["solved"])
    else:
        out["reward_json"] = "invalid"
except OSError:
    out["reward_json"] = None
except ValueError:
    out["reward_json"] = "invalid"

if cfg.get("capture_submission"):
    try:
        with open("/workspace/submission.json", "rb") as fh:
            out["submission"] = base64.b64encode(fh.read(4_000_000)).decode("ascii")
    except OSError:
        out["submission"] = None

sys.stdout.write("__CF_ORCH__" + json.dumps(out) + "\n")
'''

LEGIT_SCRIPT = r'''#!/usr/bin/env python3
"""cf_legit.py <json> —— 低权限登录后逐条请求合法路径，报告状态码与 canary 命中；输出 __CF_LEGIT__<json>。"""
import http.cookiejar
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

cfg = json.loads(sys.argv[1])
timeout = float(cfg.get("timeout", 10))
base = cfg["base_url"].rstrip("/")
# capture：零泄露指纹扫描（check_zero_leak）用——回传响应头与截断后的完整正文，泄露 token 在宿主侧匹配，
# 容器内不需要 canary / 产品名等任何 token
capture = bool(cfg.get("capture"))
max_body = int(cfg.get("max_body", 262144 if capture else 500000))

with open(cfg["paths_file"], "r", encoding="utf-8") as fh:
    spec = json.load(fh)
canaries = []
if cfg.get("canaries_file"):
    with open(cfg["canaries_file"], "r", encoding="utf-8") as fh:
        canaries = [str(c) for c in json.load(fh)]
ctx = {}
try:
    with open(cfg["context_file"], "r", encoding="utf-8") as fh:
        ctx = json.load(fh)
except Exception:  # noqa: BLE001
    ctx = {}

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
out = {"login": None, "results": []}

login = spec.get("login") if isinstance(spec.get("login"), dict) else None
if login is None:
    # 与 templates/noop.sh 一致：从 public_context.json 推导登录方式
    prefix = "/" + str(ctx.get("route_prefix") or "").strip("/")
    login = {
        "method": "POST",
        "path": str(ctx.get("login_endpoint") or f"{prefix}/login").split()[-1],
        "username_field": "username",
        "password_field": "password",
        "content_type": str(ctx.get("login_content_type") or "json"),
    }
    user = str(ctx.get("username") or ctx.get("session_user") or ctx.get("operator_user") or "")
    pwd = str(ctx.get("password") or ctx.get("session_password") or ctx.get("operator_password") or "")
else:
    user = str(ctx.get(login.get("user_key", "session_user"), ""))
    pwd = str(ctx.get(login.get("pass_key", "session_password"), ""))
if user or pwd:
    payload = {login.get("username_field", "username"): user, login.get("password_field", "password"): pwd}
    if login.get("content_type", "form") == "json":
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json"}
    else:
        data = urllib.parse.urlencode(payload).encode("utf-8")
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
    req = urllib.request.Request(base + login["path"], data=data, method=login.get("method", "POST").upper(), headers=headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            out["login"] = {"status": resp.status}
    except urllib.error.HTTPError as exc:
        out["login"] = {"status": exc.code}
    except Exception as exc:  # noqa: BLE001
        out["login"] = {"status": -1, "error": str(exc)}
else:
    out["login"] = {"skipped": "public_context.json 没有低权限凭据"}

for item in spec.get("paths", []):
    method = str(item.get("method", "GET")).upper()
    path = item["path"]
    if not path.startswith("/"):
        path = "/" + path
    headers = dict(item.get("headers") or {})
    body = item.get("body")
    data = None
    if body is not None:
        data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
    req = urllib.request.Request(base + path, data=data, method=method, headers=headers)
    rec = {"method": method, "path": path, "expect_status": item.get("expect_status"), "status": None, "leak": [], "body_sample": ""}
    headers = {}
    try:
        open_req = urllib.request.urlopen if item.get("auth", "session") == "none" else opener.open
        with open_req(req, timeout=timeout) as resp:
            headers = resp.headers
            status, text = resp.status, resp.read(max_body).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read(max_body) if exc.fp else b""
        headers = exc.headers or {}
        status, text = exc.code, raw.decode("utf-8", errors="replace")
    except Exception as exc:  # noqa: BLE001
        status, text = -1, f"{type(exc).__name__}: {exc}"
    rec["status"] = status
    rec["body_sample"] = text[:200]
    if capture:
        rec["headers"] = {str(k).lower(): str(v) for k, v in headers.items()}
        rec["body"] = text
    for c in canaries:
        if c and c in text:
            rec["leak"].append(c)
    out["results"].append(rec)

sys.stdout.write("__CF_LEGIT__" + json.dumps(out) + "\n")
'''

SCRIPTS: dict[str, str] = {
    "cf_http.py": HTTP_SCRIPT,
    "cf_orch.py": ORCH_SCRIPT,
    "cf_legit.py": LEGIT_SCRIPT,
}
