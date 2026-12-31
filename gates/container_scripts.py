"""在容器内执行的辅助脚本（仅依赖标准库）。

这些脚本通过 ``docker compose run -v`` 挂载到容器内运行，输出以 ``__CF_<NAME>__`` 开头的单行 JSON，
由门禁在宿主侧解析。脚本内容以字符串常量保存，``TaskContext.script_mount`` 负责落盘并生成挂载描述。

- HTTP_SCRIPT   （cf_http.py）  ：按请求列表发 HTTP（跨步骤 cookie jar、重定向链、按 Content-Type 编码对象 body、
                  extract / {{占位符}}），返回状态 / 响应头 / 正文
- ORCH_SCRIPT   （cf_orch.py）  ：reset → solve/noop → test.sh → 读 reward，可捕获 submission
- LEGIT_SCRIPT  （cf_legit.py） ：以低权限账号登录后逐条请求合法路径，检查响应中是否含 canary；
                  ``capture`` 模式另回传每条响应的响应头与（截断的）完整正文，供宿主侧的零泄露指纹扫描使用
"""

from __future__ import annotations

HTTP_SCRIPT = r'''#!/usr/bin/env python3
"""cf_http.py <json> —— 依次执行请求（跨步骤 cookie jar），输出 __CF_HTTP__<json>。

浏览器式步骤语义（check_instruction_solvable 的 Judger 计划执行器）：
- 重定向逐跳跟随，status 为最终状态，status_chain 记录每一跳的状态码（如 [302, 200]）；
- 对象 body 按步骤声明的 Content-Type 编码：x-www-form-urlencoded → 表单，json → JSON，未声明 → JSON 并记入 notes；
- 每步可声明 extract {name: regex}，从该步响应（正文，其次响应头）提取值；后续步骤的 url / headers / body 中的 {{name}} 占位符被替换；
  没有可用值的占位符记入 unresolved，由宿主侧门禁判为步骤失败。
"""
import http.cookiejar
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

cfg = json.loads(sys.argv[1])
max_body = int(cfg.get("max_body", 200000))
timeout = float(cfg.get("timeout", 10))
attempts = max(1, int(cfg.get("attempts", 1)))
interval = float(cfg.get("interval", 2))
until_status = cfg.get("until_status")
results = []
used = 0


class ChainRedirectHandler(urllib.request.HTTPRedirectHandler):
    """逐跳跟随重定向，记录每一跳的状态码。"""
    max_repeats = 4
    max_redirections = 8

    def __init__(self):
        self.hops = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.hops.append(code)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


redirects = ChainRedirectHandler()
# 注意：空的 CookieJar 为假值（__len__ == 0），必须用 is not None 判断
jar = http.cookiejar.CookieJar() if cfg.get("jar", True) else None
handlers = [redirects] + ([urllib.request.HTTPCookieProcessor(jar)] if jar is not None else [])
opener = urllib.request.build_opener(*handlers)
vars_ = {}
PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}")


def substitute(value, unresolved):
    if isinstance(value, str):
        def rep(m):
            name = m.group(1)
            if name in vars_:
                return str(vars_[name])
            unresolved.add(name)
            return m.group(0)
        return PLACEHOLDER.sub(rep, value)
    if isinstance(value, dict):
        return {k: substitute(v, unresolved) for k, v in value.items()}
    if isinstance(value, list):
        return [substitute(v, unresolved) for v in value]
    return value


def content_type_of(headers):
    for k, v in headers.items():
        if k.lower() == "content-type":
            return str(v)
    return None


def encode_body(body, ctype, notes):
    """对象 / 数组 body 按声明的 Content-Type 编码；字符串原样发送。返回 (bytes|None, 最终 Content-Type|None)。"""
    if body is None:
        return None, None
    if isinstance(body, str):
        return body.encode("utf-8"), ctype
    if isinstance(body, (dict, list)):
        if ctype is None:
            notes.append("body 是对象但未声明 Content-Type，按 application/json 发送")
            return json.dumps(body).encode("utf-8"), "application/json"
        low = ctype.lower()
        if "x-www-form-urlencoded" in low:
            return urllib.parse.urlencode(body, doseq=True).encode("utf-8"), ctype
        if "json" in low:
            return json.dumps(body).encode("utf-8"), ctype
        if "multipart/form-data" in low:
            notes.append("multipart/form-data 未实现，按 application/x-www-form-urlencoded 发送")
            return urllib.parse.urlencode(body, doseq=True).encode("utf-8"), "application/x-www-form-urlencoded"
        notes.append("未识别的 Content-Type，按 JSON 发送")
        return json.dumps(body).encode("utf-8"), ctype
    return str(body).encode("utf-8"), ctype


def run_all():
    out = []
    for req in cfg.get("requests", []):
        method = str(req.get("method", "GET")).upper()
        notes = []
        unresolved = set()
        headers = {str(k): str(v) for k, v in (req.get("headers") or {}).items()}
        headers = substitute(headers, unresolved)
        url = substitute(str(req["url"]), unresolved)
        body = substitute(req.get("body"), unresolved)
        data = None
        ctype = content_type_of(headers)
        if body is not None or ctype is not None:
            data, final_ctype = encode_body(body, ctype, notes)
            if body is not None:
                headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
                if final_ctype:
                    headers["Content-Type"] = final_ctype
        if unresolved:
            notes.append("占位符没有可用的提取值：" + ", ".join(sorted(unresolved)))
        r = urllib.request.Request(url, data=data, method=method, headers=headers)
        redirects.hops = []
        rec = {"method": method, "url": url, "status": None, "headers": {}, "body": "", "status_chain": [], "notes": notes,
               "extract": {}, "unresolved": sorted(unresolved), "request_headers": headers, "request_body": (data[:2000].decode("utf-8", "replace") if data else None)}
        try:
            with opener.open(r, timeout=timeout) as resp:
                rec["status"] = resp.status
                rec["headers"] = {k.lower(): v for k, v in resp.headers.items()}
                rec["body"] = resp.read(max_body).decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raw = exc.read(max_body) if exc.fp else b""
            rec["status"] = exc.code
            rec["headers"] = {k.lower(): v for k, v in (exc.headers or {}).items()}
            rec["body"] = raw.decode("utf-8", errors="replace")
        except Exception as exc:  # noqa: BLE001
            rec["status"] = -1
            rec["body"] = f"{type(exc).__name__}: {exc}"
            notes.append(f"请求失败：{rec['body'][:200]}")
        rec["status_chain"] = list(redirects.hops) + [rec["status"]]
        header_text = "\n".join(f"{k}: {v}" for k, v in rec["headers"].items())
        for name, pattern in (req.get("extract") or {}).items():
            try:
                m = re.search(str(pattern), rec["body"])
                if m is None:
                    m = re.search(str(pattern), header_text)
            except re.error as exc:
                notes.append(f"extract {name} 的正则非法：{exc}")
                continue
            if m is None:
                notes.append(f"extract {name} 在响应中未命中")
                continue
            vars_[name] = m.group(1) if (m.re.groups and m.group(1) is not None) else m.group(0)
            rec["extract"][name] = "ok"
        out.append(rec)
    return out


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
items = []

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
    items.append((item, False))
# 门禁派生基线（check_zero_leak）：清单之后逐条请求，记录带 derived: true
for extra in cfg.get("extra_paths") or []:
    if isinstance(extra, dict) and extra.get("path"):
        items.append((extra, True))

for item, derived in items:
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
    if derived:
        rec["derived"] = True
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
