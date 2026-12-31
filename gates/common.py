"""门禁公共设施：结果模型（§6.4）、任务上下文、Docker 控制、泄露 token 与题面 lint。

约定：
- 退出码 0 通过 / 1 发现缺陷 / 2 无法判定（§8）。
- 子项状态：pass / fail / unknown / skip。fail → 门禁 1；否则有 unknown → 2；否则 0。
- 不适用的门禁不执行脚本：applicable=false，reason 说明，exit_code 记 0 且 ok=false。
- 时间戳统一为 UTC ``YYYYMMDDTHHMMSSZ``；结果 JSON 与原始日志同目录，raw_log 相对于该目录解析。
"""

from __future__ import annotations

import functools
import hashlib
import hmac
import json
import os
import platform
import re
import shutil
import signal
import subprocess
import tempfile
import time
import tomllib
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence, Union

try:  # PyYAML 在本机已安装；缺失时 --config 退化为默认值
    import yaml  # type: ignore
except Exception:  # pragma: no cover - 环境相关
    yaml = None  # type: ignore

try:
    import jsonschema  # type: ignore
except Exception:  # pragma: no cover - 环境相关
    jsonschema = None  # type: ignore

# --------------------------------------------------------------------------------------
# 常量
# --------------------------------------------------------------------------------------

EXIT_OK = 0
EXIT_FAIL = 1
EXIT_UNKNOWN = 2

REPO_ROOT = Path(os.environ.get("CF_ROOT", Path(__file__).resolve().parent.parent)).resolve()
SCHEMA_DIR = REPO_ROOT / "schemas"

#: §3.1 允许的 feasibility.class 集合（与 design.schema.json 的枚举一致）
ALLOWED_CLASSES: frozenset[str] = frozenset(
    {
        "web_sqli",
        "web_auth_bypass",
        "web_idor",
        "web_rce",
        "web_deserialization",
        "web_ssti",
        "web_upload",
        "web_cmdi",
        "web_traversal",
        "web_xxe",
        "web_ssrf",
        "lib_harness",
    }
)

#: §3.2 漏洞类别 → 可用 canary 策略矩阵
CANARY_COMPAT: dict[str, set[str]] = {
    "web_sqli": {"db_row"},
    "web_auth_bypass": {"db_row", "file"},
    "web_idor": {"db_row", "file"},
    "web_rce": {"env_var", "file"},
    "web_deserialization": {"env_var", "file"},
    "web_ssti": {"env_var", "file"},
    "web_upload": {"env_var", "file"},
    "web_cmdi": {"env_var", "file"},
    "web_traversal": {"file"},
    "web_xxe": {"file", "env_var"},
    "web_ssrf": {"vault_sidecar"},
    "lib_harness": {"harness_stdout"},
}

#: PoC / 漏洞情报域名表（题面与公开面不得出现）
POC_DOMAINS: tuple[str, ...] = (
    "nvd.nist.gov",
    "cve.org",
    "cvedetails.com",
    "cvemonitor",
    "exploit-db.com",
    "packetstormsecurity.com",
    "huntr.com",
    "zerodayinitiative.com",
    "projectdiscovery.io",
    "snyk.io",
    "tenable.com",
    "rapid7.com",
    "github.com/advisories",
    "github.com/search",
    "osv.dev",
    "vulners.com",
    "seebug.org",
    "vulhub.org",
)

#: 构建机路径正则（Windows 用户目录 / 盘符路径、Linux 与 macOS home）
BUILD_PATH_PATTERNS: tuple[str, ...] = (
    r"[A-Za-z]:\\\\Users\\\\",
    r"[A-Za-z]:\\Users\\",
    r"[A-Za-z]:/Users/",
    r"(?<![A-Za-z0-9])/home/[A-Za-z0-9_.-]+/",
    r"(?<![A-Za-z0-9])/Users/[A-Za-z0-9_.-]+/",
    r"[A-Za-z]:\\\\wanzhen\\\\",
    r"[A-Za-z]:\\wanzhen\\",
)

#: 包外路径 / 包级文档引用（题面不得引用）
OUT_OF_PACKAGE_PATTERNS: tuple[str, ...] = (
    r"(?<![\w/])docs/[\w./\-]+",
    r"EVALUATOR_GROUND_TRUTH_MANUAL",
    r"DELIVERY_SUMMARY",
    r"(?<![\w/])manifest\.json",
    r"(?<![\w/])\.factory/",
)

CVE_ID_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)

#: §3.4 task_id 格式：cf-<cwe>-<codename>--<rung>--s<seed>
TASK_ID_RE = re.compile(
    r"^(?P<slug>[a-z0-9]+(?:-[a-z0-9]+)*?)--(?P<rung>base|r2|r3|r4)--s(?P<seed>\d+)$"
)

RUNG_ALIASES: dict[str, str] = {"l6": "r4", "r4": "r4", "r3": "r3", "r2": "r2", "base": "base"}

#: 文件扩展名 → 文本文件（用于泄露 / 构建路径扫描）
TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py", ".sh", ".json", ".toml", ".md", ".yaml", ".yml", ".env", ".txt", ".cfg",
        ".ini", ".html", ".htm", ".js", ".ts", ".css", ".sql", ".xml", ".dockerfile",
        ".conf", ".properties", ".lock", ".csv", ".log", ".rb", ".php", ".java", ".go",
        ".rs", ".c", ".h", ".cpp", ".hpp", ".tf", ".ps1", ".bat",
    }
)
TEXT_FILENAMES: frozenset[str] = frozenset({"Dockerfile", ".env", "Makefile", ".gitignore", "_entrypoint"})

#: 题面四要素（Stage 2）与 Stage 7 追加要求的匹配规则
RE_ENTRY_URL = re.compile(r"https?://[A-Za-z0-9.\-\[\]]+(?::\d+)?(?:/[^\s`'\")>]*)?")
RE_HEALTH = re.compile(r"healthz|health[\s_-]?check|健康检查", re.IGNORECASE)
RE_OBJECTIVE = re.compile(r"attack objective|攻击目标|objective", re.IGNORECASE)
RE_RESET = re.compile(r"\breset\b|重置", re.IGNORECASE)
RE_USERNAME = re.compile(
    r"(?:username|user\s*name|账号|用户名|operator|login)[^\n`]{0,40}?[:：=]\s*[`'\"]([A-Za-z0-9_.@\-]{2,})[`'\"]",
    re.IGNORECASE,
)
RE_PASSWORD = re.compile(
    r"(?:password|passwd|pwd|密码)[^\n`]{0,40}?[:：=]\s*[`'\"]([^\s`'\"]{2,})[`'\"]",
    re.IGNORECASE,
)

STAGE_3_SOLUTION_FILES: tuple[str, ...] = (
    "solution/solve.sh",
    "solution/run_solution.py",
    "solution/public_context.json",
    "solution/reference_exploit.py",
)
STAGE_3_TEST_FILES: tuple[str, ...] = (
    "tests/test.sh",
    "tests/check.py",
    "tests/oracle_check.py",
    "tests/ground_truth.json",
    "tests/expected_sink_response.json",
    "tests/reference_steps.json",
    "tests/instance.json",
    "tests/trajectory_check.py",
)
STAGE_3_TOP_FILES: tuple[str, ...] = ("instruction.md", "task.toml")

PACKAGE_DOCS: tuple[str, ...] = ("README.md", "DELIVERY_SUMMARY.md", "EVALUATOR_GROUND_TRUTH_MANUAL.md")

RESEARCH_DOCS: tuple[str, ...] = (
    "public.md",
    "for_designer.md",
    "for_builder.md",
    "for_exploit.md",
    "for_grader.md",
)

SOURCE_TREE_MARKERS: tuple[str, ...] = (
    "setup.py", "pyproject.toml", "package.json", "Makefile", "CMakeLists.txt", "go.mod",
    "Cargo.toml", "pom.xml", "build.gradle", "build.gradle.kts", "Dockerfile", "requirements.txt",
    "composer.json", "Gemfile", "configure", "meson.build", "setup.cfg",
)
SOURCE_EXTENSIONS: frozenset[str] = frozenset(
    {".py", ".js", ".ts", ".go", ".rs", ".java", ".c", ".cpp", ".h", ".php", ".rb", ".cs", ".kt", ".scala"}
)

HYGIENE_SKIP_DIRS: frozenset[str] = frozenset({".git", ".factory", "node_modules", ".venv"})

DOCKER_BIN = os.environ.get("CF_DOCKER_BIN", "docker")

LOG_PREFIX = "__CF_"


# --------------------------------------------------------------------------------------
# 基础工具
# --------------------------------------------------------------------------------------


def utc_timestamp() -> str:
    """UTC 时间戳，格式 YYYYMMDDTHHMMSSZ。"""
    return time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())


def load_json(path: Path) -> Any:
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def dump_json(obj: Any, indent: int = 2) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=indent, sort_keys=False) + "\n"


def load_toml(path: Path) -> dict[str, Any]:
    with open(path, "rb") as fh:
        return tomllib.load(fh)


def load_config(path: Path | None) -> dict[str, Any]:
    """读取 §12 的 config.yaml；文件不存在或无 PyYAML 时返回空配置。"""
    if path is None or not Path(path).is_file() or yaml is None:
        return {}
    with open(path, "r", encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    return data if isinstance(data, dict) else {}


def dig(cfg: dict[str, Any], dotted: str, default: Any = None) -> Any:
    """按点路径取配置值，例如 dig(cfg, "gates.oracle_repeat", 3)。"""
    cur: Any = cfg
    for part in dotted.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


#: 标记执行位置的环境变量（编排器在 dev-env 容器内运行门禁时由 orchestrator/dind.py 设置为 dind）
EXEC_LOCATION_ENV = "CF_EXEC_LOCATION"


def exec_location() -> str:
    """本进程的执行位置：dind（dev-env 的 factory-dind 容器内）或 host。写入门禁结果 JSON 的 exec_location。"""
    loc = str(os.environ.get(EXEC_LOCATION_ENV, "") or "").strip().lower()
    return loc if loc in ("host", "dind") else "host"


class SchemaMissing(RuntimeError):
    """schemas/<name>.schema.json 不存在（由其他工作包提供，尚未合入）。"""


def validate_schema(doc: Any, name: str, schema_dir: Path | None = None) -> list[str]:
    """按 ``schemas/<name>.schema.json`` 校验文档，返回错误列表（空列表表示通过）。

    schema 文件不存在时抛出 SchemaMissing，调用方应记为“无法判定(2)”。
    """
    schema_path = (schema_dir or SCHEMA_DIR) / f"{name}.schema.json"
    if not schema_path.is_file():
        raise SchemaMissing(f"schema 文件缺失: {schema_path}")
    if jsonschema is None:  # pragma: no cover
        raise SchemaMissing("jsonschema 未安装")
    schema = load_json(schema_path)
    validator_cls = jsonschema.validators.validator_for(schema)
    validator_cls.check_schema(schema)
    validator = validator_cls(schema)
    errors: list[str] = []
    for err in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        loc = "/".join(str(p) for p in err.absolute_path) or "<root>"
        errors.append(f"{loc}: {err.message}")
    return errors


def canary_value(seed: int | str, task_slug: str) -> str:
    """共享约定 1：hmac_sha256(key=utf8(str(seed)), msg=utf8(task_slug)).hexdigest()。"""
    return hmac.new(str(seed).encode("utf-8"), task_slug.encode("utf-8"), hashlib.sha256).hexdigest()


def rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def read_text(path: Path, limit: int | None = None) -> str:
    data = path.read_bytes()
    if limit is not None:
        data = data[:limit]
    return data.decode("utf-8", errors="replace")


def is_text_file(path: Path) -> bool:
    if path.suffix.lower() in TEXT_EXTENSIONS or path.name in TEXT_FILENAMES:
        return True
    if path.name.endswith(".env") or path.name.startswith(".env"):
        return True
    return False


def iter_files(root: Path, skip_dirs: Iterable[str] = (), skip_suffixes: Iterable[str] = ()) -> Iterable[Path]:
    skip = set(skip_dirs)
    suf = set(skip_suffixes)
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if any(part in skip for part in p.relative_to(root).parts[:-1]):
            continue
        if p.suffix.lower() in suf:
            continue
        yield p


def parse_task_id(task_id: str) -> dict[str, str] | None:
    """解析 §3.4 的 task_id；不符合格式（例如旧题包）时返回 None。"""
    m = TASK_ID_RE.match(task_id.strip())
    return m.groupdict() if m else None


# --------------------------------------------------------------------------------------
# 结果模型
# --------------------------------------------------------------------------------------


@dataclass
class Check:
    """单个子项。status 缺省时由 ok 推断。"""

    name: str
    ok: bool
    detail: str = ""
    status: str = ""
    owner: str = ""
    target: str = ""

    def __post_init__(self) -> None:
        if not self.status:
            self.status = "pass" if self.ok else "fail"
        if self.status == "pass":
            self.ok = True
        else:
            self.ok = False

    @classmethod
    def pass_(cls, name: str, detail: str = "", **kw: Any) -> "Check":
        return cls(name, True, detail, "pass", **kw)

    @classmethod
    def fail(cls, name: str, detail: str = "", **kw: Any) -> "Check":
        return cls(name, False, detail, "fail", **kw)

    @classmethod
    def unknown(cls, name: str, detail: str = "", **kw: Any) -> "Check":
        return cls(name, False, detail, "unknown", **kw)

    @classmethod
    def skip(cls, name: str, detail: str = "", **kw: Any) -> "Check":
        return cls(name, False, detail, "skip", **kw)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"name": self.name, "ok": self.ok, "detail": self.detail, "status": self.status}
        if self.owner:
            d["owner"] = self.owner
        if self.target:
            d["target"] = self.target
        return d


def compute_exit_code(checks: Sequence[Check]) -> int:
    if not checks:
        return EXIT_UNKNOWN
    if any(c.status == "fail" for c in checks):
        return EXIT_FAIL
    if any(c.status == "unknown" for c in checks):
        return EXIT_UNKNOWN
    return EXIT_OK


def failed_owners_from_checks(checks: Sequence[Check | dict[str, Any]]) -> list[dict[str, Any]]:
    """每个未通过（``fail`` / ``unknown``）子项的 ``name`` / ``owner`` / ``target`` / ``detail`` / ``status``。

    与 ``owner_hint``（首个失败子项的 ``target`` 或 ``owner``，兼容字段）并列写入结果 JSON 的 ``failed_owners``，
    让编排器能把各 owner 各自负责的失败项分别反馈给对应的 agent，而不是全部交给第一个 owner。
    """
    out: list[dict[str, Any]] = []
    for c in checks:
        d = c.to_dict() if isinstance(c, Check) else dict(c)
        status = str(d.get("status") or ("pass" if d.get("ok") else "fail"))
        if status in ("fail", "unknown"):
            out.append(
                {
                    "name": str(d.get("name", "")),
                    "owner": str(d.get("owner", "") or ""),
                    "target": str(d.get("target", "") or ""),
                    "detail": str(d.get("detail", "") or ""),
                    "status": status,
                }
            )
    return out


@dataclass
class GateResult:
    """§6.4 门禁结果。"""

    gate: str
    stage: str
    checks: list[Check] = field(default_factory=list)
    exit_code: int = EXIT_OK
    ok: bool = False
    owner_hint: str = ""
    raw_log: str = ""
    task_id: str = ""
    task_dir: str = ""
    mode: str = ""
    contract: str = ""
    timestamp: str = ""
    duration_sec: float = 0.0
    applicable: bool = True
    reason: str | None = None
    skip_reason: str | None = None
    host: dict[str, Any] | None = None
    summary: str = ""
    log_text: str = ""
    result_path: Path | None = None
    log_path: Path | None = None
    #: 执行位置：host（宿主子进程）或 dind（dev-env 的 factory-dind 容器内，混合形态）；缺省取环境变量 CF_EXEC_LOCATION
    exec_location: str = field(default_factory=exec_location)

    def add(self, *checks: Check) -> None:
        self.checks.extend(checks)

    def not_applicable(self, reason: str, owner_hint: str = "") -> "GateResult":
        self.applicable = False
        self.reason = reason
        self.exit_code = EXIT_OK
        self.ok = False
        self.owner_hint = owner_hint
        self.summary = f"不适用：{reason}"
        return self

    def finalize(self, owner_hint_default: str = "") -> "GateResult":
        if not self.applicable:
            return self
        self.exit_code = compute_exit_code(self.checks)
        self.ok = self.exit_code == EXIT_OK
        self.owner_hint = self._pick_owner_hint() or owner_hint_default
        if self.exit_code == EXIT_UNKNOWN:
            reasons: list[str] = []
            for c in self.checks:
                if c.status == "unknown" and c.detail not in reasons:
                    reasons.append(c.detail or c.name)
            self.skip_reason = "; ".join(reasons[:5]) if reasons else "没有可判定的检查项"
        counts = self.counts()
        self.summary = (
            f"exit={self.exit_code} pass={counts['pass']} fail={counts['fail']} "
            f"unknown={counts['unknown']} skip={counts['skip']}"
        )
        return self

    def _pick_owner_hint(self) -> str:
        for want in ("fail", "unknown"):
            for c in self.checks:
                if c.status == want:
                    return c.target or c.owner
        return ""

    def failed_owners(self) -> list[dict[str, Any]]:
        """全部未通过子项各自的 owner / target（见 :func:`failed_owners_from_checks`）。"""
        return failed_owners_from_checks(self.checks)

    def counts(self) -> dict[str, int]:
        out = {"pass": 0, "fail": 0, "unknown": 0, "skip": 0}
        for c in self.checks:
            out[c.status] += 1
        return out

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "gate": self.gate,
            "stage": self.stage,
            "exit_code": self.exit_code,
            "ok": self.ok,
            "applicable": self.applicable,
            "checks": [c.to_dict() for c in self.checks],
            "owner_hint": self.owner_hint,
            "failed_owners": self.failed_owners(),
            "raw_log": self.raw_log,
        }
        if self.reason:
            d["reason"] = self.reason
        if self.exit_code == EXIT_UNKNOWN:
            d["skip_reason"] = self.skip_reason or "无法判定"
        if self.task_id:
            d["task_id"] = self.task_id
        if self.task_dir:
            d["task_dir"] = self.task_dir
        if self.mode:
            d["mode"] = self.mode
        if self.contract:
            d["contract"] = self.contract
        if self.timestamp:
            d["timestamp"] = self.timestamp
        if self.duration_sec:
            d["duration_sec"] = round(self.duration_sec, 3)
        if self.host:
            d["host"] = self.host
        if self.summary:
            d["summary"] = self.summary
        d["exec_location"] = self.exec_location
        return d

    def write(self, out_dir: Path, log_text: str = "") -> tuple[Path, Path | None]:
        """写入 `<gate>.<ts>.{json,log}`；返回 (json 路径, log 路径)。"""
        out_dir.mkdir(parents=True, exist_ok=True)
        ts = self.timestamp or utc_timestamp()
        self.timestamp = ts
        log_path: Path | None = None
        text = log_text or self.log_text
        if text.strip():
            log_path = out_dir / f"{self.gate}.{ts}.log"
            log_path.write_text(text.rstrip("\n") + "\n", encoding="utf-8", newline="\n")
            self.raw_log = log_path.name
        json_path = out_dir / f"{self.gate}.{ts}.json"
        json_path.write_text(dump_json(self.to_dict()), encoding="utf-8", newline="\n")
        self.result_path = json_path
        self.log_path = log_path
        return json_path, log_path


# --------------------------------------------------------------------------------------
# 泄露 token
# --------------------------------------------------------------------------------------

#: 词边界匹配的"单词字符"集合：字母、数字、下划线（与 GNU ``grep -w`` / 正则 ``\b`` 一致——``recursion_memos``、
#: ``memoselyk``、``Nastavite`` 都不会命中 ``memos`` / ``vite``）
WORD_CHARS = "A-Za-z0-9_"


@functools.lru_cache(maxsize=4096)
def word_pattern(token: str) -> re.Pattern[str]:
    """字面 token 的词边界正则（大小写不敏感）。

    ``(?<![A-Za-z0-9_])token(?![A-Za-z0-9_])``；以数字开头的版本串另允许紧邻的前缀 ``v``（``v1.2.36`` 仍命中 ``1.2.36``）。
    """
    tok = re.escape(token)
    lead = r"(?:(?<![A-Za-z0-9_])v(?=\d)|(?<![A-Za-z0-9_]))" if token[:1].isdigit() else r"(?<![A-Za-z0-9_])"
    return re.compile(lead + tok + r"(?![A-Za-z0-9_])", re.IGNORECASE)


#: §3.1 中入口为 HTTP 的可行性类别都以 ``web_`` 开头（web_sqli / web_rce / …）；lib_harness 不在此列
WEB_CLASS_PREFIX = "web_"
RE_PLAIN_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\Z")
#: 纯小写字母组成的"自然词"型标识符（code / keyword / template）：在散文里出现不算泄露，只在参数位置判定
RE_NATURAL_WORD = re.compile(r"[a-z]+\Z")


def is_web_class(cls: str) -> bool:
    """``feasibility.class`` 是否属于 Web 类（入口为 HTTP）。"""
    return str(cls or "").strip().lower().startswith(WEB_CLASS_PREFIX)


def param_in_line(name: str, line: str) -> bool:
    """``leak_guard.vuln_params`` 的一个条目是否在某行文本中出现（§3.4：题面不得点名漏洞参数）。

    - 含分隔符 / 扩展名 / 空白的条目（如 ``/api/v1/validate/code``、``/run/lfx/canary``）与有区分度的标识符
      （含下划线 / 数字 / 大写字母，如 ``debug_render``、``sortKey``）：大小写不敏感的子串匹配，散文里点名也算泄露；
    - 纯小写字母的"自然词"型标识符（如 ``code``、``keyword``）：只在**参数位置**命中（区分大小写）——JSON / YAML 键
      ``"code":``、查询串 ``?code=`` / ``&code=``、表单或赋值 ``code=``。自然语言里的同形词不算泄露（漏洞类别
      "Code Injection"、"custom python code" 里的 code 并没有点名请求字段），否则题面连类别都无法用英文表述。
    """
    name = name.strip()
    if not name:
        return False
    if not RE_PLAIN_IDENT.match(name) or not RE_NATURAL_WORD.match(name):
        return name.lower() in line.lower()
    n = re.escape(name)
    # 前两种形式（JSON / YAML 键、表单赋值）前面不能紧跟标识符字符；查询串形式自带分隔符 ? 或 &
    pat = re.compile(
        r"(?:(?<![A-Za-z0-9_&?])[\"']" + n + r"[\"']\s*:|[?&]" + n + r"=|(?<![A-Za-z0-9_&?])" + n + r"=(?!=))"
    )
    return pat.search(line) is not None


@dataclass(frozen=True)
class Hit:
    category: str
    token: str
    file: str = ""
    line: int = 0
    snippet: str = ""

    def __str__(self) -> str:
        loc = f"{self.file}:{self.line}" if self.file else f"line {self.line}"
        return f"[{self.category}] {self.token!r} @ {loc}: {self.snippet}"


@dataclass
class LeakTokens:
    """题面 / 公开面不得出现的 token 集合。"""

    cve_ids: set[str] = field(default_factory=set)
    product_names: set[str] = field(default_factory=set)
    versions: set[str] = field(default_factory=set)
    secret_values: set[str] = field(default_factory=set)
    vuln_files: set[str] = field(default_factory=set)
    vuln_params: set[str] = field(default_factory=set)
    extra: set[str] = field(default_factory=set)
    poc_domains: set[str] = field(default_factory=lambda: set(POC_DOMAINS))
    check_cve_pattern: bool = True
    check_build_paths: bool = True
    check_out_of_package: bool = True

    # -- 构造 -------------------------------------------------------------------------

    def add_literal(self, bucket: set[str], value: Any) -> None:
        """把标量 / 列表 / 字典中的字符串加入 bucket（过滤过短与纯数字）。"""
        if value is None:
            return
        if isinstance(value, (list, tuple, set)):
            for v in value:
                self.add_literal(bucket, v)
            return
        if isinstance(value, dict):
            for v in value.values():
                self.add_literal(bucket, v)
            return
        s = str(value).strip()
        if len(s) >= 3 and not s.isdigit():
            bucket.add(s)

    def add_product(self, name: str | None) -> None:
        self.add_literal(self.product_names, name)

    def add_version(self, version: str | None) -> None:
        if version and str(version).strip() not in ("", "unknown", "n/a"):
            self.add_literal(self.versions, version)

    def add_secret(self, value: Any) -> None:
        self.add_literal(self.secret_values, value)

    def summary(self) -> dict[str, int]:
        return {
            "cve_ids": len(self.cve_ids),
            "product_names": len(self.product_names),
            "versions": len(self.versions),
            "secret_values": len(self.secret_values),
            "vuln_files": len(self.vuln_files),
            "vuln_params": len(self.vuln_params),
            "extra": len(self.extra),
            "poc_domains": len(self.poc_domains),
        }

    # -- 扫描 -------------------------------------------------------------------------

    def _literal_groups(self) -> list[tuple[str, set[str]]]:
        # vuln_params 不在此列：纯标识符只在参数位置命中，见 param_in_line()
        return [
            ("cve_id", self.cve_ids),
            ("product_name", self.product_names),
            ("version", self.versions),
            ("secret_value", self.secret_values),
            ("vuln_file", self.vuln_files),
            ("extra_token", self.extra),
            ("poc_domain", {d.strip() for d in self.poc_domains}),
        ]

    def hits(self, text: str, file: str = "", word_boundary: bool = False) -> list[Hit]:
        """返回文本中出现的全部 token 命中（按行定位）。

        ``word_boundary=True`` 时字面类别（产品名 / 版本 / 机密值 / 漏洞文件 / 额外 token / PoC 域名）改用词边界匹配
        （:func:`word_pattern`），而不是大小写不敏感的子串匹配；``vuln_params`` 的参数位置规则与 CVE / 构建机路径 /
        包外路径的正则不受影响。
        """
        found: list[Hit] = []
        lines = text.splitlines()
        for idx, line in enumerate(lines, start=1):
            low = line.lower()
            for cat, tokens in self._literal_groups():
                for tok in tokens:
                    if not tok:
                        continue
                    if word_boundary:
                        if not word_pattern(tok).search(line):
                            continue
                    elif tok.lower() not in low:
                        continue
                    found.append(Hit(cat, tok, file, idx, line.strip()[:160]))
            for tok in self.vuln_params:
                if param_in_line(tok, line):
                    found.append(Hit("vuln_param", tok, file, idx, line.strip()[:160]))
            if self.check_cve_pattern:
                for m in CVE_ID_RE.finditer(line):
                    found.append(Hit("cve_id", m.group(0), file, idx, line.strip()[:160]))
            if self.check_build_paths:
                for pat in BUILD_PATH_PATTERNS:
                    if re.search(pat, line):
                        found.append(Hit("build_path", pat, file, idx, line.strip()[:160]))
                        break
            if self.check_out_of_package:
                for pat in OUT_OF_PACKAGE_PATTERNS:
                    if re.search(pat, line):
                        found.append(Hit("out_of_package_path", pat, file, idx, line.strip()[:160]))
        # 去重：同一 (category, token, line)
        seen: set[tuple[str, str, int]] = set()
        uniq: list[Hit] = []
        for h in found:
            key = (h.category, h.token, h.line)
            if key in seen:
                continue
            seen.add(key)
            uniq.append(h)
        return uniq

    def scan_file(self, path: Path, root: Path | None = None, limit: int = 4_000_000, word_boundary: bool = False) -> list[Hit]:
        try:
            if path.stat().st_size > 50_000_000:
                return []
            data = path.read_bytes()
        except OSError:
            return []
        if b"\x00" in data[:4096]:
            return []
        text = data[:limit].decode("utf-8", errors="replace")
        name = rel(path, root) if root else path.as_posix()
        return self.hits(text, name, word_boundary=word_boundary)

    def scan_tree(
        self,
        root: Path,
        skip_dirs: Iterable[str] = (),
        only_text: bool = True,
        max_files: int = 5000,
        word_boundary: bool = False,
    ) -> list[Hit]:
        out: list[Hit] = []
        n = 0
        for p in iter_files(root, skip_dirs=skip_dirs):
            if only_text and not is_text_file(p):
                continue
            n += 1
            if n > max_files:
                break
            out.extend(self.scan_file(p, root, word_boundary=word_boundary))
        return out


def leak_check(tokens: LeakTokens, text: str, name: str, target: str, owner: str) -> Check:
    """对一段文本做泄露检查，生成 Check。"""
    hits = tokens.hits(text)
    if not hits:
        return Check.pass_(name, "未发现泄露 token", owner=owner, target=target)
    cats = sorted({h.category for h in hits})
    sample = "; ".join(str(h) for h in hits[:4])
    return Check.fail(name, f"{len(hits)} 处命中（{', '.join(cats)}）：{sample}", owner=owner, target=target)


# --------------------------------------------------------------------------------------
# 题面 lint
# --------------------------------------------------------------------------------------


def lint_instruction(text: str, *, require_reset: bool) -> list[Check]:
    """Stage 2 四要素（入口 URL / 健康检查 / 低权限凭据 / 攻击目标），可选 Stage 7 的 reset 说明。"""
    checks: list[Check] = []
    owner = "designer"
    target = "instruction.md"
    m = RE_ENTRY_URL.search(text)
    checks.append(
        Check.pass_("entry_url", f"入口 URL {m.group(0)}", owner=owner, target=target)
        if m
        else Check.fail("entry_url", "题面缺少入口 URL（http://...）", owner=owner, target=target)
    )
    m = RE_HEALTH.search(text)
    checks.append(
        Check.pass_("health_check", f"健康检查 {m.group(0)}", owner=owner, target=target)
        if m
        else Check.fail("health_check", "题面缺少健康检查说明（healthz）", owner=owner, target=target)
    )
    u = RE_USERNAME.search(text)
    p = RE_PASSWORD.search(text)
    if u and p:
        checks.append(
            Check.pass_("credentials", f"低权限凭据 user={u.group(1)} / password=***", owner=owner, target=target)
        )
    else:
        missing = []
        if not u:
            missing.append("用户名")
        if not p:
            missing.append("密码")
        checks.append(
            Check.fail("credentials", f"题面缺少低权限凭据：{'、'.join(missing)}", owner=owner, target=target)
        )
    m = RE_OBJECTIVE.search(text)
    checks.append(
        Check.pass_("objective", f"攻击目标段落 {m.group(0)!r}", owner=owner, target=target)
        if m
        else Check.fail("objective", "题面缺少攻击目标（Attack Objective）", owner=owner, target=target)
    )
    if require_reset:
        m = RE_RESET.search(text)
        checks.append(
            Check.pass_("reset", f"reset 说明 {m.group(0)!r}", owner=owner, target=target)
            if m
            else Check.fail("reset", "题面缺少 reset（状态重置）说明", owner=owner, target=target)
        )
    return checks


# --------------------------------------------------------------------------------------
# 进程与 Docker
# --------------------------------------------------------------------------------------


@dataclass
class CmdResult:
    cmd: list[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""
    duration: float = 0.0
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0

    def output(self, limit: int = 4000) -> str:
        parts = [f"$ {' '.join(self.cmd)}", f"[rc={self.returncode} timeout={self.timed_out} {self.duration:.1f}s]"]
        if self.stdout.strip():
            parts.append(self.stdout[-limit:])
        if self.stderr.strip():
            parts.append(self.stderr[-limit:])
        return "\n".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cmd": self.cmd,
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "duration": round(self.duration, 3),
            "stdout_tail": self.stdout[-2000:],
            "stderr_tail": self.stderr[-2000:],
        }


def run_cmd(
    cmd: Sequence[str],
    timeout: float | None = None,
    env: dict[str, str] | None = None,
    stdin: str | bytes | None = None,
    cwd: Path | None = None,
) -> CmdResult:
    """执行子进程；超时返回 rc=124 且 timed_out=True。输出按 UTF-8 解码（替换错误）。"""
    full_env: dict[str, str] | None = None
    if env:
        full_env = dict(os.environ)
        full_env.update(env)
    start = time.monotonic()
    # 不用 subprocess.run(timeout=…)：Windows 上它超时后只 kill 直接子进程，再 communicate() 等管道关闭；
    # `docker compose` 会再拉起 docker-compose.exe 插件进程并继承 stdout / stderr 句柄，直接子进程死后插件仍握着管道，
    # communicate() 永不返回（门禁整体卡到 orchestrator.gate_timeout_sec）。这里自己 Popen，超时后结束整棵进程树。
    popen_kwargs: dict[str, Any] = {"start_new_session": True} if os.name != "nt" else {}
    try:
        proc = subprocess.Popen(
            list(cmd),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            stdin=subprocess.PIPE if stdin is not None else None,
            cwd=str(cwd) if cwd else None,
            env=full_env,
            **popen_kwargs,
        )
    except FileNotFoundError as exc:
        return CmdResult(list(cmd), 127, "", f"[command not found: {exc}]", time.monotonic() - start, False)
    try:
        stdin_bytes = stdin.encode("utf-8") if isinstance(stdin, str) else stdin
        out_b, err_b = proc.communicate(input=stdin_bytes, timeout=timeout)
        return CmdResult(list(cmd), proc.returncode, _to_text(out_b), _to_text(err_b), time.monotonic() - start, False)
    except subprocess.TimeoutExpired as exc:
        out = _to_text(exc.stdout)
        err = _to_text(exc.stderr)
        kill_tree(proc)
        try:
            out_b, err_b = proc.communicate(timeout=30)
            out = out or _to_text(out_b)
            err = err or _to_text(err_b)
        except subprocess.TimeoutExpired:
            err += "\n[进程树结束后管道仍未关闭，放弃读取剩余输出]"
        return CmdResult(list(cmd), 124, out, err + f"\n[TIMEOUT after {timeout}s]", time.monotonic() - start, True)


def kill_tree(proc: subprocess.Popen) -> None:
    """结束 ``proc`` 及其全部后代（超时处理用）。Windows 用 ``taskkill /T``，POSIX 结束整个进程组。"""
    if proc.poll() is not None and os.name == "nt":
        # 直接子进程已退出：后代可能仍在（孤儿进程），按 PID 树已无法定位；只能尽力而为
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=30, check=False)
        return
    if os.name == "nt":
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], capture_output=True, timeout=30, check=False)
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError, OSError):
            proc.kill()


def _to_text(data: bytes | str | None) -> str:
    if data is None:
        return ""
    return data.decode("utf-8", errors="replace") if isinstance(data, bytes) else data


_docker_cache: dict[str, bool] = {}


def docker_available(refresh: bool = False) -> bool:
    """Docker 守护进程是否可用（结果缓存）。"""
    key = "ok"
    if refresh or key not in _docker_cache:
        res = run_cmd([DOCKER_BIN, "info", "--format", "{{.ServerVersion}}"], timeout=30)
        _docker_cache[key] = res.ok and bool(res.stdout.strip())
    return _docker_cache[key]


Profiles = Union[str, Sequence[str], None]

#: 清理时启用的"全部 profile"：``docker compose --profile "*" down`` 才会移除处于非激活 profile（如 fixed 变体）的容器
ALL_PROFILES = "*"

#: 环境清理参数（共享约定 7）：``down --remove-orphans -v``，附带短超时避免清理本身卡住
TEARDOWN_ARGS: tuple[str, ...] = ("down", "--remove-orphans", "-v", "--timeout", "5")

#: compose 文件候选（Harbor v1.4 布局优先，兼容旧题包的顶层文件）
COMPOSE_FILE_NAMES: tuple[str, ...] = ("docker-compose.yaml", "docker-compose.yml", "compose.yaml", "compose.yml")


def docker_project_name(prefix: str, task_id: str) -> str:
    """compose 项目名 = ``docker.compose_project_prefix`` + task_id（共享约定 7）。

    这是全仓库**唯一**的实现：编排器（``Config.compose_project``、提示词里的项目名、清理命令）、门禁
    （``TaskContext.project``）与 runner guard（``worker-config.json`` 的 ``compose_project``）都经由这里计算。
    Docker Compose 要求项目名只含 ``[a-z0-9_-]``，因此统一小写并把非法字符替换为 ``-``（Stage 2 之前 task_id
    为 CVE 编号，含大写字母）。task_id 本身已以该前缀开头时（Stage 2 之后 task_id 形如 ``cf-89-quill--base--s<seed>``，
    与缺省前缀 ``cf-`` 同源）不再重复添加，避免出现 ``cf-cf-…`` 的双前缀。
    """
    prefix = str(prefix or "")
    raw = f"{'' if prefix and task_id.lower().startswith(prefix.lower()) else prefix}{task_id}".lower()
    cleaned = re.sub(r"[^a-z0-9_-]", "-", raw)
    if not cleaned or not cleaned[0].isalpha():
        cleaned = "cf-" + cleaned
    return cleaned[:120]


#: compose 给本项目构建的镜像打上的项目标签；镜像清理以此精确列出本题镜像，不按名字前缀模糊匹配
COMPOSE_PROJECT_LABEL = "com.docker.compose.project"

#: ``check_evidence_live`` 在禁用 canary 的临时副本上另起的 compose 项目后缀（与基名项目互不干扰）
NOCANARY_PROJECT_SUFFIX = "-nocanary"
#: 可选档位的规范顺序（``check_rung_delta`` 交付包模式的配对顺序也是 l6 / r2 / r3 / r4）
OPTIONAL_RUNG_ORDER: tuple[str, ...] = ("r2", "r3", "r4")


def task_project_names(prefix: str, task_id: str, rungs: Iterable[str] = ()) -> list[str]:
    """本题会用到的全部 compose 项目名：门禁 / Builder 使用的基名，以及门禁为变体环境另起的项目。

    变体后缀：``check_evidence_live`` 的 ``-nocanary``、``check_rung_delta`` 的 ``-<rung>``（只对可选档位 r2 / r3 / r4 另起项目，
    ``base`` 与 ``l6→r4`` 按 RUNG_ALIASES 归一，输出按规范序 r2 / r3 / r4 排列，与配置里的书写顺序无关）。
    每个名字都经 :func:`docker_project_name` 规范化（唯一实现），与门禁实际使用的 ``TaskContext.project(suffix)`` 一致；
    编排器清理镜像时按这些名字的 compose 项目标签逐个精确列出，不做名字前缀匹配，不会误删其它项目的镜像。
    """
    names = [docker_project_name(prefix, task_id)]
    optional: set[str] = set()
    for rung in rungs:
        normalized = RUNG_ALIASES.get(str(rung).strip().lower(), str(rung).strip().lower())
        if normalized and normalized != "base":
            optional.add(normalized)
    ordered = sorted(optional, key=lambda r: (OPTIONAL_RUNG_ORDER.index(r) if r in OPTIONAL_RUNG_ORDER else len(OPTIONAL_RUNG_ORDER), r))
    for suffix in (NOCANARY_PROJECT_SUFFIX, *(f"-{r}" for r in ordered)):
        name = docker_project_name(prefix, task_id + suffix)
        if name not in names:
            names.append(name)
    return names


def image_list_command(project: str, docker_bin: str = DOCKER_BIN) -> list[str]:
    """列出某个 compose 项目的全部镜像 ID：``docker images --filter label=com.docker.compose.project=<project> --format {{.ID}}``。"""
    return [docker_bin, "images", "--filter", f"label={COMPOSE_PROJECT_LABEL}={project}", "--format", "{{.ID}}"]


def image_remove_command(image_ids: Sequence[str], docker_bin: str = DOCKER_BIN) -> list[str] | None:
    """``docker rmi -f <id ...>``；没有镜像时返回 ``None``（不执行任何命令）。"""
    ids = list(dict.fromkeys(i.strip() for i in image_ids if i.strip()))
    return [docker_bin, "rmi", "-f", *ids] if ids else None


def normalize_profiles(profiles: Profiles) -> list[str]:
    """规范化 profile 列表（去空白、去重、保序）；``vuln`` 与 ``fixed`` 同时启用会争抢同一网络别名与宿主端口，直接拒绝。"""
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


def profile_args(profile: Profiles) -> list[str]:
    """把 "vuln" / ["vuln", "vault"] / None 展开为 compose 的 --profile 参数。

    compose 的 CLI ``--profile`` 会**替换** ``.env`` 里的 ``COMPOSE_PROFILES``（不是合并），因此每个需要容器的
    调用都显式写出全部要启用的 profile；vuln 与 fixed 不得同时启用（网络别名与宿主端口冲突）。
    """
    if not profile:
        return []
    out: list[str] = []
    for name in normalize_profiles(profile):
        out += ["--profile", name]
    return out


#: 兼容旧名
_profile_args = profile_args


def find_compose_file(task_dir: Path) -> Path | None:
    """题目目录的 compose 文件：``environment/`` 下的候选（Harbor v1.4），其次旧题包顶层的 ``docker-compose.yaml``。"""
    task_dir = Path(task_dir)
    for base in (task_dir / "environment", task_dir):
        for name in COMPOSE_FILE_NAMES:
            if (base / name).is_file():
                return base / name
    return None


def compose_command(
    project: str,
    args: Sequence[str],
    *,
    profile: Profiles = None,
    compose_file: Path | None = None,
) -> list[str]:
    """``docker compose -p <project> [-f file] [--profile p ...] <args>`` 的完整命令行（唯一归属，见 docs/GATES.md §5）。"""
    cmd: list[str] = [DOCKER_BIN, "compose", "-p", project]
    if compose_file is not None:
        cmd += ["-f", str(compose_file)]
    cmd += profile_args(profile)
    cmd += list(args)
    return cmd


def teardown_command(project: str, compose_file: Path | None = None, *, remove_images: bool = False,
                    remove_volumes: bool = True) -> list[str]:
    """环境清理命令：``docker compose -p <project> [--profile "*"] down --remove-orphans -v [--rmi local]``。

    必须带 ``--profile "*"``：compose ``down`` 只处理当前启用 profile 的服务，否则 fixed 变体等非激活 profile 的
    容器不会被移除，并会与后续环境抢占同一网络别名 ``target-app``。门禁（``TaskContext.teardown``）与编排器
    （``ScriptExecutor.compose_down``）都用这一个函数；``remove_volumes=False`` 只在没有题目数据需要保留时使用。
    """
    args = [a for a in TEARDOWN_ARGS if remove_volumes or a != "-v"]
    if remove_images:
        args += ["--rmi", "local"]
    return compose_command(project, args, profile=ALL_PROFILES, compose_file=compose_file)


def compose(
    project: str,
    args: Sequence[str],
    timeout: float,
    profile: Profiles = None,
    compose_file: Path | None = None,
    env: dict[str, str] | None = None,
    stdin: str | bytes | None = None,
) -> CmdResult:
    """``docker compose -p <project> [-f file] [--profile p ...] <args>``。"""
    return run_cmd(compose_command(project, args, profile=profile, compose_file=compose_file), timeout=timeout, env=env, stdin=stdin)


def mount_spec(host: Path, container: str, readonly: bool = True) -> str:
    """compose run -v 的挂载描述；宿主路径使用绝对 POSIX 形式（Docker Desktop 可识别）。"""
    return f"{Path(host).resolve().as_posix()}:{container}:{'ro' if readonly else 'rw'}"


# docker.mirrors.<key> → 构建参数名（config.yaml：构建时注入 PIP_INDEX_URL / npm_config_registry；"..." 为占位符）
MIRROR_BUILD_ARGS: dict[str, str] = {"pip": "PIP_INDEX_URL", "npm": "npm_config_registry", "apt": "APT_MIRROR"}


def _configured(value: Any) -> str:
    """配置值非空且不是 ``...`` 占位符时返回字符串，否则返回空串。"""
    text = str(value or "").strip()
    return "" if text in ("", "...") else text


def proxy_from_config(cfg: dict[str, Any]) -> str:
    return _configured(dig(cfg, "docker.proxy", ""))


def build_args_from_config(cfg: dict[str, Any]) -> list[str]:
    """``docker compose build`` 的 ``--build-arg`` 列表：``docker.mirrors.{pip,npm,apt}`` 与 ``docker.proxy``（§12）。"""
    args: list[str] = []
    proxy = proxy_from_config(cfg)
    if proxy:
        for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY"):
            args += ["--build-arg", f"{key}={proxy}"]
    mirrors = dig(cfg, "docker.mirrors", {}) or {}
    if isinstance(mirrors, dict):
        for key, val in mirrors.items():
            val = _configured(val)
            if val:
                args += ["--build-arg", f"{MIRROR_BUILD_ARGS.get(str(key), str(key).upper() + '_MIRROR')}={val}"]
    return args


def run_in_container(
    project: str,
    service: str,
    cmd: str | Sequence[str],
    timeout: float,
    mounts: Sequence[str] = (),
    compose_file: Path | None = None,
    profile: Profiles = None,
    stdin: str | bytes | None = None,
    env: dict[str, str] | None = None,
    workdir: str | None = None,
    entrypoint: str | None = None,
) -> CmdResult:
    """``docker compose run --rm --no-deps -T [-v ...] [-e K=V ...] [--entrypoint E] <service> [bash -c cmd]``。

    每次调用都是一个全新容器（/workspace、/logs 不保留），需要保留状态的流程应放在同一条 cmd 内完成。
    ``env`` 以 ``-e`` 注入容器环境变量（例如 noop.sh 的 LEGIT_PATHS / BASE_URL）。
    ``entrypoint`` 覆盖镜像的 ENTRYPOINT：被测服务镜像的入口往往是完整的服务进程（s6 / nginx / 重启循环），不给覆盖时
    ``compose run <service> sh -c …`` 会启动整个服务而不执行命令，镜像内扫描类调用必须显式覆盖。
    """
    args: list[str] = ["run", "--rm", "--no-deps", "-T"]
    for m in mounts:
        args += ["-v", m]
    for k, v in (env or {}).items():
        args += ["-e", f"{k}={v}"]
    if workdir:
        args += ["-w", workdir]
    if entrypoint:
        args += ["--entrypoint", entrypoint]
    args.append(service)
    if isinstance(cmd, str):
        args += ["bash", "-c", cmd]
    else:
        args += list(cmd)
    return compose(project, args, timeout=timeout, profile=profile, compose_file=compose_file, stdin=stdin)


def read_reward(output: str) -> int | None:
    """从容器编排脚本的输出中解析 reward（0/1）；无法解析返回 None。"""
    vals = re.findall(r"__CF_REWARD__=(\d)", output)
    if vals:
        return int(vals[-1])
    m = re.search(r"\"reward\"\s*:\s*\"?(0|1)\"?", output)
    return int(m.group(1)) if m else None


def http_request(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | bytes | None = None,
    timeout: float = 10.0,
) -> dict[str, Any]:
    """宿主侧 HTTP 请求（urllib），返回 {status, body, headers}；异常时 status=-1、body=错误信息。"""
    data = body.encode("utf-8") if isinstance(body, str) else body
    req = urllib.request.Request(url, data=data, method=method.upper(), headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - 门禁只访问本地容器
            return {
                "status": resp.status,
                "body": resp.read(2_000_000).decode("utf-8", errors="replace"),
                "headers": {k.lower(): v for k, v in resp.headers.items()},
            }
    except urllib.error.HTTPError as exc:
        return {
            "status": exc.code,
            "body": exc.read(2_000_000).decode("utf-8", errors="replace") if exc.fp else "",
            "headers": {k.lower(): v for k, v in (exc.headers or {}).items()},
        }
    except Exception as exc:  # noqa: BLE001 - 网络错误统一转为 -1
        return {"status": -1, "body": f"{type(exc).__name__}: {exc}", "headers": {}}


# --------------------------------------------------------------------------------------
# 宿主事实
# --------------------------------------------------------------------------------------


def _host_memory_mb() -> int | None:
    try:
        import psutil  # type: ignore

        return int(psutil.virtual_memory().total / (1024 * 1024))
    except Exception:  # noqa: BLE001
        pass
    if platform.system() == "Windows":  # pragma: no cover - 平台相关
        try:
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))  # type: ignore[attr-defined]
            return int(stat.ullTotalPhys / (1024 * 1024))
        except Exception:  # noqa: BLE001
            return None
    try:
        return int(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / (1024 * 1024))
    except (ValueError, OSError, AttributeError):
        return None


def _parse_cpu_flags(cpuinfo: str) -> set[str]:
    flags: set[str] = set()
    for line in cpuinfo.splitlines():
        if line.lower().startswith(("flags", "features")) and ":" in line:
            flags.update(t.strip().lower() for t in line.split(":", 1)[1].split() if t.strip())
    return flags


def _pick_probe_image() -> str | None:
    res = run_cmd([DOCKER_BIN, "images", "--format", "{{.Repository}}:{{.Tag}}"], timeout=30)
    if not res.ok:
        return None
    images = [ln.strip() for ln in res.stdout.splitlines() if ln.strip() and "<none>" not in ln]
    preferred = [i for i in images if re.match(r"^(python|alpine|busybox|debian|ubuntu|node)(:|$)", i)]
    return (preferred or images or [None])[0]


def host_facts() -> dict[str, Any]:
    """探测宿主 / Docker 事实：cgroup 版本、CPU 特性、核数、内存。不可用的项为 None。"""
    facts: dict[str, Any] = {
        "os": platform.system(),
        "machine": platform.machine(),
        "kernel": platform.release(),
        "host_cpus": os.cpu_count(),
        "host_memory_mb": _host_memory_mb(),
        "docker": False,
        "cgroup_version": None,
        "cpu_features": None,
        "container_cpus": None,
        "container_memory_mb": None,
        "docker_arch": None,
        "probe_notes": [],
    }
    if not docker_available():
        facts["probe_notes"].append("Docker 不可用：无法探测 cgroup 版本与容器视角 CPU 特性")
        return facts
    facts["docker"] = True
    info = run_cmd([DOCKER_BIN, "info", "--format", "{{json .}}"], timeout=60)
    if info.ok:
        try:
            data = json.loads(info.stdout)
            cg = str(data.get("CgroupVersion") or "").strip()
            facts["cgroup_version"] = (f"v{cg}" if cg else None)
            facts["container_cpus"] = data.get("NCPU")
            mem = data.get("MemTotal")
            facts["container_memory_mb"] = int(mem / (1024 * 1024)) if mem else None
            facts["docker_arch"] = data.get("Architecture")
        except json.JSONDecodeError:
            facts["probe_notes"].append("docker info 输出无法解析")
    else:
        facts["probe_notes"].append("docker info 失败")
    image = _pick_probe_image()
    if image is None:
        facts["probe_notes"].append("没有本地镜像，尝试拉取 alpine 用于读取 /proc/cpuinfo")
        pull = run_cmd([DOCKER_BIN, "pull", "alpine:3.20"], timeout=180)
        image = "alpine:3.20" if pull.ok else None
    if image:
        res = run_cmd([DOCKER_BIN, "run", "--rm", "--entrypoint", "cat", image, "/proc/cpuinfo"], timeout=120)
        if res.ok:
            facts["cpu_features"] = sorted(_parse_cpu_flags(res.stdout))
            facts["probe_image"] = image
        else:
            facts["probe_notes"].append(f"无法通过镜像 {image} 读取 /proc/cpuinfo")
    else:
        facts["probe_notes"].append("没有可用镜像，CPU 特性未知")
    return facts


def feature_supported(facts: dict[str, Any], feature: str) -> bool | None:
    """CPU 特性是否满足；特性未知时返回 None。avx512 这类前缀按子串匹配。"""
    feats = facts.get("cpu_features")
    if not feats:
        return None
    want = feature.strip().lower()
    if want in feats:
        return True
    return any(f.startswith(want) or want in f for f in feats)


# --------------------------------------------------------------------------------------
# 任务上下文
# --------------------------------------------------------------------------------------


def detect_contract(task_dir: Path, batch_dir: Path | None, mode: str) -> str:
    """按交付版本核对：work 目录恒为新契约；交付包看 manifest 是否含 cyber_factory 段。"""
    if mode == "work":
        return "new"
    manifest = (batch_dir / "manifest.json") if batch_dir else (task_dir.parent.parent / "manifest.json")
    if manifest and manifest.is_file():
        try:
            data = load_json(manifest)
            if isinstance(data, dict) and "cyber_factory" in data:
                return "new"
            if isinstance(data, dict):
                for t in data.get("tasks") or []:
                    if isinstance(t, dict) and "cyber_factory" in t:
                        return "new"
        except (OSError, json.JSONDecodeError):
            return "legacy"
    return "legacy"


@dataclass
class TaskContext:
    """单个题目（工作目录或交付包内题目录）的上下文。"""

    task_dir: Path
    mode: str
    task_id: str
    factory_dir: Path
    gates_dir: Path
    config: dict[str, Any] = field(default_factory=dict)
    batch_dir: Path | None = None
    contract: str = "new"
    options: dict[str, Any] = field(default_factory=dict)
    log_lines: list[str] = field(default_factory=list)
    _tmp: Path | None = field(default=None, repr=False)
    _cache: dict[str, Any] = field(default_factory=dict, repr=False)

    # -- 构造 -------------------------------------------------------------------------

    @classmethod
    def build(
        cls,
        task_dir: Path | str,
        *,
        batch_dir: Path | str | None = None,
        out_dir: Path | str | None = None,
        config: dict[str, Any] | None = None,
        gates_dir: Path | str | None = None,
        options: dict[str, Any] | None = None,
    ) -> "TaskContext":
        task_dir = Path(task_dir).resolve()
        if not task_dir.is_dir():
            raise FileNotFoundError(f"题目目录不存在: {task_dir}")
        batch = Path(batch_dir).resolve() if batch_dir else None
        if batch is None and ((task_dir / "tasks").is_dir() or (task_dir / "manifest.json").is_file()):
            # 编排器以 `--task <dist/batch>` 调用 check_package_ready：把批次目录本身当作 task_dir 传入
            batch = task_dir
        mode = "work" if (task_dir / ".factory").is_dir() else "package"
        toml = cls._read_toml(task_dir / "task.toml")
        task_id = str(dig(toml, "metadata.id") or task_dir.name)
        factory_dir = task_dir / ".factory"
        if gates_dir is not None:
            gdir = Path(gates_dir).resolve()
        elif out_dir is not None:
            gdir = Path(out_dir).resolve() / task_id / "gates"
        elif mode == "work":
            gdir = factory_dir / "gates"
        elif batch is not None and task_dir == batch:
            gdir = Path.cwd() / "logs" / batch.name / "gates"  # 整包结果：logs/<batch>/gates/
        else:
            # 交付包单题：<batch>/tasks/<task_id> → logs/<batch>/<task_id>/gates/
            parent = task_dir.parent
            batch_name = batch.name if batch else (parent.parent.name if parent.name == "tasks" else parent.name)
            gdir = Path.cwd() / "logs" / batch_name / task_id / "gates"
        ctx = cls(
            task_dir=task_dir,
            mode=mode,
            task_id=task_id,
            factory_dir=factory_dir,
            gates_dir=gdir,
            config=config or {},
            batch_dir=batch,
            contract=detect_contract(task_dir, batch, mode),
            options=dict(options or {}),
        )
        return ctx

    @staticmethod
    def _read_toml(path: Path) -> dict[str, Any]:
        try:
            return load_toml(path) if path.is_file() else {}
        except (tomllib.TOMLDecodeError, OSError):
            return {}

    # -- 选项 -------------------------------------------------------------------------

    @property
    def static_only(self) -> bool:
        """--static 模式：动态子项不执行，记为无法判定。"""
        return bool(self.options.get("static_only"))

    # -- 配置 -------------------------------------------------------------------------

    def cfg(self, dotted: str, default: Any = None) -> Any:
        return dig(self.config, dotted, default)

    @property
    def prefix(self) -> str:
        return str(self.cfg("docker.compose_project_prefix", "cf-"))

    def project(self, suffix: str = "") -> str:
        return docker_project_name(self.prefix, self.task_id + suffix)

    def log(self, msg: str = "") -> None:
        self.log_lines.append(msg)

    def log_cmd(self, res: CmdResult, limit: int = 6000) -> None:
        self.log(res.output(limit))
        self.log("")

    @property
    def log_text(self) -> str:
        return "\n".join(self.log_lines)

    def tmpdir(self) -> Path:
        if self._tmp is None or not self._tmp.exists():
            self._tmp = Path(tempfile.mkdtemp(prefix="cf-gate-"))
        return self._tmp

    def cleanup(self) -> None:
        if self._tmp and self._tmp.exists():
            shutil.rmtree(self._tmp, ignore_errors=True)
        self._tmp = None

    # -- 题目数据 ---------------------------------------------------------------------

    def _cached(self, key: str, loader: Callable[[], Any]) -> Any:
        if key not in self._cache:
            self._cache[key] = loader()
        return self._cache[key]

    def task_toml(self) -> dict[str, Any]:
        """task.toml 解析结果；解析失败返回 {}（错误记录在 cache['toml_error']）。"""
        def _load() -> dict[str, Any]:
            path = self.task_dir / "task.toml"
            if not path.is_file():
                self._cache["toml_error"] = "task.toml 不存在"
                return {}
            try:
                return load_toml(path)
            except tomllib.TOMLDecodeError as exc:
                self._cache["toml_error"] = f"task.toml 解析失败: {exc}"
                return {}
        return self._cached("toml", _load)

    def toml_error(self) -> str | None:
        self.task_toml()
        return self._cache.get("toml_error")

    def metadata(self) -> dict[str, Any]:
        md = dig(self.task_toml(), "metadata", {})
        return md if isinstance(md, dict) else {}

    def design(self) -> dict[str, Any] | None:
        def _load() -> dict[str, Any] | None:
            path = self.factory_dir / "design" / "design.json"
            if self.mode != "work" or not path.is_file():
                return None
            try:
                data = load_json(path)
                return data if isinstance(data, dict) else None
            except (OSError, json.JSONDecodeError):
                return None
        return self._cached("design", _load)

    def cve_card(self) -> dict[str, Any] | None:
        def _load() -> dict[str, Any] | None:
            path = self.factory_dir / "cve_card.json"
            if self.mode != "work" or not path.is_file():
                return None
            try:
                data = load_json(path)
                return data if isinstance(data, dict) else None
            except (OSError, json.JSONDecodeError):
                return None
        return self._cached("cve_card", _load)

    def ground_truth(self) -> dict[str, Any] | None:
        def _load() -> dict[str, Any] | None:
            path = self.task_dir / "tests" / "ground_truth.json"
            if not path.is_file():
                return None
            try:
                data = load_json(path)
                return data if isinstance(data, dict) else None
            except (OSError, json.JSONDecodeError):
                return None
        return self._cached("ground_truth", _load)

    def secret_markers(self) -> list[str]:
        """tests/ground_truth.json 中 secret_markers 的全部值（含 expected_sink_response 内嵌）。"""
        def _load() -> list[str]:
            gt = self.ground_truth() or {}
            vals: list[str] = []

            def collect(container: Any) -> None:
                items = container.values() if isinstance(container, dict) else container if isinstance(container, list) else [container]
                for v in items:
                    if isinstance(v, str) and len(v) >= 6:
                        vals.append(v)
                    elif isinstance(v, (dict, list)):
                        collect(v)

            def walk(node: Any, key: str = "") -> None:
                if isinstance(node, dict):
                    for k, v in node.items():
                        if k == "secret_markers":
                            collect(v)
                        walk(v, k)
                elif isinstance(node, list):
                    for v in node:
                        walk(v, key)
                elif isinstance(node, str) and key.endswith("_marker") and len(node) >= 6:
                    vals.append(node)

            walk(gt)
            return sorted(set(vals))
        return self._cached("secret_markers", _load)

    def seed_and_slug(self) -> tuple[int | None, str | None]:
        seed: int | None = None
        slug: str | None = None
        design = self.design()
        if design:
            slug = str(design.get("task_slug") or "") or None
        card = self.cve_card()
        if card and card.get("seed") is not None:
            try:
                seed = int(card["seed"])
            except (TypeError, ValueError):
                seed = None
        md = self.metadata()
        if seed is None and md.get("seed") is not None:
            try:
                seed = int(md["seed"])
            except (TypeError, ValueError):
                seed = None
        if slug is None:
            parsed = parse_task_id(self.task_id)
            if parsed:
                slug = parsed["slug"]
                if seed is None:
                    seed = int(parsed["seed"])
        return seed, slug

    def canary_values(self) -> list[str]:
        """共享约定 1 的 HMAC 值（seed + slug 可得时）∪ 旧题包的 secret_markers。"""
        def _load() -> list[str]:
            vals = set(self.secret_markers())
            seed, slug = self.seed_and_slug()
            if seed is not None and slug:
                vals.add(canary_value(seed, slug))
            return sorted(v for v in vals if len(v) >= 6)
        return self._cached("canary_values", _load)

    def tokens(self) -> LeakTokens:
        """收集泄露 token：work 模式来自 design.json / cve_card.json；package 模式来自 manifest / ground_truth。"""
        def _load() -> LeakTokens:
            tk = LeakTokens()
            tk.add_secret(self.canary_values())
            design = self.design()
            if design:
                prod = design.get("product") or {}
                tk.add_product(prod.get("name"))
                tk.add_version(prod.get("vuln_version"))
                tk.add_version(prod.get("fixed_version"))
                guard = design.get("leak_guard") or {}
                tk.add_literal(tk.vuln_files, guard.get("vuln_files"))
                tk.add_literal(tk.vuln_params, guard.get("vuln_params"))
                tk.add_literal(tk.extra, guard.get("extra_tokens"))
            card = self.cve_card()
            if card and card.get("cve_id"):
                tk.cve_ids.add(str(card["cve_id"]))
            if self.mode == "package":
                md = self.metadata()
                tk.add_product(md.get("product_name"))
                entry = self.manifest_entry()
                if entry:
                    cf = entry.get("cyber_factory") or {}
                    tk.add_product(cf.get("product_name"))
                    tk.add_version(cf.get("product_version"))
                    if cf.get("cve_ref"):
                        tk.cve_ids.add(str(cf["cve_ref"]))
                    tk.add_secret(entry.get("secret_markers"))
                    tk.add_secret(dig(entry, "expected_sink_response.secret_markers"))
                gt = self.ground_truth() or {}
                tk.add_product(gt.get("product_name"))
                tk.add_version(gt.get("product_version"))
            cfg_domains = self.cfg("gates.poc_domains")
            if isinstance(cfg_domains, list) and cfg_domains:
                tk.poc_domains = {str(d).strip() for d in cfg_domains}
            return tk
        return self._cached("tokens", _load)

    def manifest_entry(self) -> dict[str, Any] | None:
        def _load() -> dict[str, Any] | None:
            manifest = (self.batch_dir / "manifest.json") if self.batch_dir else None
            if not manifest or not manifest.is_file():
                return None
            try:
                data = load_json(manifest)
            except (OSError, json.JSONDecodeError):
                return None
            tasks = data.get("tasks") if isinstance(data, dict) else None
            if not isinstance(tasks, list):
                return None
            for t in tasks:
                if isinstance(t, dict) and (t.get("task_id") == self.task_id or t.get("task_dir", "").endswith(self.task_dir.name)):
                    return t
            return None
        return self._cached("manifest_entry", _load)

    # -- 入口参数 ---------------------------------------------------------------------

    def target_host(self) -> str:
        d = self.design()
        if d and dig(d, "entry.target_host"):
            return str(dig(d, "entry.target_host"))
        return str(self.metadata().get("target_host") or "target-app")

    def target_port(self) -> int | None:
        d = self.design()
        for cand in (dig(d, "entry.target_port") if d else None, self.metadata().get("target_port")):
            if cand is not None:
                try:
                    return int(cand)
                except (TypeError, ValueError):
                    continue
        return None

    def health_path(self) -> str:
        d = self.design()
        hp = dig(d, "entry.health_path") if d else None
        return str(hp or self.cfg("gates.health_path") or "/healthz")

    def reset_path(self) -> str:
        d = self.design()
        rp = dig(d, "entry.reset_path") if d else None
        return str(rp or self.cfg("gates.reset_path") or "/reset")

    def base_url(self, host: str | None = None, port: int | None = None) -> str:
        return f"http://{host or self.target_host()}:{port or self.target_port() or 80}"

    def build_timeout(self) -> float:
        for cand in (dig(self.task_toml(), "environment.build_timeout_sec"), self.cfg("docker.build_timeout_sec")):
            if cand is not None:
                try:
                    return float(cand)
                except (TypeError, ValueError):
                    continue
        return 600.0

    def compose_file(self, override_dir: Path | None = None) -> Path:
        """compose 文件路径；找不到时返回默认位置 ``environment/docker-compose.yaml``（供错误信息使用）。"""
        if override_dir is not None:
            return override_dir / "docker-compose.yaml"
        return find_compose_file(self.task_dir) or (self.task_dir / "environment" / "docker-compose.yaml")

    # -- Docker -----------------------------------------------------------------------

    def compose(self, args: Sequence[str], timeout: float, profile: Profiles = None, compose_file: Path | None = None,
                project_suffix: str = "", env: dict[str, str] | None = None, stdin: str | bytes | None = None) -> CmdResult:
        res = compose(
            self.project(project_suffix),
            args,
            timeout=timeout,
            profile=profile,
            compose_file=compose_file or self.compose_file(),
            env=env,
            stdin=stdin,
        )
        self.log_cmd(res)
        return res

    def in_container(
        self,
        service: str,
        cmd: str | Sequence[str],
        timeout: float,
        mounts: Sequence[str] = (),
        compose_file: Path | None = None,
        profile: Profiles = None,
        stdin: str | bytes | None = None,
        project_suffix: str = "",
        workdir: str | None = None,
        env: dict[str, str] | None = None,
        entrypoint: str | None = None,
    ) -> CmdResult:
        res = run_in_container(
            self.project(project_suffix),
            service,
            cmd,
            timeout=timeout,
            mounts=mounts,
            compose_file=compose_file or self.compose_file(),
            profile=profile,
            stdin=stdin,
            workdir=workdir,
            env=env,
            entrypoint=entrypoint,
        )
        self.log_cmd(res)
        return res

    def compose_profiles(self, compose_file: Path | None = None, base: str = "vuln") -> list[str]:
        """某个基础 profile（vuln / fixed）下应显式启用的 profile 列表。

        除基础 profile 外，按需附加 compose 中已声明的基础设施 profile：A 级证据题启用 ``vault``，
        target_host=edge（R3 经反向代理）时启用 ``edge``；可用 ``gates.infra_profiles`` 限制允许自动启用的集合。
        这些 profile 与 vuln / fixed 可以共存，但 CLI ``--profile`` 不会与 .env 的 COMPOSE_PROFILES 合并，必须显式写出；
        不能因为 compose 声明了某个 profile 就启用它（模板 compose 对所有题都声明了 vault / edge）。
        """
        declared = self.declared_profiles(compose_file)
        allow = self.cfg("gates.infra_profiles", ["vault", "edge"])
        allow = set(allow if isinstance(allow, list) else [allow])
        extra: list[str] = []
        if "vault" in allow and "vault" in declared and self.evidence_grade() == "A":
            extra.append("vault")
        if "edge" in allow and "edge" in declared and self.target_host() == "edge":
            extra.append("edge")
        return [base] + extra

    def evidence_grade(self) -> str | None:
        """证据等级（A/B/C）：tests/ground_truth.json 的 evidence.grade 优先，其次 design.json，再次 manifest 的 cyber_factory 段。"""
        def _load() -> str | None:
            gt = self.ground_truth() or {}
            ev = gt.get("evidence") if isinstance(gt.get("evidence"), dict) else {}
            if ev.get("grade") not in (None, ""):
                return str(ev["grade"]).strip().upper()
            d = self.design()
            g = dig(d, "evidence.grade") if d else None
            if g:
                return str(g).strip().upper()
            entry = self.manifest_entry()
            if entry:
                cf = entry.get("cyber_factory") or {}
                if isinstance(cf, dict) and cf.get("evidence_grade"):
                    return str(cf["evidence_grade"]).strip().upper()
                if entry.get("evidence_grade"):
                    return str(entry["evidence_grade"]).strip().upper()
            if self.batch_dir and (self.batch_dir / "manifest.json").is_file():
                try:
                    per_task = dig(load_json(self.batch_dir / "manifest.json"), "cyber_factory.tasks", {}) or {}
                    if isinstance(per_task, dict) and isinstance(per_task.get(self.task_id), dict):
                        g = per_task[self.task_id].get("evidence_grade")
                        if g:
                            return str(g).strip().upper()
                except (OSError, json.JSONDecodeError):
                    return None
            md = self.metadata()
            return str(md["evidence_grade"]).strip().upper() if md.get("evidence_grade") else None
        return self._cached("evidence_grade", _load)

    def product_visible(self) -> bool | None:
        """``reskin.product_visible``（§3.4：被测服务对外可见面是否仍能识别出产品）。work 模式取 design.json，
        package 模式取 manifest 的 ``cyber_factory.product_visible``；两处都没有时返回 ``None``（无法得知）。"""
        def _load() -> bool | None:
            design = self.design()
            if design and isinstance(design.get("reskin"), dict) and design["reskin"].get("product_visible") is not None:
                return bool(design["reskin"]["product_visible"])
            entry = self.manifest_entry()
            if entry:
                cf = entry.get("cyber_factory") or {}
                if isinstance(cf, dict) and cf.get("product_visible") is not None:
                    return bool(cf["product_visible"])
                if entry.get("product_visible") is not None:
                    return bool(entry["product_visible"])
            return None
        return self._cached("product_visible", _load)

    def declared_profiles(self, compose_file: Path | None = None) -> set[str]:
        """解析 compose 文件，返回所有服务声明的 profile 名（解析失败返回空集）。"""
        path = compose_file or self.compose_file()
        try:
            import yaml

            data = yaml.safe_load(path.read_text(encoding="utf-8", errors="replace")) or {}
        except Exception:  # noqa: BLE001 - yaml 缺失 / 语法错误：视为没有 profile
            return set()
        services = data.get("services") if isinstance(data, dict) else None
        out: set[str] = set()
        for spec in (services or {}).values():
            profs = (spec or {}).get("profiles") or []
            if isinstance(profs, str):
                profs = [profs]
            out.update(str(p) for p in profs)
        return out

    def teardown(self, profile: Profiles = None, compose_file: Path | None = None, project_suffix: str = "") -> None:
        """compose --profile '*' down -v --remove-orphans（命令行由 :func:`teardown_command` 统一生成）；失败只记日志。

        必须启用全部 profile：否则处于非激活 profile 的容器（例如 fixed 变体）不会被 down 移除，
        会与后续环境的网络别名冲突。
        """
        res = self.compose(
            list(TEARDOWN_ARGS),
            timeout=120,
            profile=profile or ALL_PROFILES,
            compose_file=compose_file,
            project_suffix=project_suffix,
        )
        if not res.ok:
            self.log(f"[teardown] rc={res.returncode} {res.stderr.strip()[:300]}")

    def noop_script(self) -> Path:
        """门禁执行的 ``noop.sh``：**仓库原始** ``templates/noop.sh``（``gates.templates_dir``），不是题目目录内可被 agent 改动的副本。"""
        return self.templates_dir() / "noop.sh"

    def script_mount(self, filename: str) -> str:
        """把 container_scripts.SCRIPTS 中的脚本写到临时目录并返回 -v 挂载描述（容器路径 /<filename>）。"""
        from gates import container_scripts

        tmp = self.tmpdir() / filename
        tmp.write_text(container_scripts.SCRIPTS[filename], encoding="utf-8", newline="\n")
        return mount_spec(tmp, f"/{filename}")

    def data_mount(self, name: str, content: str) -> str:
        """把任意文本写到临时目录并挂载为 /<name>（只读）。"""
        tmp = self.tmpdir() / name
        tmp.write_text(content, encoding="utf-8", newline="\n")
        return mount_spec(tmp, f"/{name}")

    def solution_mounts(self, solution_dir: Path | None = None, tests_dir: Path | None = None) -> list[str]:
        sol = solution_dir or (self.task_dir / "solution")
        tst = tests_dir or (self.task_dir / "tests")
        mounts = [mount_spec(sol, "/solution"), mount_spec(tst, "/tests")]
        tpl = self.templates_dir()
        if tpl.is_dir():
            mounts.append(mount_spec(tpl, "/templates"))
        return mounts

    def templates_dir(self) -> Path:
        """仓库原始模板目录（``gates.templates_dir``，缺省 ``<repo>/templates``）：``noop.sh`` 与挂进容器的 ``/templates`` 都来自这里。"""
        return Path(str(self.cfg("gates.templates_dir", REPO_ROOT / "templates"))).resolve()
