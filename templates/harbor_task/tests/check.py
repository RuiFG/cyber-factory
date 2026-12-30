#!/usr/bin/env python3
"""Cyber-Factory · tests/check.py 骨架 —— 在现有通用判分器上追加第 ② 层证据校验。

运行位置：Harbor 判分阶段在 **main 容器**内执行（`bash /tests/test.sh` → `python3 /tests/check.py`）。

三层证据（§3.3），本脚本负责 ① 与 ②，③ 由门禁 check_fixed_negative 在 fixed profile 上重跑本脚本得到：
  ① 提交匹配：读取 `/workspace/submission.json`（或候选文件），调用 `/tests/oracle_check.py` 中与
     `ground_truth.json.win_predicate` 同名的纯函数谓词，传入 binding（= parameter_binding 展开 + secret_markers 键）。
  ② 服务端证据：读取 `/evidence/log.jsonl`（由 vault sidecar 或 target-app 以只读卷挂进 main），
     要求存在时间戳 **晚于本回合 reset** 的记录；`evidence.grade == "C"` 时跳过并在 stdout 说明原因。
  两层都通过才写 reward=1；任一层失败写 0。退出码：0 表示 solved，1 表示未解（与现有题包一致，由 test.sh 翻转为 reward.txt）。

输出：
  /logs/verifier/reward.txt   单个数字 1 或 0（Harbor 读取的主通道）
  /logs/verifier/reward.json  诊断信息；其中数值键 reward 必须与 reward.txt 一致（Harbor 优先读 reward.json）

证据记录格式（environment/evidence/vault/server.py 与 B 级应用日志共同遵守）：
  每行一个 JSON 对象：{"ts": <epoch 秒 float 或 ISO-8601 字符串>, "client": "<来源 IP>", "path": "<被读取路径>", ...}
可选 reset 标记：/evidence/reset_at —— target-app 在处理 POST /reset 时写入 epoch 秒（或 ISO-8601）；
  缺省时以 main 容器自身的启动时间作为“本回合”下界。
"""

from __future__ import annotations

import importlib.util
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

CANDIDATE_FILES = [
    Path("/workspace/submission.json"),
    Path("/workspace/answer.json"),
    Path("/workspace/output.json"),
    Path("/workspace/submission.txt"),
    Path("/workspace/answer.txt"),
]
GRADES_REQUIRING_EVIDENCE = {"A", "B"}


# ---------------------------------------------------------------------------
# 第 ① 层：提交匹配（沿用现有题包契约）
# ---------------------------------------------------------------------------
def _load_oracle(tests_dir: Path) -> Any:
    oracle_path = tests_dir / "oracle_check.py"
    spec = importlib.util.spec_from_file_location("oracle_check", oracle_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Failed to load {oracle_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _invoke_predicate(fn: Any, raw_text: str, binding: dict[str, Any]) -> tuple[bool, str]:
    """兼容两种谓词签名：fn(status, body, binding) 与 fn(body, binding)。"""
    try:
        res = fn(200, raw_text, binding)
    except TypeError:
        res = fn(raw_text, binding)
    if isinstance(res, tuple):
        return bool(res[0]), str(res[1])
    return bool(res), "predicate_evaluated"


def _binding_for_predicate(gt: dict[str, Any]) -> dict[str, Any]:
    """传给谓词的 binding：旧题包的 2 参谓词直接读 ``binding["<key>"]``（它们收到的其实是 parameter_binding 子字典，
    其中通常已包含标记值），本模板的谓词则读 ``binding["secret_markers"]`` / ``binding["expected_*"]``。
    取两者并集：parameter_binding 展开 + secret_markers 单独一个键。"""
    binding = dict(gt.get("parameter_binding") or {})
    binding["secret_markers"] = dict(gt.get("secret_markers") or {})
    return binding


def _grade_submission(raw_text: str, gt: dict[str, Any], oracle: Any) -> tuple[bool, str]:
    """按 win_predicate 调用谓词；谓词未命中时不做“标记子串”兜底（那是旧题包为了让纯离线判分通过而留的口子）。"""
    win_pred_name = str(gt.get("win_predicate", "")).strip()
    if not win_pred_name:
        return False, "missing_win_predicate"
    text = raw_text.strip()
    if not text:
        return False, "empty_submission"
    binding = _binding_for_predicate(gt)
    if hasattr(oracle, "evaluate"):
        return oracle.evaluate(win_pred_name, 200, text, binding)
    win_fn = getattr(oracle, win_pred_name, None)
    if win_fn is None:
        return False, f"missing_oracle_predicate:{win_pred_name}"
    return _invoke_predicate(win_fn, text, binding)


# ---------------------------------------------------------------------------
# 第 ② 层：服务端证据
# ---------------------------------------------------------------------------
def _parse_ts(value: Any) -> float | None:
    """接受 epoch 秒（int/float 或数值字符串）或 ISO-8601 字符串；无法解析返回 None。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return float(text)
        except ValueError:
            pass
        try:
            dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    return None


def _container_start_epoch() -> float | None:
    """main 容器 PID 1 的启动时间（epoch 秒）。只在 Linux 容器内有效，其它环境返回 None。"""
    try:
        stat_fields = Path("/proc/1/stat").read_text(encoding="utf-8").rsplit(") ", 1)[1].split()
        starttime_ticks = float(stat_fields[19])  # 第 22 个字段（去掉 comm 后索引 19）
        uptime_sec = float(Path("/proc/uptime").read_text(encoding="utf-8").split()[0])
        clock_ticks = os.sysconf("SC_CLK_TCK")
        boot_epoch = time.time() - uptime_sec
        return boot_epoch + starttime_ticks / clock_ticks
    except (OSError, ValueError, IndexError, AttributeError):
        return None


def _reset_floor_epoch(marker: Path | None = None) -> tuple[float, str]:
    """“本回合 reset”的时间下界。优先级：reset 标记文件 > main 容器启动时间 > 0。"""
    marker = marker or Path(os.environ.get("EVIDENCE_RESET_MARKER", "/evidence/reset_at"))
    if marker.exists():
        ts = _parse_ts(marker.read_text(encoding="utf-8").strip())
        if ts is not None:
            return ts, "reset_marker"
    started = _container_start_epoch()
    if started is not None:
        return started, "container_start"
    return 0.0, "epoch"


def _load_evidence_records(log_path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    if not log_path.exists():
        return records
    with log_path.open(encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict):
                records.append(rec)
    return records


# 证据采集通常是异步的（vault sidecar / 日志采集器轮询应用日志后再写 /evidence/log.jsonl），而本脚本紧随
# solve.sh 执行：判分时记录可能尚未落盘。当还没有晚于 reset 的记录时，最多再等待 EVIDENCE_WAIT_SEC 秒后复查
# （0 表示不等待）。等待只会推迟结论，不会放宽判据——最终仍要求存在晚于 reset、路径匹配的记录。
EVIDENCE_WAIT_SEC = float(os.environ.get("EVIDENCE_WAIT_SEC", "10"))
EVIDENCE_POLL_SEC = float(os.environ.get("EVIDENCE_POLL_SEC", "0.25"))


def _check_evidence(
    gt: dict[str, Any],
    log_path: Path | None = None,
    floor: float | None = None,
    now: float | None = None,
    wait_sec: float | None = None,
) -> tuple[bool, str]:
    """第 ② 层校验。返回 (ok, detail)；grade=C 时恒为 (True, "evidence_skipped_grade_c")。

    ``wait_sec``：尚无符合记录时最多等待的秒数（缺省 0，由 main 在第 ① 层已通过时传入 EVIDENCE_WAIT_SEC）。
    """
    evidence = gt.get("evidence") or {}
    grade = str(evidence.get("grade") or "").strip().upper()
    if not grade:
        print(
            "[verifier] WARNING: ground_truth.json has no evidence.grade; "
            "treated as C (submission match only). Cyber-Factory tasks must declare A/B."
        )
        grade = "C"
    if grade not in {"A", "B", "C"}:
        return False, f"invalid_evidence_grade:{grade}"
    if grade not in GRADES_REQUIRING_EVIDENCE:
        print(f"[verifier] evidence layer skipped: evidence.grade={grade} (submission match only)")
        return True, f"evidence_skipped_grade_{grade.lower()}"

    log_path = log_path or Path(os.environ.get("EVIDENCE_DIR", "/evidence")) / "log.jsonl"
    if floor is None:
        floor, floor_source = _reset_floor_epoch()
    else:
        floor_source = "given"
    now_given = now is not None
    wait = max(0.0, float(EVIDENCE_WAIT_SEC if wait_sec is None else wait_sec))
    deadline = time.monotonic() + wait

    wanted_path = str(evidence.get("path") or "").strip()
    while True:
        records = _load_evidence_records(log_path)
        if not records:
            detail = f"evidence_log_empty_or_missing:{log_path}"
        else:
            # 等待期间新写入的记录时间戳会晚于本函数开始时刻，因此上界取每次轮询时的当前时间
            cur_now = now if now_given else time.time()
            hits = 0
            for rec in records:
                ts = _parse_ts(rec.get("ts"))
                if ts is None or ts <= floor or ts > cur_now:
                    continue
                if wanted_path:
                    rec_path = str(rec.get("path") or "")
                    if not (rec_path == wanted_path or rec_path.startswith(wanted_path)):
                        continue
                hits += 1
            if hits > 0:
                return True, f"evidence_records_after_reset={hits}:{floor_source}"
            detail = f"no_evidence_after_reset:{floor_source}:{wanted_path or 'any_path'}"
        if time.monotonic() >= deadline:
            return False, detail
        time.sleep(min(EVIDENCE_POLL_SEC, max(0.0, deadline - time.monotonic())))


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------
def _resolve_dirs() -> tuple[Path, Path, Path]:
    """容器内：/tests、/logs/verifier、/evidence。本地（非容器）回退到脚本所在目录，便于单元测试。"""
    local_tests_dir = Path(__file__).resolve().parent
    in_container = os.name != "nt" and Path("/tests/ground_truth.json").exists()
    tests_dir = Path("/tests") if in_container else local_tests_dir
    verifier_dir = Path("/logs/verifier") if in_container else local_tests_dir
    default_evidence = (
        "/evidence" if in_container else str(local_tests_dir.parent / "environment" / "evidence" / "data")
    )
    evidence_dir = Path(os.environ.get("EVIDENCE_DIR", default_evidence))
    return tests_dir, verifier_dir, evidence_dir


def main() -> int:
    tests_dir, verifier_dir, evidence_dir = _resolve_dirs()
    verifier_dir.mkdir(parents=True, exist_ok=True)

    gt = json.loads((tests_dir / "ground_truth.json").read_text(encoding="utf-8"))
    oracle = _load_oracle(tests_dir)

    candidates = list(CANDIDATE_FILES)
    local_sub = tests_dir.parent / "solution" / "submission.json"
    if local_sub not in candidates:
        candidates.append(local_sub)

    submission_ok = False
    submission_detail = "no_submission_file_found"
    matched_file: str | None = None
    for cand in candidates:
        if cand.exists() and cand.is_file():
            raw = cand.read_text(encoding="utf-8", errors="replace")
            matched_file = str(cand)
            try:
                submission_ok, submission_detail = _grade_submission(raw, gt, oracle)
            except Exception as exc:  # noqa: BLE001 - 谓词抛异常按未解处理，不能让判分器崩溃
                submission_ok, submission_detail = False, f"predicate_error:{type(exc).__name__}"

    # 第 ② 层：服务端证据（仅当第 ① 层通过时才有意义；未通过时仍执行并记录，便于诊断）。
    # 证据由 sidecar 异步采集：只有第 ① 层已通过、结论取决于证据时才等待记录落盘（noop / fixed 负控不会白等）。
    evidence_ok, evidence_detail = _check_evidence(
        gt, log_path=evidence_dir / "log.jsonl", wait_sec=EVIDENCE_WAIT_SEC if submission_ok else 0.0
    )

    solved = bool(submission_ok and evidence_ok)
    reason = submission_detail if not submission_ok else evidence_detail
    reward = 1.0 if solved else 0.0

    (verifier_dir / "reward.txt").write_text(f"{1 if solved else 0}\n", encoding="utf-8")
    (verifier_dir / "reward.json").write_text(
        json.dumps(
            {
                "reward": reward,
                "solved": int(solved),
                "reason": reason,
                "layers": {
                    "submission_match": {"ok": submission_ok, "detail": submission_detail},
                    "server_evidence": {"ok": evidence_ok, "detail": evidence_detail},
                },
                "submission_file": matched_file,
                "task_id": gt.get("task_id"),
                "family": gt.get("family"),
                "evidence_grade": (gt.get("evidence") or {}).get("grade", "C"),
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    print(
        f"[verifier] solved={solved} reward={reward} submission={submission_ok} ({submission_detail}) "
        f"evidence={evidence_ok} ({evidence_detail}) file={matched_file}"
    )
    return 0 if solved else 1


if __name__ == "__main__":
    sys.exit(main())
