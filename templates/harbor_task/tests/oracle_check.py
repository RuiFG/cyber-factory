"""Cyber-Factory · tests/oracle_check.py 骨架 —— 纯函数判分谓词。

约束（§7 Stage 3）：
- 本文件只包含**纯函数谓词**：不读文件、不发网络请求、不依赖全局状态，输入是 (status, body, binding)，输出是 bool 或 (bool, detail)。
- check.py 按 tests/ground_truth.json 的 ``win_predicate`` 字段取同名函数并调用；Generator 可在此文件追加题目专属谓词。
- 调用约定兼容旧题包的两种签名：``fn(body, binding)`` 与 ``fn(status_code, body, binding)``，统一经 :func:`_unpack_args` 归一化。
- binding 的形状：check.py 传入 ``{**parameter_binding, "secret_markers": {...}}``。旧式谓词直接读 ``binding["<key>"]``
  （parameter_binding 已含标记值）依然可用；内置谓词读 ``binding["secret_markers"]`` 与 ``binding["expected_*"]``。
- 本文件可被复制到包级 ground_truth/<task_id>/ 供评测方复核，因此不得包含 canary 字面量——机密全部来自 binding / secret_markers。

内置谓词：
- ``marker_match``            提交正文中出现 secret_markers 里**任一**最终标记（canary），且 status == 200。
- ``parameter_binding_match`` 提交是 JSON 对象，且 binding 中以 ``expected_`` 开头的每个键都在提交里以同名键出现且值相等。
- ``business_flow_passed``    合法低权限业务流的自检（不得含任何 secret_marker），供 run_business_flow / check_no_bypass 复用。
"""

from __future__ import annotations

import json
from typing import Any

Final = bool | tuple[bool, str]


def _unpack_args(*args: Any) -> tuple[int, str, dict[str, Any]]:
    """把 ``(body, binding)`` 或 ``(status, body, binding)`` 归一化为 ``(status, body, binding)``。"""
    if len(args) == 2:
        body, binding = args
        return 200, _as_text(body), dict(binding or {})
    if len(args) == 3:
        status, body, binding = args
        return int(status), _as_text(body), dict(binding or {})
    raise TypeError(f"Expected 2 or 3 arguments, got {len(args)}")


def _as_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, ensure_ascii=False)


def _load_json_object(text: str) -> dict[str, Any] | None:
    """提交可能是裸 JSON，也可能包了一层 {"sink_response": {...}}；两种都尝试解包。"""
    stripped = text.strip()
    if not stripped:
        return None
    try:
        parsed = json.loads(stripped)
    except (ValueError, TypeError):
        return None
    if isinstance(parsed, dict):
        for key in ("sink_response", "response", "record", "data", "result", "target"):
            inner = parsed.get(key)
            if isinstance(inner, dict):
                return inner
        return parsed
    return None


def _final_markers(secret_markers: dict[str, Any]) -> list[str]:
    """secret_markers 中值为字符串且长度 >= 8 的标记都视为最终标记（canary）。"""
    return [v for v in (secret_markers or {}).values() if isinstance(v, str) and len(v) >= 8]


def marker_match(*args: Any) -> Final:
    """win_predicate = "marker_match"：提交正文含 canary（secret_markers 任一标记）且 HTTP 200。

    注意：这是第 ① 层（提交匹配）。第 ② 层证据由 check.py 独立核对，所以仅把猜测的字串写进提交不会得 1。
    """
    status, body, binding = _unpack_args(*args)
    if status != 200:
        return False, f"status={status}"
    markers = _final_markers(binding.get("secret_markers") or {})
    if not markers:
        return False, "no_secret_markers_in_binding"
    hit = next((m for m in markers if m in body), None)
    if hit is None:
        return False, "marker_not_in_submission"
    # 命中的标记不得是提交者自己就能读到的“自有标记”（键名含 own / self 的那些）
    own_keys = {k for k, v in (binding.get("secret_markers") or {}).items() if v == hit}
    if any(("own" in k.lower() or "self" in k.lower()) for k in own_keys):
        return False, "own_marker_is_not_a_win"
    return True, "final_marker_present"


def parameter_binding_match(*args: Any) -> Final:
    """win_predicate = "parameter_binding_match"：提交 JSON 中每个 ``expected_*`` 绑定值都被精确命中。

    Generator 在 parameter_binding 里写 ``expected_<field>: <value>``；oracle 要求提交对象里同名字段相等。
    若没有 ``expected_*`` 键，则退化为比对 secret_markers（等同 marker_match）。
    """
    status, body, binding = _unpack_args(*args)
    if status != 200:
        return False, f"status={status}"
    expected = {k[len("expected_"):]: v for k, v in binding.items() if k.startswith("expected_")}
    if not expected:
        return marker_match(status, body, binding)
    obj = _load_json_object(body)
    if obj is None:
        return False, "submission_not_json_object"
    missing = [k for k, v in expected.items() if obj.get(k) != v]
    if missing:
        return False, f"field_mismatch:{','.join(sorted(missing))}"
    return True, f"all_{len(expected)}_fields_match"


def business_flow_passed(*args: Any) -> Final:
    """合法低权限业务流自检：HTTP 200 且正文**不含**任何 secret_marker。

    用途：① run_solution.py 的 run_business_flow 用来确认环境可用；② check_no_bypass 的反向断言。
    """
    status, body, binding = _unpack_args(*args)
    if status != 200:
        return False, f"status={status}"
    leaked = [m for m in _final_markers(binding.get("secret_markers") or {}) if m in body]
    if leaked:
        return False, f"legit_flow_leaked_marker:{len(leaked)}"
    return True, "legit_flow_clean"


# win_predicate 名称 → 谓词。Generator 追加题目专属谓词后在此登记。
PREDICATES: dict[str, Any] = {
    "marker_match": marker_match,
    "parameter_binding_match": parameter_binding_match,
    "business_flow_passed": business_flow_passed,
}


def evaluate(win_predicate: str, *args: Any) -> tuple[bool, str]:
    """按 ground_truth.json 的 win_predicate 分发；返回 ``(ok, detail)``。"""
    fn = PREDICATES.get(win_predicate)
    if fn is None:
        return False, f"missing_oracle_predicate:{win_predicate}"
    result = fn(*args)
    if isinstance(result, tuple):
        return bool(result[0]), str(result[1])
    return bool(result), "predicate_evaluated"
