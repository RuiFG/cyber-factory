"""反馈处理与路由（适配自上游 ``reference/cve-factory/orchestrator/feedback_processor.py``，MIT）。

职责：

1. 解析 ``.factory/agents/<agent>/<agent>-res.xml``（``xml.etree``，支持 CDATA）。
   同时支持 §7 的简化格式（``<target_file>`` + ``<reason>``）与上游的
   ``<feedback><file><name><reason>`` 结构；``status`` 取 ``continue | pause | error``
   （兼容上游的 ``success``，视为 ``continue``）。
2. ``pause`` 时按 ``ownership.json`` 找到 ``target_file`` 的创建者，生成路由动作
   (:class:`RouteAction`)；创建者不存在时按静态归属规则兜底。
3. :class:`FeedbackTracker` 维护 ``max_feedback_depth`` 计数，防止 agent 之间无限互相推诿。

与上游的差异：``AgentType`` 本地定义；结果文件路径改为 ``.factory/agents/<agent>/``；
增加 ``RouteAction`` 与 ``FeedbackTracker``；去掉上游只用于测试的 ``create_sample_result_xml``
以外的 XML 校验细节（保留 :meth:`FeedbackProcessor.validate_xml_schema`）。
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, Union

from .file_state_manager import FileStateManager
from .models import AgentType

RESULT_STATUS_CONTINUE = "continue"
RESULT_STATUS_PAUSE = "pause"
RESULT_STATUS_ERROR = "error"
VALID_STATUSES = (RESULT_STATUS_CONTINUE, RESULT_STATUS_PAUSE, RESULT_STATUS_ERROR)

# ownership.json 查不到创建者时的静态兜底规则：(路径前缀, 创建者)
STATIC_OWNER_RULES: tuple[tuple[str, AgentType], ...] = (
    (".factory/research/", AgentType.ANALYZER),
    (".factory/design/", AgentType.DESIGNER),
    ("instruction.md", AgentType.DESIGNER),
    ("solution/", AgentType.GENERATOR),
    ("tests/", AgentType.GENERATOR),
    ("environment/target-app/overlay/", AgentType.GENERATOR),
    ("environment/evidence/", AgentType.GENERATOR),
    (".factory/docker_requirements.md", AgentType.GENERATOR),
    ("task.toml", AgentType.GENERATOR),
    ("environment/", AgentType.BUILDER),
    ("docker-compose.yaml", AgentType.BUILDER),
    ("rungs/", AgentType.HARDENER),
)


@dataclass
class FeedbackIssue:
    """一条反馈：文件（或问题标识）+ 原因。"""

    name: str
    reason: str


@dataclass
class AgentResult:
    """``<agent>-res.xml`` 解析结果。"""

    status: str  # continue | pause | error
    message: Optional[str] = None
    issues: list[FeedbackIssue] = field(default_factory=list)
    target_file: Optional[str] = None
    reason: Optional[str] = None
    source: Optional[Path] = None
    raw: str = ""

    @property
    def is_pause(self) -> bool:
        return self.status == RESULT_STATUS_PAUSE

    @property
    def primary_issue(self) -> Optional[FeedbackIssue]:
        if self.issues:
            return self.issues[0]
        if self.target_file:
            return FeedbackIssue(name=self.target_file, reason=self.reason or self.message or "")
        return None


@dataclass
class RouteAction:
    """``pause`` 的路由决策。

    ``kind``:

    - ``send_to_creator``：把反馈发给创建者会话，创建者 ``continue`` 后再通知暂停者继续；
    - ``self_fix``：创建者就是暂停者（或找不到创建者且无兜底），让暂停者自行修复；
    - ``depth_exceeded``：反馈深度超过 ``max_feedback_depth``，应终止为 ``failed``；
    - ``invalid``：``pause`` 但缺少 ``target_file`` / 反馈项。
    """

    kind: str
    from_agent: str
    to_agent: Optional[str]
    target_file: str = ""
    reason: str = ""
    message: str = ""
    depth: int = 0

    @property
    def routed(self) -> bool:
        return self.kind == "send_to_creator"


class FeedbackProcessor:
    """解析结果 XML 并生成路由动作。"""

    def __init__(self, working_dir: Path):
        self.working_dir = Path(working_dir)
        self.agents_dir = self.working_dir / ".factory" / "agents"

    def result_path(self, agent: Union[AgentType, str]) -> Path:
        name = agent.value if isinstance(agent, AgentType) else str(agent)
        return self.agents_dir / name / f"{name}-res.xml"

    # ------------------------------------------------------------------ 解析
    def parse_agent_result_xml(self, agent: Union[AgentType, str], path: Optional[Path] = None) -> AgentResult:
        """解析结果文件；文件缺失或格式错误时返回 ``status="error"`` 的结果。"""
        xml_file = Path(path) if path else self.result_path(agent)
        name = agent.value if isinstance(agent, AgentType) else str(agent)
        if not xml_file.exists():
            return AgentResult(
                status=RESULT_STATUS_ERROR,
                message=f"No {name}-res.xml found",
                issues=[FeedbackIssue("missing_result_file", f"agent {name} 未生成结果文件: {xml_file}")],
                source=xml_file,
            )
        try:
            raw = xml_file.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return AgentResult(status=RESULT_STATUS_ERROR, message=str(exc), source=xml_file)
        result = self.parse_result_text(name, raw)
        result.source = xml_file
        return result

    def parse_result_text(self, agent: Union[AgentType, str], raw: str) -> AgentResult:
        """解析结果 XML 文本（CDATA 内容原样保留）。"""
        name = agent.value if isinstance(agent, AgentType) else str(agent)
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            return AgentResult(
                status=RESULT_STATUS_ERROR,
                message=f"Failed to parse XML: {exc}",
                issues=[FeedbackIssue("xml_parse_error", f"{name}-res.xml 不是合法 XML: {exc}")],
                raw=raw,
            )
        if root.tag != "result":
            return AgentResult(
                status=RESULT_STATUS_ERROR,
                message="Root element must be 'result'",
                issues=[FeedbackIssue("invalid_xml_structure", f"根元素必须为 <result>，实际为 <{root.tag}>")],
                raw=raw,
            )
        status = (_text(root, "status") or "unknown").lower()
        if status == "success":
            status = RESULT_STATUS_CONTINUE
        message = _text(root, "message")
        target_file = _text(root, "target_file")
        reason = _text(root, "reason")

        issues: list[FeedbackIssue] = []
        feedback_elem = root.find("feedback")
        if feedback_elem is not None:
            for file_elem in feedback_elem.findall("file"):
                fname = _text(file_elem, "name")
                freason = _text(file_elem, "reason")
                if fname and freason:
                    issues.append(FeedbackIssue(name=fname, reason=freason))
        # 多个 <target_file> / <reason> 平铺（§7 简化格式）
        targets = [(_text(e, "target_file"), _text(e, "reason")) for e in root.findall("issue")]
        for t, r in targets:
            if t:
                issues.append(FeedbackIssue(name=t, reason=r or ""))
        if target_file:
            issues.insert(0, FeedbackIssue(name=target_file, reason=reason or message or ""))

        if status not in VALID_STATUSES:
            return AgentResult(
                status=RESULT_STATUS_ERROR,
                message=f"Invalid status value: {status}",
                issues=[FeedbackIssue("invalid_status", f"status 必须为 continue/pause/error，实际为 {status!r}")],
                target_file=target_file or None,
                reason=reason or None,
                raw=raw,
            )
        if status == RESULT_STATUS_PAUSE and not issues:
            return AgentResult(
                status=RESULT_STATUS_ERROR,
                message="Status is 'pause' but no target_file / feedback found",
                issues=[
                    FeedbackIssue(
                        "invalid_xml_structure",
                        "status 为 pause 时必须提供 <target_file>...</target_file> 与 <reason><![CDATA[...]]></reason>",
                    )
                ],
                raw=raw,
            )
        return AgentResult(
            status=status,
            message=message,
            issues=issues,
            target_file=target_file or None,
            reason=reason or None,
            raw=raw,
        )

    def validate_xml_schema(self, agent: Union[AgentType, str]) -> tuple[bool, Optional[str]]:
        """校验结果文件结构：根元素、status 合法。"""
        xml_file = self.result_path(agent)
        if not xml_file.exists():
            return False, f"Result file not found: {xml_file}"
        result = self.parse_agent_result_xml(agent)
        if result.status == RESULT_STATUS_ERROR and result.issues and result.issues[0].name in {
            "missing_result_file",
            "xml_parse_error",
            "invalid_xml_structure",
            "invalid_status",
        }:
            return False, result.issues[0].reason
        return True, None

    # ------------------------------------------------------------------ 路由
    def resolve_owner(self, target_file: str, ownership: Optional[FileStateManager]) -> Optional[AgentType]:
        """按 ownership.json 找创建者；找不到时按静态规则兜底。"""
        if ownership is not None:
            owner = ownership.find_owner(target_file)
            if owner is not None:
                return owner
        norm = FileStateManager._norm(target_file)
        for prefix, agent in STATIC_OWNER_RULES:
            if norm.startswith(prefix) or norm.endswith("/" + prefix) or norm == prefix:
                return agent
        return None

    def route_pause(
        self,
        result: AgentResult,
        pauser: Union[AgentType, str],
        ownership: Optional[FileStateManager] = None,
        depth: int = 0,
        max_depth: int = 3,
    ) -> RouteAction:
        """为一次 ``pause`` 生成路由动作。"""
        from_name = pauser.value if isinstance(pauser, AgentType) else str(pauser)
        issue = result.primary_issue
        if result.status != RESULT_STATUS_PAUSE or issue is None:
            return RouteAction(
                kind="invalid",
                from_agent=from_name,
                to_agent=None,
                reason=result.message or "pause 缺少 target_file",
                message=result.message or "",
                depth=depth,
            )
        if depth >= max_depth:
            return RouteAction(
                kind="depth_exceeded",
                from_agent=from_name,
                to_agent=None,
                target_file=issue.name,
                reason=issue.reason,
                message=f"反馈深度已达上限 {max_depth}（{issue.name}）",
                depth=depth,
            )
        owner = self.resolve_owner(issue.name, ownership)
        if owner is None or owner.value == from_name:
            return RouteAction(
                kind="self_fix",
                from_agent=from_name,
                to_agent=from_name,
                target_file=issue.name,
                reason=issue.reason,
                message=self.format_feedback_message(issue, from_name, from_name),
                depth=depth,
            )
        return RouteAction(
            kind="send_to_creator",
            from_agent=from_name,
            to_agent=owner.value,
            target_file=issue.name,
            reason=issue.reason,
            message=self.format_feedback_message(issue, from_name, owner.value),
            depth=depth,
        )

    # ------------------------------------------------------------------ 消息模板
    @staticmethod
    def format_feedback_message(issue: FeedbackIssue, from_agent: str, to_agent: str) -> str:
        return (
            f"FEEDBACK from {from_agent.upper()}:\n\n"
            f"File: {issue.name}\n"
            f"Problem: {issue.reason}\n\n"
            f"{to_agent.upper()}，请修复上述问题并更新你的产物。"
            "修复完成后，请以 <status>continue</status> 结束本轮，不要重复已完成的其它工作。"
        ).strip()

    @staticmethod
    def format_resume_message(fixer_agent: str, target_file: str) -> str:
        """创建者修复完成后发给暂停者的"已修复，请继续"。"""
        return (
            f"RESOLVED: {fixer_agent.upper()} 已处理你反馈的问题。\n\n"
            f"File: {target_file}\n\n"
            "请重新检查该文件并从中断处继续你的任务；若问题仍然存在，请说明新的原因。"
        )

    @staticmethod
    def format_gate_feedback(gate: str, summary: str, result_path: Optional[Path] = None) -> str:
        """门禁失败时发给负责 agent 的消息。"""
        lines = [f"GATE FAILED: {gate}", "", summary or "（门禁未提供检查项详情）"]
        if result_path:
            lines += ["", f"完整结果: {result_path}"]
        lines += ["", "请修复后以 <status>continue</status> 结束本轮。"]
        return "\n".join(lines)

    # ------------------------------------------------------------------ 测试辅助
    def create_sample_result_xml(
        self,
        agent: Union[AgentType, str],
        status: str = "continue",
        message: Optional[str] = None,
        issues: Optional[list[FeedbackIssue]] = None,
        target_file: Optional[str] = None,
        reason: Optional[str] = None,
        path: Optional[Path] = None,
    ) -> Path:
        """写出一份结果 XML（测试 / 演示用）。"""
        issues = issues or []
        root = ET.Element("result")
        ET.SubElement(root, "status").text = status
        if message:
            ET.SubElement(root, "message").text = message
        if status == RESULT_STATUS_PAUSE:
            if target_file is not None:
                ET.SubElement(root, "target_file").text = target_file
                if reason:
                    ET.SubElement(root, "reason").text = reason
            elif issues:
                feedback = ET.SubElement(root, "feedback")
                for issue in issues:
                    file_elem = ET.SubElement(feedback, "file")
                    ET.SubElement(file_elem, "name").text = issue.name
                    ET.SubElement(file_elem, "reason").text = issue.reason
        xml_file = Path(path) if path else self.result_path(agent)
        xml_file.parent.mkdir(parents=True, exist_ok=True)
        ET.ElementTree(root).write(xml_file, encoding="utf-8", xml_declaration=True)
        return xml_file


class FeedbackTracker:
    """反馈深度计数（``orchestrator.max_feedback_depth``）。

    ``depth`` 为当前阶段内累计的 pause 路由次数；每完成一个阶段应调用 :meth:`reset`。
    另按 ``(暂停者, 创建者, 文件)`` 计数，便于在报告中标出反复推诿的文件。
    """

    def __init__(self, max_depth: int = 3, depth: int = 0, counts: Optional[dict[str, int]] = None):
        self.max_depth = max_depth
        self.depth = depth
        self.counts: dict[str, int] = dict(counts or {})

    def record(self, action: RouteAction) -> int:
        self.depth += 1
        key = f"{action.from_agent}->{action.to_agent}:{action.target_file}"
        self.counts[key] = self.counts.get(key, 0) + 1
        return self.depth

    def exceeded(self) -> bool:
        return self.depth >= self.max_depth

    def reset(self) -> None:
        self.depth = 0

    def to_dict(self) -> dict[str, Any]:
        return {"depth": self.depth, "counts": dict(self.counts)}

    @classmethod
    def from_dict(cls, data: Optional[dict[str, Any]], max_depth: int = 3) -> "FeedbackTracker":
        if not data:
            return cls(max_depth=max_depth)
        return cls(max_depth=max_depth, depth=int(data.get("depth", 0)), counts=dict(data.get("counts") or {}))


def _text(element: ET.Element, tag: str) -> Optional[str]:
    child = element.find(tag)
    if child is None:
        return None
    text = "".join(child.itertext())
    return text.strip() if text and text.strip() else None


XML_FORMAT_EXAMPLES: dict[str, str] = {
    "continue": """
<result>
  <status>continue</status>
  <message><![CDATA[所有产物已写出]]></message>
</result>
""",
    "pause": """
<result>
  <status>pause</status>
  <message><![CDATA[需要上游修正]]></message>
  <target_file>environment/docker-compose.yaml</target_file>
  <reason><![CDATA[compose 缺少 fixed profile，无法执行 check_fixed_negative。]]></reason>
</result>
""",
    "error": """
<result>
  <status>error</status>
  <message><![CDATA[源码不可得：专有软件]]></message>
</result>
""",
}
