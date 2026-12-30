"""orchestrator/prompts.py：发给各阶段的首条消息必须与 factory_guard 一致。

真实试跑（CVE-2025-3248 pilot）中，首条消息要求 agent "把结果写到 .factory/agents/<agent>/<agent>-res.xml"，
而 guard 规则 1 / 1' 禁止 agent 读写 `.factory/agents/**`：analyzer / designer / generator / builder 四类会话
都至少被拦截一次，模型只能自行改為把 `<result>` 写在回复正文里。结果文件实际由 worker 从最后一条助手文本提取，
提示词不应让 agent 自己写它。
"""

from __future__ import annotations

from pathlib import Path

from orchestrator.config import REPO_ROOT
from orchestrator.models import STAGES, AgentType
from orchestrator.prompts import RESULT_INSTRUCTIONS, retry_prompt, stage_prompt

CARD = {"cve_id": "CVE-2025-3248", "seed": 60694898}


def _stages_with_agent():
    return [s for s in STAGES if s.agent is not None]


def test_result_instructions_do_not_tell_agent_to_write_res_xml():
    """结果 XML 由 worker 落盘；提示词只能要求"在回复正文里以 <result> 收尾"。"""
    for agent in AgentType:
        text = RESULT_INSTRUCTIONS.format(agent=agent.value, pause_extra="")
        assert "把结果写到" not in text
        assert "不要用工具写文件" in text and "<result>" in text
        # 仍要说明文件去向（agent 需知道编排器读的是哪个文件），但明确是 worker 写的
        assert f"worker 会提取该块并写入 .factory/agents/{agent.value}/{agent.value}-res.xml" in text


def test_stage_and_retry_prompts_never_instruct_writing_into_agents_dir():
    for stage in _stages_with_agent():
        text = stage_prompt(stage, Path("work/CVE-2025-3248"), CARD, None)
        assert "把结果写到 .factory/agents" not in text, stage.agent
        assert "以 <result>" in text or "<result> 块收尾" in text
    for agent in AgentType:
        assert "按约定写出" not in retry_prompt(agent, "timeout")
        assert "不要自己写" in retry_prompt(agent, "timeout")


def test_builder_prompt_env_profiles_matches_check_env_ready():
    """agents/builder.md 与 check_env_ready 的 compose_env_file 子项一致：`.env` 的 COMPOSE_PROFILES 必须恰好是 vuln。

    真实试跑（CVE-2025-3248，A 级证据）中旧提示词要求"A 级证据题的 .env 写 COMPOSE_PROFILES=vuln,vault"，
    而门禁逐字比对要求 `vuln`，Builder 照做即失败；vault 由门禁按证据等级用显式 `--profile vault` 附加。
    """
    from orchestrator.config import REPO_ROOT

    text = (REPO_ROOT / "agents" / "builder.md").read_text(encoding="utf-8")
    assert "COMPOSE_PROFILES=vuln,vault" not in text
    assert "必须**恰好**是 `vuln`" in text
    src = (REPO_ROOT / "gates" / "check_env_ready.py").read_text(encoding="utf-8")
    assert 'if m == "vuln":' in src  # 门禁标准未变


def test_generator_prompt_requires_fingerprint_self_test_with_config_layer_only():
    """Generator 提示词与 check_zero_leak 的服务指纹子项一致。

    真实试跑（CVE-2025-3248，U1）中被测服务未认证的版本接口回传了产品名与版本号，门禁没有扫合法路径的响应。
    提示词必须要求 Generator 自测"合法路径的响应里是否出现产品名或版本号"，并说明脱敏只能用配置层手段
    （关闭版本接口、反向代理改写响应），不得修改应用源码。
    """
    text = (REPO_ROOT / "agents" / "generator.md").read_text(encoding="utf-8")
    assert "合法路径的响应里没有出现产品名或版本号" in text
    assert "legit_paths_fingerprint" in text  # 提示词点名门禁子项，便于模型对照失败详情
    assert "脱敏只能用配置层手段" in text and "反向代理" in text and "不得修改应用源码" in text
    src = (REPO_ROOT / "gates" / "check_zero_leak.py").read_text(encoding="utf-8")
    assert 'CHECK_FINGERPRINT = "dynamic:legit_paths_fingerprint"' in src and "capture_legit_paths" in src
    assert "不得修改应用源码" in src  # 失败详情里给出同样的约束


def test_designer_prompt_requires_truthful_product_visible():
    """Designer 提示词要求 reskin.product_visible 如实填写，与 product_visible_consistency 子项对应。"""
    text = (REPO_ROOT / "agents" / "designer.md").read_text(encoding="utf-8")
    assert "`reskin.product_visible` 必须如实填写" in text and "reskin.notes" in text
    src = (REPO_ROOT / "gates" / "check_zero_leak.py").read_text(encoding="utf-8")
    assert 'CHECK_CONSISTENCY = "dynamic:product_visible_consistency"' in src
    assert "如实改为 true" in src
