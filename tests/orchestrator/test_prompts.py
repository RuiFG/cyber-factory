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


# ---------------------------------------------------------------- 续跑时的遗留脚本（U5）


def _stage_of(agent: AgentType):
    return next(s for s in STAGES if s.agent is agent)


def test_leftover_entries_lists_only_non_contract_root_entries(tmp_path: Path):
    """只列工作目录根下不属于交付契约（§5.2）的条目；契约条目、不存在的目录都不列。"""
    from orchestrator.prompts import CONTRACT_ROOT_ENTRIES, leftover_entries, leftover_files_text

    assert leftover_entries(tmp_path / "missing") == [] and leftover_files_text(tmp_path / "missing") == ""
    dirs = {".factory", "rungs", "environment", "solution", "tests"}
    for name in sorted(CONTRACT_ROOT_ENTRIES):
        p = tmp_path / name
        p.mkdir() if name in dirs else p.write_text("x", encoding="utf-8")
    assert leftover_entries(tmp_path) == [] and leftover_files_text(tmp_path) == ""
    (tmp_path / ".selfcheck2.sh").write_text("docker compose -p cf-cf-94-sable--base--s60694898 ps\n", encoding="utf-8")
    (tmp_path / "build.log").write_text("", encoding="utf-8")
    (tmp_path / "scratch").mkdir()
    assert leftover_entries(tmp_path) == [".selfcheck2.sh", "build.log", "scratch/"]
    text = leftover_files_text(tmp_path)
    for needle in (".selfcheck2.sh", "build.log", "scratch/", "使用前先读一遍确认内容", "不要直接执行", "/tmp", "旧的 compose 项目名"):
        assert needle in text, needle
    # 超过上限时截断并给出总数
    for i in range(20):
        (tmp_path / f"note_{i:02d}.md").write_text("", encoding="utf-8")
    many = leftover_files_text(tmp_path)
    assert "等 23 项" in many and "note_00.md" in many and "note_19.md" not in many


def test_stage_prompt_appends_leftover_hint_for_every_agent_except_judger(tmp_path: Path):
    """首条消息以工作目录的实际内容为条件附上遗留文件提示：续跑 / 重跑都覆盖，干净目录不附，Judger 不附。

    试跑续跑时 Builder 是没有上一轮记忆的新会话，把工作目录根残留的 `.selfcheck2.sh`（含旧项目名）里的命令照搬出来，
    被 guard 的 Docker 作用域规则拦了 3 次。guard 不读脚本内容是既定设计，编排器只能在首条消息里提示。
    """
    from orchestrator.prompts import LEFTOVER_HINT_TITLE, leftover_files_text

    (tmp_path / ".selfcheck2.sh").write_text("echo hi\n", encoding="utf-8")
    (tmp_path / "instruction.md").write_text("x", encoding="utf-8")  # 契约文件不列
    hint = leftover_files_text(tmp_path)
    assert hint.startswith(LEFTOVER_HINT_TITLE) and ".selfcheck2.sh" in hint and "instruction.md" not in hint
    for stage in _stages_with_agent():
        text = stage_prompt(stage, tmp_path, CARD, None)
        if stage.agent is AgentType.JUDGER:
            assert LEFTOVER_HINT_TITLE not in text  # Judger 只能读 4 个契约文件，提示对它是噪声
            continue
        assert text.endswith(hint) and text.count(LEFTOVER_HINT_TITLE) == 1, stage.agent
        assert "使用前先读一遍确认内容" in text
    # Hardener 的 rung_prompt 同样附上
    from orchestrator.prompts import rung_prompt

    rung_text = rung_prompt(_stage_of(AgentType.HARDENER), tmp_path, "r2", {"id": "r2"})
    assert rung_text.endswith(hint)
    # 干净的工作目录（或路径不存在）不附
    clean = tmp_path / "clean"
    clean.mkdir()
    assert LEFTOVER_HINT_TITLE not in stage_prompt(_stage_of(AgentType.BUILDER), clean, CARD, None)
    assert LEFTOVER_HINT_TITLE not in stage_prompt(_stage_of(AgentType.BUILDER), tmp_path / "missing", CARD, None)


def test_builder_prompt_requires_temp_scripts_not_left_in_workdir():
    """agents/builder.md 要求临时脚本写到 /tmp 或在 continue 前删除，并说明续跑后新会话没有记忆（U5）。"""
    text = (REPO_ROOT / "agents" / "builder.md").read_text(encoding="utf-8")
    assert "临时脚本不留在工作目录" in text and "`/tmp`" in text and "`continue` 前删除" in text
    assert "会话不持久化" in text and "使用前先读一遍确认内容" in text
    assert "工作目录根没有留下临时脚本" in text
