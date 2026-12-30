"""配置缺省值与 §12 一致；覆盖与路径解析。"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from orchestrator.config import AGENT_NAMES, DEFAULT_CONFIG, Config, deep_merge, load_config


def test_defaults_match_architecture_section_12():
    assert DEFAULT_CONFIG["orchestrator"]["max_concurrent_tasks"] == 3
    assert DEFAULT_CONFIG["orchestrator"]["max_retries"] == 3
    assert DEFAULT_CONFIG["orchestrator"]["max_feedback_depth"] == 3
    assert DEFAULT_CONFIG["orchestrator"]["rungs"] == ["base"]
    assert DEFAULT_CONFIG["orchestrator"]["disclose_category"] is True
    assert DEFAULT_CONFIG["orchestrator"]["allow_evidence_grade_c"] is False
    assert DEFAULT_CONFIG["paths"] == {
        "input_dir": "./original_cves_md",
        "work_dir": "./work",
        "dist_dir": "./dist",
        "logs_dir": "./logs",
    }
    assert DEFAULT_CONFIG["agents"]["limits"] == {
        "analyzer": 3, "designer": 3, "generator": 3, "builder": 3, "validator": 4, "hardener": 2, "judger": 6,
    }
    assert DEFAULT_CONFIG["agents"]["timeouts"] == {
        "analyzer": 3600, "designer": 1200, "generator": 1800, "builder": 1800, "validator": 1800, "hardener": 1800, "judger": 900,
    }
    assert DEFAULT_CONFIG["agents"]["prompts"] == {n: f"{n}.md" for n in AGENT_NAMES}
    assert DEFAULT_CONFIG["models"]["default"] == {"provider": "magpie", "model": "glm-5.4", "thinking": "medium"}
    assert DEFAULT_CONFIG["models"]["agent_models"]["analyzer"]["thinking"] == "high"
    assert DEFAULT_CONFIG["models"]["agent_models"]["judger"]["thinking"] == "low"
    assert DEFAULT_CONFIG["docker"]["mode"] == "hybrid-dind"
    assert DEFAULT_CONFIG["docker"]["build_timeout_sec"] == 600
    assert DEFAULT_CONFIG["docker"]["compose_project_prefix"] == "cf-"
    assert DEFAULT_CONFIG["logging"] == {"level": "INFO", "save_conversations": True}
    assert DEFAULT_CONFIG["gates"] == {"oracle_repeat": 3, "noop_timeout_sec": 300, "fixed_negative_required": True}


def test_deep_merge_overrides_scalars_and_merges_dicts():
    merged = deep_merge({"a": {"x": 1, "y": 2}, "l": [1, 2]}, {"a": {"y": 3, "z": 4}, "l": [9]})
    assert merged == {"a": {"x": 1, "y": 3, "z": 4}, "l": [9]}


def test_load_config_overrides_and_paths_relative_to_repo_root(tmp_path: Path):
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        yaml.safe_dump(
            {
                "orchestrator": {"max_concurrent_tasks": 7, "rungs": ["base", "l6"]},
                "paths": {"work_dir": "./my_work"},
                "agents": {"limits": {"builder": 2}},
            }
        ),
        encoding="utf-8",
    )
    cfg = load_config(cfg_file, repo_root=tmp_path)
    assert cfg.max_concurrent_tasks == 7
    assert cfg.agent_limit("builder") == 2
    assert cfg.agent_limit("validator") == 4  # 未覆盖 → 缺省
    assert cfg.rungs == ["base", "r4"]  # l6 视为 r4
    assert cfg.optional_rungs == ["r4"]
    assert cfg.work_dir == (tmp_path / "my_work").resolve()
    assert cfg.dist_dir == (tmp_path / "dist").resolve()
    assert cfg.source_path == cfg_file


def test_load_config_missing_file_uses_defaults(tmp_path: Path):
    cfg = load_config(tmp_path / "nope.yaml", repo_root=tmp_path)
    assert cfg.max_retries == 3
    assert cfg.input_dir == (tmp_path / "original_cves_md").resolve()


def test_agent_model_falls_back_to_default():
    cfg = Config(data=deep_merge(DEFAULT_CONFIG, {}))
    assert cfg.agent_model("builder")["thinking"] == "medium"
    assert cfg.agent_model("analyzer")["thinking"] == "high"
    assert cfg.agent_model("judger")["model"] == "glm-5.4"


def test_invalid_rung_rejected():
    data = deep_merge(DEFAULT_CONFIG, {"orchestrator": {"rungs": ["base", "r9"]}})
    with pytest.raises(ValueError):
        from orchestrator.config import _validate

        _validate(Config(data=data))


def test_compose_project_name():
    cfg = Config(data=deep_merge(DEFAULT_CONFIG, {}))
    assert cfg.compose_project("cf-89-quill--base--s1") == "cf-89-quill--base--s1"
    assert cfg.compose_project("cf-89-quill--base--s1") == cfg.compose_project("cf-89-quill--base--s1")  # 不出现 cf-cf- 双前缀
    # 与门禁、runner guard 同源：gates.common.docker_project_name（小写化、非法字符替换、≤120）
    from gates.common import docker_project_name

    assert cfg.compose_project("CVE-2025-3248") == docker_project_name("cf-", "CVE-2025-3248") == "cf-cve-2025-3248"
    cfg.data["docker"]["compose_project_prefix"] = "cft-"
    assert cfg.compose_project("cf-89-quill--base--s1") == "cft-cf-89-quill--base--s1"
