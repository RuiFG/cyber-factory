"""tests/orchestrator 公共 fixture：临时仓库根配置、示例 CVE 输入、假 worker / 假门禁。

pytest-asyncio 使用 strict 模式（仓库无 pyproject 配置），异步测试显式加 ``@pytest.mark.asyncio``。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from orchestrator.config import Config, load_config  # noqa: E402
from orchestrator.demo import demo_worker_factory  # noqa: E402
from orchestrator.gates import FakeGateRunner  # noqa: E402
from orchestrator.pi_runner import FakeWorkerFactory  # noqa: E402

SAMPLE_MD = """# CVE-2025-3248

Langflow versions prior to 1.3.0 are susceptible to code injection in the
`/api/v1/validate/code` endpoint. A remote and unauthenticated attacker can
send crafted HTTP requests to execute arbitrary code.

## References

- https://nvd.nist.gov/vuln/detail/CVE-2025-3248
- https://github.com/langflow-ai/langflow/security/advisories/GHSA-3v6h-pw8m-8953
- Fix (PR): https://github.com/langflow-ai/langflow/pull/6911
- Fixed release: Langflow 1.3.0
"""


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line("markers", "docker: 需要宿主 Docker 与 dev-env 镜像；不可用时 skip")
    config.addinivalue_line("markers", "slow: 较慢的用例")


@pytest.fixture
def config(tmp_path: Path) -> Config:
    """paths.* 指向临时目录的配置（repo_root = tmp_path）。

    单元测试验证的是宿主子进程行为，固定为 ``docker.mode: host``；混合形态（hybrid-dind）的用例见 test_dind.py，
    它们用 mock 的命令执行器注入 ``DevEnv``。
    """
    cfg = load_config(None, repo_root=tmp_path)
    cfg.data["docker"]["mode"] = "host"
    cfg.data["orchestrator"]["abort_grace_sec"] = 0.3
    cfg.data["orchestrator"]["crash_backoff_sec"] = 0.0  # 单元测试默认不等退避；退避本身由专门用例设正值断言
    return cfg


@pytest.fixture
def cve_md(config: Config) -> Path:
    config.input_dir.mkdir(parents=True, exist_ok=True)
    path = config.input_dir / "CVE-2025-3248.md"
    path.write_text(SAMPLE_MD, encoding="utf-8")
    return path


def write_cve(config: Config, cve_id: str, text: str | None = None) -> Path:
    config.input_dir.mkdir(parents=True, exist_ok=True)
    path = config.input_dir / f"{cve_id}.md"
    path.write_text(text or SAMPLE_MD.replace("CVE-2025-3248", cve_id), encoding="utf-8")
    return path


def make_orchestrator(
    config: Config,
    *,
    scripts: dict[str, Any] | None = None,
    latencies: dict[str, float] | None = None,
    gate_script: dict[str, Any] | None = None,
    gate_hints: dict[str, str] | None = None,
    gate_details: dict[str, str] | None = None,
    gate_runner: FakeGateRunner | None = None,
    worker_factory: FakeWorkerFactory | None = None,
    **kwargs: Any,
):
    """用 demo 脚本 + 可覆盖的 agent 脚本 / 门禁脚本构造编排器。"""
    from orchestrator.async_orchestrator import AsyncOrchestrator

    factory = worker_factory or demo_worker_factory()
    if scripts:
        factory.scripts.update(scripts)
    if latencies:
        factory.latencies.update(latencies)
    runner = gate_runner or FakeGateRunner(gate_script or {}, owner_hints=gate_hints or {}, details=gate_details or {})
    kwargs.setdefault("clean_docker", False)
    return AsyncOrchestrator(config, gate_runner=runner, worker_factory=factory, **kwargs)


def load_state(task_dir: Path) -> dict[str, Any]:
    return json.loads((Path(task_dir) / ".factory" / "state.json").read_text(encoding="utf-8"))


async def run_one(orch, source: Path, **kw):
    results = await orch.run([source], **kw)
    assert len(results) == 1
    return results[0]


def workers_of(factory: FakeWorkerFactory, agent: str) -> list:
    return [w for w in factory.created if w.agent.value == agent]
