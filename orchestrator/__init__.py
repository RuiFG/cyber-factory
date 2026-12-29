"""Cyber-Factory 编排器（Python asyncio）。

模块一览（见 docs/ORCHESTRATOR.md）：

- ``config``               读取 ``config.yaml``（ARCHITECTURE.md §12），缺省值与规格一致
- ``models``               状态枚举、``AgentType``、``state.json`` 数据类（§6.3）
- ``intake``               Stage 0：CVE Markdown → ``.factory/cve_card.json``（§6.1）
- ``file_state_manager``   ``ownership.json``：文件 → 创建者 agent
- ``feedback_processor``   解析 ``<agent>-res.xml``，``pause`` 路由与反馈深度
- ``pi_runner``            pi worker 子进程（JSON-lines 协议 §9.2）与测试用 ``FakeWorker``
- ``script_executor``      所有 Docker 调用集中于此（compose 控制 / reward.txt / reset）
- ``gates``                ``GateRunner`` 协议与 ``SubprocessGateRunner``
- ``async_orchestrator``   状态机（§6.3 / §10）：并发、限流、超时、重试、断点续跑
- ``packager``             Stage 7 打包脚本（无 LLM）
- ``report``               ``logs/orchestrator_<ts>.{log,md}`` 与 transcript 导出
- ``run``                  CLI
"""

__all__ = ["__version__"]

__version__ = "0.1.0"
