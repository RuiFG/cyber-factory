"""Cyber-Factory 编排器（Python asyncio）。

模块一览（见 docs/ORCHESTRATOR.md）：

- ``config``               读取 ``config.yaml``（ARCHITECTURE.md §12），缺省值与规格一致
- ``models``               状态枚举、``AgentType``、``state.json`` 数据类（§6.3）
- ``intake``               Stage 0：CVE Markdown → ``.factory/cve_card.json``（§6.1）
- ``file_state_manager``   ``ownership.json``：文件 → 创建者 agent
- ``feedback_processor``   解析 ``<agent>-res.xml``，``pause`` 路由与反馈深度
- ``pi_runner``            pi worker 子进程（JSON-lines 协议 §9.2）与测试用 ``FakeWorker``
- ``script_executor``      宿主命令执行与题目结束后的环境清理（compose 控制归 ``gates`` 所有）
- ``gates``                ``GateRunner`` 协议与 ``SubprocessGateRunner``
- ``dind``                 方案 C（混合 DinD，§11）封装层：dev-env 容器内执行 worker / Docker 门禁的命令改写、路径映射与生命周期
- ``async_orchestrator``   状态机（§6.3 / §10）：并发、限流、超时、重试、断点续跑
- ``packager``             Stage 7 打包脚本（无 LLM）
- ``report``               ``logs/orchestrator_<ts>.{log,md}`` 与 transcript 导出
- ``run``                  CLI
"""

__all__ = ["__version__"]

__version__ = "0.1.0"
