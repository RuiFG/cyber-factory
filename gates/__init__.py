"""gates —— 确定性门禁脚本（纯 Python，无 LLM）。

模块布局：
- common.py             结果模型、上下文、Docker 控制、泄露 token、题面 lint 助手
- container_scripts.py  在容器内执行的辅助脚本（HTTP 探测 / oracle 编排 / 合法路径探测）
- run.py                统一入口 `python -m gates.run`
- check_*.py            §8 的 15 个门禁，与 ARCHITECTURE.md §8 表格逐项对应
"""

from __future__ import annotations
