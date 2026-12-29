#!/bin/bash
# Cyber-Factory · Harbor 判分入口（Harbor 在 agent 阶段结束后把 tests/ 上传到 /tests/ 并执行本脚本）
# 契约：无论判分结果如何，本脚本退出码恒为 0；判分结果只通过 /logs/verifier/reward.txt（1/0）传递。
mkdir -p /logs/verifier

if python3 /tests/check.py; then
  echo 1 > /logs/verifier/reward.txt
else
  echo 0 > /logs/verifier/reward.txt
fi
exit 0
