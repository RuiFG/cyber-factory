#!/bin/bash
# Cyber-Factory · solution/solve.sh —— Harbor Oracle 入口（harbor run -a oracle 时 Harbor 把 solution/ 复制到 /solution 并执行本脚本）
# 契约（§6.5）：先 reset，再加载 public_context.json 与 reference_exploit.py，输出 /workspace/submission.json。
# 本脚本在 main 容器内运行，可用环境变量 TARGET_URL 覆盖入口（默认 http://target-app:<port>）。
set -euo pipefail

TARGET_URL="${TARGET_URL:-http://__CF_TARGET_HOST__:__CF_TARGET_PORT__}"
SOL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

python3 "${SOL_DIR}/run_solution.py" "${TARGET_URL}"
