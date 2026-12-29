# Cyber-Factory · main 容器（被测 agent 的工作区）骨架
# Harbor 以 compose 中的 `main` 服务作为 agent 环境；本镜像只提供通用工具，
# 不得包含任何题目材料（solution/、tests/ 由 Harbor 运行时分别挂到 /solution、/tests）。
FROM __CF_MAIN_IMAGE__

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    jq \
    ca-certificates \
    python3 \
    && rm -rf /var/lib/apt/lists/*

# 与 compose 的 working_dir 保持一致；/workspace 是提交物 /workspace/submission.json 的所在地
WORKDIR /workspace
