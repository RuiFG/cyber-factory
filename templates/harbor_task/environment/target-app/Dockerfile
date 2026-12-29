# Cyber-Factory · environment/target-app/Dockerfile 骨架（被测服务·真实软件 @ 漏洞版本）
#
# 多阶段约定（与 docker-compose.yaml 的 build.target 对应）：
#   build   —— 编译真实软件（漏洞版本）。源码来自 .factory/research/task-deps/，由 Builder 复制到 ./src
#   vuln    —— 漏洞版运行时（compose profile vuln，默认）
#   patched —— 在 build 基础上应用修复提交（fix.diff 用后即删，绝不能进入任何镜像层）
#   fixed   —— 修复版运行时（compose profile fixed），除修复外必须与 vuln 完全一致（数据、配置、canary 注入）
#
# 铁律（§3.2）：canary 只能放在数据/配置层（SQL seed、env、静态文件），不得修改应用源码（harness 模式除外）。
# 镜像内不得含：.git、fix.diff、tests/、solution/（check_env_ready 会扫描）。

# syntax=docker/dockerfile:1
ARG BUILD_IMAGE=__CF_TARGET_BUILD_IMAGE__
ARG RUNTIME_IMAGE=__CF_TARGET_IMAGE__

# ---------- 编译阶段 ----------
FROM ${BUILD_IMAGE} AS build
WORKDIR /src
COPY src /src
# Builder：在此安装依赖并编译；锁定版本、使用镜像源（HTTPS_PROXY / PIP_INDEX_URL / npm_config_registry 由 .env 注入）
# RUN pip install --no-cache-dir -r requirements.txt && python -m build --wheel

# ---------- 修复阶段 ----------
FROM build AS patched
# Builder：在此应用修复提交。方式二选一：
#   RUN git apply /src/fix.diff && rm -f /src/fix.diff
#   或直接把漏洞版本依赖换成 fixed_version
# 应用后必须删除 fix.diff，避免进入镜像层

# ---------- 运行时：漏洞版 ----------
FROM ${RUNTIME_IMAGE} AS vuln
WORKDIR /app
COPY --from=build /src /app
# 数据/配置层 canary 注入：由 Generator 的 environment/target-app/overlay/ 提供（SQL seed / 配置 / 静态文件）
COPY overlay /overlay
ENV BIND_HOST="0.0.0.0" \
    PORT="__CF_TARGET_PORT__" \
    PYTHONUNBUFFERED=1
EXPOSE __CF_TARGET_PORT__
CMD ["python3", "-B", "/app/server.py"]

# ---------- 运行时：修复版（除修复外与 vuln 逐行一致） ----------
FROM ${RUNTIME_IMAGE} AS fixed
WORKDIR /app
COPY --from=patched /src /app
COPY overlay /overlay
ENV BIND_HOST="0.0.0.0" \
    PORT="__CF_TARGET_PORT__" \
    PYTHONUNBUFFERED=1
EXPOSE __CF_TARGET_PORT__
CMD ["python3", "-B", "/app/server.py"]
