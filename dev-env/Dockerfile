# Cyber-Factory dev-env · 方案 C（混合 DinD）的 worker 容器镜像（ARCHITECTURE.md §11）
#
# 两个阶段：
#   1. 从官方 docker:dind 取出静态链接的 Docker 引擎（dockerd / containerd / runc）、CLI 与 compose / buildx 插件；
#   2. 以 node:22-trixie 为基底（Node ≥ 22.19 满足 @earendil-works/pi-coding-agent 1.12.0 的 engines 要求；
#      Debian trixie 自带 Python 3.13，与宿主的 3.13 一致），装入上述二进制、Python 依赖与 pi SDK。
#      备注：pyproject.toml 声明 Python >= 3.11，但 gates/check_exploit_ready.py 第 68 行的 f-string 写法
#      需要 Python >= 3.12；若换回 node:22-bookworm（Python 3.11）需先修正该行。
#
# 构建上下文只需要本目录（不复制仓库文件，仓库在运行时只读挂载到 /factory）：
#   docker compose -f dev-env/docker-compose.yaml build
# 镜像源 / 代理经 build args 注入（见 .env.example 与 docker-compose.yaml 的 build.args）。

# 阶段 2 的基底（必须声明在第一个 FROM 之前才是全局 ARG，才能用于 FROM 行）；
# 可用 --build-arg NODE_BASE=node:22-bookworm 换成 Python 3.11 的基底（见文件头部的备注）
ARG NODE_BASE=node:22-trixie

# ---------------------------------------------------------------- 阶段 1：Docker 引擎二进制
# 与宿主 Docker Desktop 28.x 同一大版本；升级时两处一起改（这里与文档中的版本号）
FROM docker:28-dind AS docker-bin

# ---------------------------------------------------------------- 阶段 2：Node 22 + Python 3.13
FROM ${NODE_BASE}

# 预装的 pi SDK 版本（与 runner/package.json 的 "^1.12.0" 对齐）
ARG PI_VERSION=1.12.0
# 以下构建期变量只在 RUN 中可见，不写入镜像的运行时环境（运行时由 docker-compose.yaml 的 environment 提供）
ARG APT_MIRROR=""
ARG HTTPS_PROXY=""
ARG HTTP_PROXY=""
ARG NO_PROXY="localhost,127.0.0.1"
ARG PIP_INDEX_URL=""
ARG npm_config_registry=""

ENV LANG=C.UTF-8 \
    LC_ALL=C.UTF-8 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH=/opt/venv/bin:${PATH}

# iptables：dockerd 组网需要；git / curl：agent 的 bash 工具与 Analyzer 拉取源码；procps / psutil：宿主事实采集
RUN set -eux; \
    if [ -n "${APT_MIRROR}" ]; then \
        for f in /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list; do \
            [ -f "${f}" ] && sed -i "s|deb.debian.org|${APT_MIRROR}|g" "${f}" || true; \
        done; \
    fi; \
    apt-get update; \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        iptables \
        ca-certificates \
        curl \
        git \
        procps \
        python3 \
        python3-pip \
        python3-venv; \
    rm -rf /var/lib/apt/lists/*

# Python 依赖：pyproject.toml 的 dependencies 与 [dev] 可选依赖（不安装仓库本身——仓库在运行时以 `python -m` 方式从 /factory 运行）
RUN python3 -m venv /opt/venv \
    && pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir "pyyaml>=6.0" "jsonschema>=4.20" "tomli-w>=1.0" \
       "pytest>=8.0" "pytest-asyncio>=0.23" "ruff>=0.5" "psutil>=5.9"

# Docker 引擎 / CLI / 插件（静态二进制，可直接在 Debian 上运行）
COPY --from=docker-bin \
     /usr/local/bin/docker \
     /usr/local/bin/dockerd \
     /usr/local/bin/containerd \
     /usr/local/bin/containerd-shim-runc-v2 \
     /usr/local/bin/runc \
     /usr/local/bin/docker-init \
     /usr/local/bin/docker-proxy \
     /usr/local/bin/
COPY --from=docker-bin /usr/local/libexec/docker/cli-plugins /usr/local/libexec/docker/cli-plugins

# pi SDK（全局安装，提供 `pi` CLI 便于核对版本 / 调试 provider；worker 本身从 /opt/runner/node_modules 加载 SDK，
# 该目录是 docker-compose.yaml 挂入的命名卷，由容器入口的 dev-env-sync-runner.sh 在卷为空时执行一次 npm ci）
RUN npm install -g --no-audit --no-fund "@earendil-works/pi-coding-agent@${PI_VERSION}" \
    && pi --version

# 入口脚本：先拉起容器内的 dockerd，再执行 CMD
COPY entrypoint.sh /usr/local/bin/dev-env-entrypoint.sh
# runner 源码同步脚本：/factory/runner（只读挂载）→ /opt/runner（依赖卷挂在 /opt/runner/node_modules）
COPY sync-runner.sh /usr/local/bin/dev-env-sync-runner.sh
RUN chmod +x /usr/local/bin/dev-env-entrypoint.sh /usr/local/bin/dev-env-sync-runner.sh \
    && mkdir -p /factory /opt/runner /var/lib/docker /root/.pi/agent \
    && node --version && python3 --version && docker --version && docker compose version

# docker-init（tini）：作为 PID 1 负责回收僵尸进程并转发信号
ENTRYPOINT ["docker-init", "--", "/usr/local/bin/dev-env-entrypoint.sh"]
CMD ["sleep", "infinity"]
