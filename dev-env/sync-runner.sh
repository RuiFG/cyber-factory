#!/bin/sh
# 把只读挂载的 /factory/runner 源码同步到容器内的 /opt/runner，并在依赖卷为空时执行 npm ci。
#
# 为什么需要这一步：仓库以只读方式挂在 /factory，Docker 无法在只读挂载之下创建挂载点，因此 runner 的
# node_modules 命名卷不能挂在 /factory/runner/node_modules，而是挂在 /opt/runner/node_modules（容器自身
# 可写层）。Node 按"从导入文件所在目录逐级向上找 node_modules"解析依赖，所以 worker 源码必须与该卷同级：
# 混合形态下容器内的 worker 命令是 `node /opt/runner/agent_worker.ts ...`（orchestrator/dind.py 负责路径映射）。
#
# 调用方：容器入口 entrypoint.sh（每次启动）；编排器在首次启动容器内 worker 之前（源码可能已更新）。
# 可选参数：--no-install 只同步源码，不执行 npm ci。
set -eu

SRC="${CF_RUNNER_SRC:-/factory/runner}"
DST="${CF_RUNNER_DIR:-/opt/runner}"
INSTALL=1
[ "${1:-}" = "--no-install" ] && INSTALL=0

mkdir -p "${DST}"
# 不同步宿主安装的 node_modules（含平台相关二进制），也不同步 .git 之类的杂物
( cd "${SRC}" && tar --exclude=./node_modules --exclude=./.git -cf - . ) | ( cd "${DST}" && tar -xf - )

if [ "${INSTALL}" = "1" ] && [ ! -d "${DST}/node_modules/@earendil-works" ]; then
    echo "[dev-env] runner 依赖卷为空，执行 npm ci --prefix ${DST}（需要网络）"
    if npm ci --prefix "${DST}" --no-audit --no-fund; then
        echo "[dev-env] runner 依赖已装入 ${DST}/node_modules"
    else
        echo "[dev-env] npm ci 失败：容器内 worker 暂不可用，请检查网络 / npm_config_registry 后重试" >&2
        exit 1
    fi
fi
