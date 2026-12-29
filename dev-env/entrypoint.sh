#!/bin/sh
# dev-env 容器入口：在容器内拉起 dockerd（DinD），等待就绪后执行 CMD（默认 sleep infinity）。
# 由 docker-init（tini）作为 PID 1 调用，负责回收僵尸进程与转发信号。
#
# 可调环境变量：
#   DOCKER_DATA_ROOT  dockerd 的 --data-root（默认 /var/lib/docker；docker-compose.yaml 把它挂成命名卷，
#                     底层文件系统为 ext4，overlay2 存储驱动可直接使用）
#   DOCKERD_OPTS      追加给 dockerd 的参数（如 --registry-mirror=https://<mirror>）
#   CF_SYNC_RUNNER    =0 时跳过 runner 源码同步（/factory/runner → /opt/runner，见 sync-runner.sh）
set -eu

: "${DOCKER_DATA_ROOT:=/var/lib/docker}"
: "${DOCKERD_OPTS:=}"
: "${CF_SYNC_RUNNER:=1}"
mkdir -p "${DOCKER_DATA_ROOT}"

echo "[dev-env] 启动 dockerd（data-root=${DOCKER_DATA_ROOT}${DOCKERD_OPTS:+ opts=${DOCKERD_OPTS}}）"
dockerd --data-root "${DOCKER_DATA_ROOT}" --host unix:///var/run/docker.sock ${DOCKERD_OPTS} \
    >/var/log/dockerd.log 2>&1 &
dockerd_pid=$!

# 等待引擎就绪（最多 90 秒）
i=0
until docker info >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "${i}" -ge 90 ]; then
        echo "[dev-env] dockerd 在 90 秒内未就绪，日志尾部：" >&2
        tail -n 50 /var/log/dockerd.log >&2 || true
        exit 1
    fi
    # dockerd 进程已退出则不再等待
    if ! kill -0 "${dockerd_pid}" 2>/dev/null; then
        echo "[dev-env] dockerd 已退出，日志尾部：" >&2
        tail -n 50 /var/log/dockerd.log >&2 || true
        exit 1
    fi
    sleep 1
done

echo "[dev-env] dockerd 就绪：server $(docker version --format '{{.Server.Version}}')，存储驱动 $(docker info --format '{{.Driver}}')，cgroup $(docker info --format '{{.CgroupVersion}}')"
echo "[dev-env] node $(node --version)，python $(python3 --version 2>&1)，pi $(pi --version 2>/dev/null || echo '?')"

# runner 源码同步到 /opt/runner（依赖卷为空时 npm ci；失败不阻塞容器——门禁不依赖 runner，编排器启动 worker 前会重试同步）
if [ "${CF_SYNC_RUNNER}" = "1" ] && [ -f /usr/local/bin/dev-env-sync-runner.sh ]; then
    dev-env-sync-runner.sh || echo "[dev-env] runner 同步 / npm ci 失败（见上方日志）" >&2
fi

# 执行 CMD；收到 TERM / INT 时先结束 CMD，再优雅停止 dockerd
"$@" &
cmd_pid=$!
shutdown() {
    kill -TERM "${cmd_pid}" 2>/dev/null || true
}
trap shutdown TERM INT
wait "${cmd_pid}" || true
kill -TERM "${dockerd_pid}" 2>/dev/null || true
wait "${dockerd_pid}" 2>/dev/null || true
