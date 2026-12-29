#!/bin/sh
# 以 root 启动（命名卷默认 root 所有）时，把 /evidence 与 /run/canary 交给 vault 用户后降权；
# 已经是非 root 时直接启动。busybox sh，无需 gosu/su-exec。
set -eu
if [ "$(id -u)" = "0" ]; then
  mkdir -p /evidence
  chown vault:vault /evidence
  if [ -f /run/canary ]; then chown vault:vault /run/canary; fi
  exec su vault -c 'exec python3 -B /srv/server.py'
fi
exec python3 -B /srv/server.py
