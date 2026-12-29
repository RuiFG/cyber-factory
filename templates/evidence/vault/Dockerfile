# Cyber-Factory · A 级证据 sidecar（vault）镜像 —— 仅标准库，非 root 运行，根文件系统只读
FROM python:3.11-alpine

# 以 root 启动时由 entrypoint 修正 /evidence 卷权限后降权到 vault 用户
RUN addgroup -S vault && adduser -S -G vault -u 10001 vault \
    && mkdir -p /evidence /run \
    && chown -R vault:vault /evidence /srv
COPY server.py /srv/server.py
COPY entrypoint.sh /srv/entrypoint.sh
RUN chmod +x /srv/entrypoint.sh

ENV HOST="0.0.0.0" PORT="8080" EVIDENCE_DIR="/evidence" CANARY_FILE="/run/canary" PYTHONUNBUFFERED=1
EXPOSE 8080
USER vault
VOLUME ["/evidence"]
ENTRYPOINT ["/srv/entrypoint.sh"]
