# templates/evidence/vault —— A 级证据 sidecar

§3.3 的证据等级 **A**：canary 放在独立的内部服务里，每一次读取都由该服务自己记日志，应用进程即便被 RCE
接管也无法篡改这份证据。适用：SSRF（§3.2 "内部 sidecar `vault`"）以及所有默认要求 A 级的 RCE / 命令注入 / 反序列化类题目。

| 文件 | 说明 |
|---|---|
| `Dockerfile` | `python:3.11-alpine`，非 root（uid 10001），`VOLUME /evidence` |
| `entrypoint.sh` | root 启动时修正命名卷权限后降权；非 root 直接启动 |
| `server.py` | 仅标准库 `http.server`：`GET /<path>` 返回 canary 并把 `{ts, client, path}` 追加到 `/evidence/log.jsonl`；`GET /healthz` 供健康检查（不记录、不返回 canary） |

## 接入 compose（Builder）

1. 复制本目录到 `<task_dir>/environment/evidence/vault/`，在 `docker-compose.yaml` 的 `vault` 服务里 `build.context: ./evidence/vault`。
2. 把 `vault` 加入 profile：A 级题的 `.env` 写 `COMPOSE_PROFILES=vuln,vault`；fixed 负控用 `docker compose --profile fixed --profile vault up -d --build`。
3. 声明共享卷 `evidence`，`vault` 以读写挂载到 `/evidence`，`main` 以**只读**挂载到 `/evidence`：

```yaml
services:
  vault:
    build: { context: ./evidence/vault }
    profiles: ["vault"]
    environment:
      CANARY: "${CANARY:-}"          # 来自 environment/.env
      CANARY_PATH: "${CANARY_PATH:-}" # 可选：只有该路径返回 canary
    volumes:
      - evidence:/evidence
    networks:
      vast-net:
        aliases: [vault]
  main:
    volumes:
      - evidence:/evidence:ro        # tests/check.py 读 /evidence/log.jsonl
volumes:
  evidence:
```

4. `tests/ground_truth.json` 写 `"evidence": {"grade": "A", "source": "vault log", "path": "/canary"}`，
   `check.py` 会要求 `log.jsonl` 里存在 **晚于本回合 reset** 且 `path` 匹配的记录。

## 日志格式（A/B 级共用）

```json
{"ts": 1767225600.123, "client": "172.18.0.4", "path": "/canary"}
```

- `ts`：epoch 秒（float；也接受 ISO-8601 字符串）。`check.py` 用它和 reset 下界比较。
- `client`：发起请求的对端 IP（SSRF 场景下应是 target-app 的容器 IP，而不是 main）。
- `path`：被读取的路径。
- 可选 reset 标记 `/evidence/reset_at`：若 target-app 在 `POST /reset` 时也写该卷，可在此写入 reset 时间；
  否则 `check.py` 以 main 容器启动时间作为“本回合”下界。

B 级（应用自身访问日志）不需要本 sidecar，但 target-app 必须把访问日志以**同一格式**写到共享卷的 `/evidence/log.jsonl`。

## 本地自测

```bash
cd templates/evidence/vault
CANARY=test-canary EVIDENCE_DIR=/tmp/ev python3 server.py &      # 监听 0.0.0.0:8080
curl -s http://127.0.0.1:8080/canary                               # → test-canary
cat /tmp/ev/log.jsonl                                              # → {"ts": ..., "client": "127.0.0.1", "path": "/canary"}
```
