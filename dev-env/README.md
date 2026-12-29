# dev-env/ — 方案 C（混合 DinD）运行环境

> 对应 [`ARCHITECTURE.md`](../ARCHITECTURE.md) §11。本目录提供 `factory-dind` 特权容器：容器内运行自己的 Docker 引擎，
> 供 Builder / Validator / Hardener 的会话以及依赖 Docker 的门禁使用；宿主的 `docker.sock` 不挂入容器，仓库只读挂载，
> 模型凭据只经环境变量传入。编排器、门禁与 worker 的用法分别见 [`docs/ORCHESTRATOR.md`](../docs/ORCHESTRATOR.md)、
> [`docs/GATES.md`](../docs/GATES.md)、[`docs/RUNNER.md`](../docs/RUNNER.md)。

## 1. 文件

| 文件 | 用途 |
|---|---|
| [`Dockerfile`](Dockerfile) | 镜像 `cyber-factory/dev-dind:0.1.0`：阶段 1 从 `docker:28-dind` 取出静态链接的 `dockerd` / `containerd` / `runc` / `docker` CLI 与 compose、buildx 插件；阶段 2 以 `node:22-bookworm` 为基底（Node ≥ 22.19 满足 `@earendil-works/pi-coding-agent@1.12.0` 的 `engines` 要求；Python 3.11 满足 `pyproject.toml` 的 `>=3.11`），装入上述二进制、Python 依赖（`pyyaml` / `jsonschema` / `tomli-w` / `pytest` / `pytest-asyncio` / `ruff` / `psutil`）与 pi SDK |
| [`entrypoint.sh`](entrypoint.sh) | 容器入口：拉起容器内 `dockerd`，等待就绪后执行 CMD（默认 `sleep infinity`）；收到 TERM 时先结束 CMD 再优雅停止 `dockerd`。由 `docker-init`（tini）作为 PID 1 调用 |
| [`docker-compose.yaml`](docker-compose.yaml) | `factory-dind` 服务定义：特权模式、挂载、环境变量、健康检查 |
| [`docker-compose.pi.yaml`](docker-compose.pi.yaml) | 可选叠加文件：把宿主的 pi provider 注册表（`~/.pi/agent/models.json`）只读挂进容器（§3 第 4 步） |
| [`.env.example`](.env.example) | 环境变量模板：镜像源 / 代理（`HTTPS_PROXY` / `APT_MIRROR` / `PIP_INDEX_URL` / `npm_config_registry`）、`DOCKERD_OPTS`、版本号、挂载路径、`CYBER_FACTORY_API_KEY` |

## 2. 当前实现范围（以代码为准）

编排器目前把 worker 与门禁都作为**本机子进程**启动：worker 用 `orchestrator/pi_runner.py` 的 `runner.command` 模板，
门禁用 `orchestrator/gates.py` 的 `SubprocessGateRunner`（`runner.python` 为解释器）。`config.yaml` 的 `docker.mode`
只是声明性配置——代码中没有读取它（`orchestrator/config.py` 只有缺省值）。因此本环境有两种用法：

1. **全流程在容器内运行**（现在就能跑通）：编排器、全部会话与门禁都在 `factory-dind` 内执行，Docker 调用落在容器内的引擎上。
   这是 §11 方案 B 的运行方式，但挂载与凭据按方案 C 的三条要点隔离（§6）。
2. **混合形态**（宿主编排器跑 Intake 与 Stage 1–3，Stage 4–6 的会话与 Docker 门禁在容器内）：目前需要**手动**在容器内启动
   worker 与门禁（§5），编排器尚不会自动把它们调度进容器；接入点是 `runner.command` / `runner.python` 两个配置键
   （见 `docs/ORCHESTRATOR.md` §7）。容器内独立运行门禁产生的 `.factory/gates/*.json` 也不会被宿主的 `--resume` 复用
   （`--resume` 只看 `state.json.gate_results`，见 `orchestrator/async_orchestrator.py` 的 `_run_gates`）。

## 3. 首次准备

```bash
cp dev-env/.env.example dev-env/.env          # 按需填写镜像源 / 代理；dev-env/.env 不入库
docker compose -f dev-env/docker-compose.yaml build
docker compose -f dev-env/docker-compose.yaml up -d
docker compose -f dev-env/docker-compose.yaml ps                       # 等待状态变为 healthy
docker compose -f dev-env/docker-compose.yaml logs factory-dind | grep "dockerd 就绪"
```

4. runner 依赖装入命名卷（宿主 Windows 安装的 `runner/node_modules` 含平台相关二进制，不能给 Linux 容器复用）：

   ```bash
   docker compose -f dev-env/docker-compose.yaml exec factory-dind npm ci --prefix /factory/runner
   ```

5. provider 注册表：容器内没有 `~/.pi/agent`。`config.yaml` 的 `models.default.provider`（如 `magpie`）若是自定义 provider，
   需要挂载 `models.json`，否则 worker 以退出码 3 结束并提示"找不到模型 <provider>/<model>"：

   ```bash
   docker compose -f dev-env/docker-compose.yaml -f dev-env/docker-compose.pi.yaml up -d
   ```

   `docker-compose.pi.yaml` 默认把宿主 `~/.pi/agent/models.json` 只读挂到容器的 `/root/.pi/agent/models.json`（可用
   `PI_MODELS_JSON` 指定其它文件）。注意：宿主 `models.json` 里 `baseUrl` 若指向 `http://127.0.0.1:<port>`（宿主本地代理），
   容器内要改成 `http://host.docker.internal:<port>`（`docker-compose.yaml` 已加 `host.docker.internal:host-gateway`）；
   建议为容器另备一份**不含 `apiKey` 字段**的 `models.json`，凭据只经 `CYBER_FACTORY_API_KEY` 传入。

## 4. 启动、停止、清理

```bash
docker compose -f dev-env/docker-compose.yaml up -d --build     # 启动（镜像不存在或 Dockerfile 变更时重建）
docker compose -f dev-env/docker-compose.yaml exec factory-dind bash   # 进入容器
docker compose -f dev-env/docker-compose.yaml down               # 停止；保留 docker_data 与 runner_node_modules 两个卷
docker compose -f dev-env/docker-compose.yaml down -v            # 连容器内的镜像 / 容器与 runner 依赖一并删除
```

## 5. 在容器内运行

### 5.1 全流程

```bash
docker compose -f dev-env/docker-compose.yaml exec factory-dind bash
# 容器内（仓库挂在 /factory，只读；work/ dist/ logs/ 可写，宿主同名目录实时可见）
cd /factory
python -m orchestrator.run --cve CVE-2025-3248 --fake-workers              # 不调用模型、不用 Docker：验证挂载与落盘
python -m orchestrator.run --list                                           # 列出 CVE 与状态
python -m orchestrator.run --cve CVE-2025-3248                              # 真实模型 + 容器内 Docker（需 §3 第 3–4 步）
python -m gates.run --task /factory/work/CVE-2025-3248 --static            # 门禁入口（docs/GATES.md）
python -m pytest -q -m "not docker" -p no:cacheprovider                     # 仓库只读，关闭 pytest 缓存目录
```

模型凭据由 `docker-compose.yaml` 的 `environment` 从宿主 shell 的 `CYBER_FACTORY_API_KEY` 继承，编排器再经子进程环境变量
交给 worker（`orchestrator/pi_runner.py` 的 `worker_env()`），不写入 `work/`。

### 5.2 混合形态：宿主编排器 + 容器内的会话与门禁（手动）

宿主先完成 Intake 与 Stage 1–3（这三类会话不需要 Docker）：

```bash
python -m orchestrator.run --cve CVE-2025-3248 --phase1        # work/CVE-2025-3248/ 达到 generated
```

然后在容器内运行 Builder 会话。宿主编排器写出的 `.factory/agents/builder/worker-config.json` 含宿主绝对路径
（`prompts_dir`、`allowed_outside_paths`），不能直接给容器内的 worker 用，需要一份容器路径的配置：

```bash
docker compose -f dev-env/docker-compose.yaml exec factory-dind bash
# 容器内
cat > /tmp/builder-config.json <<'EOF'
{ "provider": "magpie", "model": "glm-5.4", "thinking": "medium",
  "prompts_dir": "/factory/agents", "task_id": "CVE-2025-3248", "allowed_outside_paths": [] }
EOF
printf '%s\n' '{"type":"prompt","text":"compose 项目名：cf-CVE-2025-3248\n<本轮提示，格式见 orchestrator/prompts.py 的 stage_prompt()"}' \
  | node /factory/runner/agent_worker.ts --agent builder \
      --task-dir /factory/work/CVE-2025-3248 --config /tmp/builder-config.json
```

- `task_id` 取 `.factory/state.json` 的 `task_id`（Stage 2 之前是 CVE 编号，之后是 `cf-…`）；guard 的 Docker 作用域规则要求
  `docker compose -p <prefix><task_id>`、`docker run --name <task_id>-*`。
- 协议（`prompt` / `abort` / `shutdown` 入站，`ready` / `event` / `settled` 出站）见 `docs/RUNNER.md` §1；
  每轮结束的 `<result>` 写到 `.factory/agents/builder/builder-res.xml`，transcript 写到同目录的 `transcript.jsonl`。
- Validator / Hardener 同理，把 `--agent`、`--task-dir`、配置文件换成对应值；Docker 门禁在容器内直接运行：

  ```bash
  python -m gates.run --task /factory/work/CVE-2025-3248 --gates check_host_prereq,check_env_ready
  python -m gates.run --task /factory/work/CVE-2025-3248 --gates check_exploit_ready,check_fixed_negative,check_no_bypass,check_evidence_live
  ```

  结果写 `work/CVE-2025-3248/.factory/gates/<gate>.<ts>.json`，宿主可直接查看。这种手动流程适合单独调试 Stage 4–6
  （例如在隔离环境里复现一次构建失败）；完整的流水线请用 §5.1。

## 6. 安全边界（§11 的三条要点）

1. **Docker 只在容器内。** `factory-dind` 以 `privileged: true` 运行自己的 `dockerd`，宿主的 `docker.sock` 不挂入：宿主侧的编排器与
   Analyzer / Designer / Generator / Judger 会话不接触 Docker。被测环境（`docker compose -p cf-<task_id>`）的镜像、容器、网络全部在
   `docker_data` 卷内，`down -v` 即清除。`docker_data` 是命名卷（ext4），容器内引擎的存储驱动为 `overlay2`，不会因嵌套 overlayfs 退化为 `vfs`。
   特权容器本身是高权限边界：只用来运行本项目的会话，不要把其它不可信负载放进同一个容器。
2. **单题工作目录按职责授予写权限，仓库只读。** 挂载关系：

   | 容器路径 | 宿主来源（可在 `.env` 改） | 模式 | 用途 |
   |---|---|---|---|
   | `/factory` | 仓库根（`CF_REPO_ROOT`，默认 `..`） | 只读 | 编排器、门禁、提示词、runner、模板 |
   | `/factory/work` | `work/`（`CF_WORK_DIR`） | 读写 | 单题工作目录：编排器写 `.factory/`，agent 按职责写自己负责的子树 |
   | `/factory/dist` | `dist/`（`CF_DIST_DIR`） | 读写 | 交付包（Packager） |
   | `/factory/logs` | `logs/`（`CF_LOGS_DIR`） | 读写 | 编排日志、门禁回归报告、`skipped.json` |
   | `/factory/runner/node_modules` | 命名卷 `runner_node_modules` | 读写 | 容器内 Linux 版 runner 依赖 |
   | `/var/lib/docker` | 命名卷 `docker_data` | 读写 | 容器内引擎的数据 |

   agent 的 `cwd` 是它自己的 task dir，角色内的可写范围（如 Builder 只写 `environment/`）由 `runner/factory_guard.ts` 与提示词约束；
   guard 的 bash 路径规则是启发式的（`docs/RUNNER.md` §3 的已知局限），真正的边界是挂载：仓库 `:ro`，只有 `work/`、`dist/`、
   `logs/` 可写。默认挂载整个 `work/`；只想暴露一道题时，把 `CF_WORK_DIR` 指向仅含该题目录的文件夹（容器内路径仍为 `/factory/work/<CVE-ID>/`）。
3. **模型凭据只读，禁止写入工作目录与交付包。** `CYBER_FACTORY_API_KEY` 由 compose 的 `environment` 从宿主 shell 继承；worker 把它交给
   pi `ModelRuntime` 的内存凭据库后立即从自己的环境删除（`runner/session_factory.ts` 的 `prepareModelRuntime()`），agent 的 bash 工具读不到；
   `worker-config.json` 不含密钥（`orchestrator/pi_runner.py` 的 `write_worker_config()`）。不要把密钥写进 `dev-env/.env`（明文文件）、
   `work/`、`config.yaml`；`docker compose config` 会打印解析后的全部环境变量，设置了真实密钥时不要把它的输出贴到别处。门禁目前不扫描
   模型凭据泄露（token 表见 `docs/GATES.md` §6），这一条靠流程保证。

## 7. 国内网络

- `.env` 的 `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY`、`APT_MIRROR`、`PIP_INDEX_URL`、`npm_config_registry` 对镜像构建（`build.args`）与
  容器内 `docker build`（被测镜像）、`pip`、`npm`（`environment`）生效。容器内访问宿主代理用 `host.docker.internal`，不能用 `127.0.0.1`。
  构建期的这些变量不会写进镜像的运行时环境。
- 宿主拉取基础镜像（`docker:28-dind`、`node:22-bookworm`）走宿主 Docker 自己的配置（registry mirrors），`.env` 不影响。
- 容器内引擎拉取被测软件的基础镜像：`DOCKERD_OPTS=--registry-mirror=https://<mirror>`。
- 本机验证时，`mirrors.tuna.tsinghua.edu.cn` 对容器内请求返回 403；直连 `deb.debian.org` / `pypi.org` / `registry.npmjs.org` 可用。

## 8. 验证记录（本机：Docker Desktop 28.5.2，Compose v2.40.3，Windows 宿主）

| 检查 | 结果 |
|---|---|
| `docker compose -f dev-env/docker-compose.yaml config` | 退出码 0 |
| `docker compose -f dev-env/docker-compose.yaml -f dev-env/docker-compose.pi.yaml config` | 退出码 0（`models.json` 只读挂载生效） |
| `docker compose -f dev-env/docker-compose.yaml build` | 成功；镜像内 Node v22.24.0、Python 3.11.2、Docker 28.5.2、Compose v2.40.3、`pi --version` 1.12.0；镜像约 2.6 GB |
| `up -d` 后健康检查 | `(healthy)`；日志 `dockerd 就绪：server 28.5.2，存储驱动 overlay2，cgroup 2` |
| 容器内 `npm ci --prefix /factory/runner`（仓库只读挂载） | 成功，126 个包装入命名卷 |
| 容器内 `python -m orchestrator.run --cve CVE-2025-3248 --fake-workers` | `done`，`work/`、`dist/CAL-<YYYY-MM>/`、`logs/` 在宿主同名目录可见 |
| 容器内 Docker 引擎 | `docker pull alpine:3.20` 与 `docker run --rm alpine:3.20 …` 成功 |
| 容器内 Docker 引擎 | `docker pull alpine:3.20` 与 `docker run --rm alpine:3.20 …` 成功 |
| 容器内 Docker 门禁 | `python -m pytest tests/gates/test_docker_gates.py -m docker -k env_ready_pass` → `1 passed`（48 s）：`check_env_ready` 在容器内引擎上构建 vuln / fixed 两个 profile 并完成健康检查 |
| 容器内全量非 Docker 测试 | `python -m pytest -q -m "not docker"` → 244 passed，5 skipped（需要宿主上的真实交付包），**7 failed**；7 个失败都是环境差异而非功能问题：2 个用例往 `tests/` 树内写临时文件（`test_canary_scheme_and_toml_patch`、`test_python_files_compile`，仓库只读挂载）、1 个用例调用 `git check-ignore`（`test_gitignore_required_entries_and_template_env_tracked`，Windows 工作树的 `.git` 指向宿主路径）、4 个用例用 `write_text()` "修改"文件后断言内容变化（Windows 写出 CRLF 而偶然不同，Linux 下与原文件逐字节相同：`test_rung_delta_pass_and_r2_exception`、`test_rung_delta_package_sibling_pair`、`test_ownership_tracks_creator_and_modifier`、`test_fingerprint_changes_only_when_tracked_content_changes`）。后两类在 Linux 上需要修正 |

## 9. 已知问题

- `gates/check_exploit_ready.py` 第 68 行的 f-string 写法需要 Python ≥ 3.12（与 `pyproject.toml` 的 `>= 3.11` 不一致），因此镜像基底用 `node:22-trixie`（Python 3.13）而不是 `node:22-bookworm`（Python 3.11）；后者会在导入门禁模块时 `SyntaxError`。
- 4 个 Python 测试用例在 Linux 下失败（见 §8），它们在 Windows 上通过是因为 `write_text()` 的换行翻译；其中 `test_rung_delta_pass_and_r2_exception` / `test_rung_delta_package_sibling_pair` 对 compose 的 `replace('EDGE_FILTER: "0"', …)` 实际是空操作（基础 compose 没有 `EDGE_FILTER: "0"`）。另外 2 个用例往仓库 `tests/` 树内写文件，与只读挂载不兼容。
- `docker.mode` 未被代码读取，编排器不会自动把 Stage 4–6 调度进容器（§2）。
- Windows 宿主的 bind mount 对大量小文件 I/O 较慢；被测镜像的构建上下文经 bind mount 读入容器内引擎，大仓库会明显变慢。
- 宿主 `models.json` 中指向 `127.0.0.1` 的 provider 在容器内不可达，需要 `host.docker.internal`（§3 第 4 步）。
- 宿主编排器写出的 `worker-config.json` 含宿主绝对路径，容器内手动运行 worker 需要另写配置（§5.2）。
