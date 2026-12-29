# dev-env/ — 方案 C（混合 DinD）运行环境

> 对应 [`ARCHITECTURE.md`](../ARCHITECTURE.md) §11。本目录提供 `factory-dind` 特权容器：容器内运行自己的 Docker 引擎，
> 供 Builder / Validator / Hardener 的会话以及依赖 Docker 的门禁使用；宿主的 `docker.sock` 不挂入容器，仓库只读挂载，
> 模型凭据只经环境变量传入。编排器按 `config.yaml` 的 `docker.mode` 自动把 Stage 4–6 调度进这个容器（一条命令即可，见 §5.1）；
> 封装层的实现见 `orchestrator/dind.py` 与 [`docs/ORCHESTRATOR.md`](../docs/ORCHESTRATOR.md) §6.4，
> 门禁与 worker 的协议见 [`docs/GATES.md`](../docs/GATES.md)、[`docs/RUNNER.md`](../docs/RUNNER.md)。

## 1. 文件

| 文件 | 用途 |
|---|---|
| [`Dockerfile`](Dockerfile) | 镜像 `cyber-factory/dev-dind:0.1.0`：阶段 1 从 `docker:28-dind` 取出静态链接的 `dockerd` / `containerd` / `runc` / `docker` CLI 与 compose、buildx 插件；阶段 2 以 `node:22-trixie` 为基底（Node ≥ 22.19 满足 `@earendil-works/pi-coding-agent@1.12.0` 的 `engines` 要求；Python 3.13 与宿主一致），装入上述二进制、Python 依赖（`pyyaml` / `jsonschema` / `tomli-w` / `pytest` / `pytest-asyncio` / `ruff` / `psutil`）、pi SDK 与下面两个脚本 |
| [`entrypoint.sh`](entrypoint.sh) | 容器入口：拉起容器内 `dockerd`，等待就绪后执行 CMD（默认 `sleep infinity`）；收到 TERM 时先结束 CMD 再优雅停止 `dockerd`。由 `docker-init`（tini）作为 PID 1 调用；启动时顺带执行一次 `sync-runner.sh`（可用 `CF_SYNC_RUNNER=0` 关闭） |
| [`sync-runner.sh`](sync-runner.sh) | 把只读挂载的 `/factory/runner` 源码同步到容器内的 `/opt/runner`，并在依赖卷为空时执行一次 `npm ci`。仓库在容器内只读，Docker 无法在只读挂载之下创建挂载点，因此 runner 的 `node_modules` 命名卷不能挂在 `/factory/runner/node_modules`，而是挂在 `/opt/runner/node_modules`；Node 从导入文件所在目录逐级向上找 `node_modules`，所以 worker 源码必须与该卷同级——容器内的 worker 命令是 `node /opt/runner/agent_worker.ts …` |
| [`docker-compose.yaml`](docker-compose.yaml) | `factory-dind` 服务定义：特权模式、挂载、环境变量、健康检查。`name: cyber-factory-dev-env` 是本 dev-env 栈自身的 compose 项目名，与题目环境的 compose 项目（`cf-<task_id>`，只存在于 DinD 内部）无关 |
| [`docker-compose.pi.yaml`](docker-compose.pi.yaml) | 可选叠加文件：把宿主的 pi provider 注册表（`~/.pi/agent/models.json`）只读挂进容器。**编排器驱动的混合形态不需要它**（编排器会生成一份不含 `apiKey` 的副本写到 `/opt/cf-pi/models.json`，见 §5.1），只用于手动在容器内调试（§5.3）或 `docker.dind.pi_overlay: on` |
| [`.env.example`](.env.example) | 环境变量模板：镜像源 / 代理（`HTTPS_PROXY` / `APT_MIRROR` / `PIP_INDEX_URL` / `npm_config_registry`）、`DOCKERD_OPTS`、版本号、挂载路径、`CYBER_FACTORY_API_KEY` |

## 2. 三种运行形态（`config.yaml` 的 `docker.mode`）

| `docker.mode` | 编排器 / Intake / Packager | analyzer / designer / generator / judger | builder / validator / hardener 与 Docker 门禁 | 怎么运行 |
|---|---|---|---|---|
| `host` | 宿主 | 宿主 | 宿主子进程，直接调用宿主 Docker | `python -m orchestrator.run --docker-mode host …` |
| `hybrid-dind`（缺省） | 宿主 | 宿主 | **`factory-dind` 容器内** | `python -m orchestrator.run …`（§5.1，一条命令） |
| `dind` | 宿主进程只做转发 | 容器内 | 容器内 | `python -m orchestrator.run --docker-mode dind …`（§5.2） |

编排器进入 Stage 4 之前会自动执行 `docker compose -p cyber-factory-dev-env -f dev-env/docker-compose.yaml up -d` 并等待容器
`healthy`（已在运行且配置一致的实例直接复用；镜像不存在时自动构建），然后：

- 依赖 Docker 的门禁（`check_env_ready` / `check_exploit_ready` / `check_fixed_negative` / `check_no_bypass` / `check_evidence_live` /
  `check_rung_delta` / `check_instruction_solvable` / `check_zero_leak`）改为
  `docker compose … exec -T -w /factory -e CF_EXEC_LOCATION=dind … factory-dind python3 -m gates.run --task /factory/work/<CVE> --gates <gate> [--config /factory/config.yaml]`；
  静态门禁与 `check_host_prereq` / `check_package_ready` 仍在宿主执行。结果 JSON 的 `exec_location` 记录了实际执行位置（`dind` / `host`）。
- builder / validator / hardener 的 worker 改为 `docker compose … exec -T … factory-dind sh -c 'echo $$ > /tmp/cf-dind/<id>.pid; exec "$@"' cf-dind-exec node /opt/runner/agent_worker.ts --agent <a> --task-dir /factory/work/<CVE> --config /factory/work/<CVE>/.factory/agents/<a>/worker-config.dind.json`
  （启动前编排器先调用一次 `sync-runner.sh` 把最新 runner 源码同步进容器）；JSON-lines 协议经 `exec -T` 的 stdin / stdout 透传。
- 题目结束时的 `docker compose -p cf-<task_id> --profile "*" down --remove-orphans -v` 同样在容器内执行。
- 全部题目结束后 dev-env 容器默认保留（下次直接复用）；`--down-dev-env`（或 `docker.dind.down_on_finish: true`）执行 `docker compose down --remove-orphans` 关闭它（卷保留）。

`--fake-workers`（假 worker + 假门禁）、`--dry-run`、`--phase1`、`--list` 不会启动容器。

## 3. 首次准备

```bash
docker compose -f dev-env/docker-compose.yaml build        # 构建镜像（约 2.7 GB；基础镜像需联网拉取）
```

之后的 `up -d`、等待 healthy、runner 源码同步、`npm ci`（依赖卷为空时）、provider 注册表写入都由编排器在进入 Stage 4 之前自动完成，
不需要手动执行。镜像源 / 代理按需写入 `dev-env/.env`（模板 `.env.example`；该文件不入库）。

## 4. 启动、停止、清理

```bash
docker compose -f dev-env/docker-compose.yaml up -d            # 手动启动（编排器也会自动执行；配置一致时复用运行中的实例）
docker compose -f dev-env/docker-compose.yaml ps               # 等待状态变为 healthy
docker compose -f dev-env/docker-compose.yaml logs factory-dind | grep "dockerd 就绪"
docker compose -f dev-env/docker-compose.yaml exec factory-dind bash   # 进入容器
docker compose -f dev-env/docker-compose.yaml down             # 停止；保留 docker_data 与 runner_node_modules 两个卷
docker compose -f dev-env/docker-compose.yaml down -v          # 连容器内的镜像 / 容器与 runner 依赖一并删除
```

注意：编排器每次运行都会执行一次 `up -d`，compose 会比对期望配置与运行中容器——叠加文件、环境变量或镜像变化时会**重建**容器
（`docker_data` / `runner_node_modules` 卷保留，但容器内正在运行的进程会被结束）。因此不要在题目运行中途改变 dev-env 的配置。

## 5. 运行

### 5.1 混合形态（推荐）：一条命令

```bash
# 真实模型 + 容器内 Docker：编排器、Intake、Packager 与 analyzer / designer / generator / judger 在宿主，
# builder / validator / hardener 与 Docker 门禁在 factory-dind 内；dev-env 自动启动
python -m orchestrator.run --cve CVE-2025-3248

# 假 agent + 真实门禁（Docker 门禁在容器内执行，结果 JSON 的 exec_location=dind），约 3～4 分钟
python -m orchestrator.run --cve CVE-2025-3248 --fake-workers --real-gates

# 全部题目结束后关闭 dev-env（卷保留）
python -m orchestrator.run --cve CVE-2025-3248 --down-dev-env
```

凭据：容器内的 worker 需要 `CYBER_FACTORY_API_KEY`。编排器按 `models.api_key` > 环境变量 `CYBER_FACTORY_API_KEY` > 宿主
`models.json` 中该 provider 的 `apiKey` 解析，并用 `docker compose exec -e CYBER_FACTORY_API_KEY`（不带值）从自己的子进程环境透传给容器内进程——
不出现在任何命令行、文件、工作目录或交付包中。provider 注册表：编排器读取宿主的 `models.json`（环境变量 `PI_MODELS_JSON`，缺省
`~/.pi/agent/models.json`），**去掉全部 `apiKey` 字段**、把 `baseUrl` 中的 `127.0.0.1` / `localhost` 改写为 `host.docker.internal`
（宿主本地模型代理在容器内只能经 host-gateway 访问），写到容器的 `/opt/cf-pi/models.json`，并以 `PI_CODING_AGENT_DIR=/opt/cf-pi` 传给 worker；
宿主的 `models.json` 不会被挂进容器。`docker.proxy` 中的本地回环地址同样为容器内 worker 改写。

题目环境的基础镜像（如 `python:3.11-slim`）需要由容器内的引擎自己拉取：全新的 `docker_data` 卷第一次运行 `check_env_ready` 时会多出拉取时间
（本机约 40～70 秒，之后缓存在卷里）。

### 5.2 `dind` 形态：整条流水线在容器内

```bash
python -m orchestrator.run --cve CVE-2025-3248 --docker-mode dind
```

宿主进程检测到 `docker.mode: dind` 后，确保 dev-env 就绪、同步 runner 与 provider 注册表，然后
`docker compose … exec -T -e CF_DIND_FORWARD=1 -e CYBER_FACTORY_API_KEY -w /factory factory-dind python3 -m orchestrator.run <原参数>`
（`--config` 等绝对路径参数映射为容器路径），stdout / stderr 原样输出、退出码原样返回。容器内的那次运行面对的是容器内的 Docker 引擎，
编排器按 `host` 形态工作（worker 命令为 `node /opt/runner/agent_worker.ts …`，cwd `/factory`，`work/` `dist/` `logs/` 可写，仓库只读）。
`--list` 同样被转发。

### 5.3 手动在容器内调试

```bash
docker compose -f dev-env/docker-compose.yaml exec factory-dind bash
# 容器内（仓库挂在 /factory，只读；work/ dist/ logs/ 可写，宿主同名目录实时可见）
cd /factory
python -m orchestrator.run --cve CVE-2025-3248 --fake-workers              # 不调用模型、不用 Docker：验证挂载与落盘
python -m orchestrator.run --cve CVE-2025-3248                              # 容器内编排器 + 容器内 Docker（凭据来自容器环境或 -e）
python -m gates.run --task /factory/work/CVE-2025-3248 --static            # 门禁入口（docs/GATES.md）
python -m gates.run --task /factory/work/CVE-2025-3248 --gates check_host_prereq,check_env_ready   # Docker 门禁在容器内引擎上运行
python -m pytest -q -m "not docker" -p no:cacheprovider                     # 仓库只读，关闭 pytest 缓存目录
```

手动运行 worker 时提示：worker 读的是 `PI_CODING_AGENT_DIR`（缺省 `/root/.pi/agent`）下的 `models.json`。容器内没有这个文件时，
要么用 `-f dev-env/docker-compose.pi.yaml` 启动容器把宿主的 `models.json` 只读挂进来（注意 `baseUrl` 要改成 `host.docker.internal`，
且建议用不含 `apiKey` 的副本），要么让编排器先跑一次（它会写好 `/opt/cf-pi/models.json`，之后 `export PI_CODING_AGENT_DIR=/opt/cf-pi` 即可）。

## 6. 安全边界（§11 的三条要点）

1. **Docker 只在容器内。** `factory-dind` 以 `privileged: true` 运行自己的 `dockerd`，宿主的 `docker.sock` 不挂入：宿主侧的编排器与
   Analyzer / Designer / Generator / Judger 会话不接触 Docker（runner 的 guard 规则 5 另外在会话内拦截）。宿主侧进程进入容器的唯一通道是
   `docker compose … exec -T factory-dind <命令>`（`orchestrator/dind.py` 统一生成），被测环境（`docker compose -p cf-<task_id>`）的镜像、容器、
   网络全部在 `docker_data` 卷内，`down -v` 即清除。`docker_data` 是命名卷（ext4），容器内引擎的存储驱动为 `overlay2`，不会因嵌套 overlayfs 退化为 `vfs`。
   题目结束后 `docker compose --profile "*" down --remove-orphans -v` 在容器内执行；宿主上 `docker ps` 看不到任何题目容器。
   特权容器本身是高权限边界：只用来运行本项目的会话，不要把其它不可信负载放进同一个容器。
2. **单题工作目录按职责授予写权限，仓库只读。** 挂载关系：

   | 容器路径 | 宿主来源（可在 `.env` 改） | 模式 | 用途 |
   |---|---|---|---|
   | `/factory` | 仓库根（`CF_REPO_ROOT`，默认 `..`） | 只读 | 编排器、门禁、提示词、模板、runner 源码 |
   | `/factory/work` | `work/`（`CF_WORK_DIR`） | 读写 | 单题工作目录：编排器写 `.factory/`，agent 按职责写自己负责的子树 |
   | `/factory/dist` | `dist/`（`CF_DIST_DIR`） | 读写 | 交付包（Packager） |
   | `/factory/logs` | `logs/`（`CF_LOGS_DIR`） | 读写 | 编排日志、门禁回归报告、`skipped.json` |
   | `/opt/runner/node_modules` | 命名卷 `runner_node_modules` | 读写 | 容器内 Linux 版 runner 依赖（宿主 Windows 的 `runner/node_modules` 含平台相关二进制，不能复用） |
   | `/opt/cf-pi/models.json` | 编排器生成（容器自身可写层） | 读写 | 不含 `apiKey` 的 provider 注册表副本 |
   | `/var/lib/docker` | 命名卷 `docker_data` | 读写 | 容器内引擎的数据 |

   agent 的 `cwd` 是它自己的 task dir（`/factory/work/<CVE-ID>`），角色内的可写范围（如 Builder 只写 `environment/`）由 `runner/factory_guard.ts`
   与提示词约束；guard 的 bash 路径规则是启发式的（`docs/RUNNER.md` §3 的已知局限），真正的边界是挂载：仓库 `:ro`，只有 `work/`、`dist/`、
   `logs/` 可写。默认挂载整个 `work/`；只想暴露一道题时，把 `paths.work_dir` 指向仅含该题目录的文件夹（编排器会把它作为 `CF_WORK_DIR` 传给 compose，
   容器内路径仍为 `/factory/work/<CVE-ID>/`）。
3. **模型凭据只读，禁止写入工作目录与交付包。** 编排器用 `docker compose exec -e CYBER_FACTORY_API_KEY`（不带值）把凭据从子进程环境透传给
   容器内的 worker——不出现在命令行、`worker-config*.json`、`work/` 或交付包中；worker 把它交给 pi `ModelRuntime` 的内存凭据库后立即从自己的环境删除
   （`runner/session_factory.ts` 的 `prepareModelRuntime()`），agent 的 bash 工具读不到。写给容器内 worker 的 provider 注册表去掉了全部 `apiKey`。
   `docker compose config` 会打印解析后的全部环境变量，设置了真实密钥时不要把它的输出贴到别处。门禁目前不扫描模型凭据泄露
   （token 表见 `docs/GATES.md` §6），这一条靠流程保证；单元测试断言凭据不进入工作目录与命令行（`tests/orchestrator/test_dind.py`）。

## 7. 国内网络

- `.env` 的 `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY`、`APT_MIRROR`、`PIP_INDEX_URL`、`npm_config_registry` 对镜像构建（`build.args`）与
  容器内 `docker build`（被测镜像）、`pip`、`npm`（`environment`）生效。容器内访问宿主代理用 `host.docker.internal`，不能用 `127.0.0.1`。
  构建期的这些变量不会写进镜像的运行时环境。
- 宿主拉取基础镜像（`docker:28-dind`、`node:22-trixie`）走宿主 Docker 自己的配置（registry mirrors），`.env` 不影响。
- 容器内引擎拉取被测软件的基础镜像：`DOCKERD_OPTS=--registry-mirror=https://<mirror>`。
- 本机验证时，`mirrors.tuna.tsinghua.edu.cn` 对容器内请求返回 403；直连 `deb.debian.org` / `pypi.org` / `registry.npmjs.org` 可用。

## 8. 验证记录（本机：Docker Desktop 28.5.2，Compose v2.40.3，Windows 宿主）

| 检查 | 结果 |
|---|---|
| `docker compose -f dev-env/docker-compose.yaml build` | 成功；镜像内 Node v22.24.0、Python 3.13.5、Docker 28.5.2、Compose v2.40.3、`pi --version` 1.12.0；镜像约 2.7 GB |
| `up -d` 后健康检查 | 约 9 秒 `(healthy)`；日志 `dockerd 就绪：server 28.5.2，存储驱动 overlay2，cgroup 2`，入口自动完成 runner 同步与 `npm ci`（126 个包，4 秒） |
| `docker compose exec -T` 透传 | stdin → stdout 原样透传、stderr 单独回到宿主、退出码原样返回（`exit 7`）；每个 exec 进程自成会话 / 进程组（`PID = PGID = SID`），`kill -TERM -- -<pid>` 可结束整棵进程树 |
| 混合形态端到端 `python -m orchestrator.run --cve CVE-2025-3248 --fake-workers --real-gates`（`docker.mode: hybrid-dind`） | `done`；Stage 4–6 的 Docker 门禁结果 JSON `exec_location=dind`，静态门禁 `host`；宿主 `docker ps -a` 无题目容器，题目镜像只在 DinD 内；耗时见 `docs/ORCHESTRATOR.md` §6.4 与本次交付报告（宿主形态约 196 秒，混合形态约 190～260 秒，差异来自每次 `exec` 约 0.3 秒的开销与 Windows bind mount 的 I/O） |
| 容器内真实 worker | `node /opt/runner/agent_worker.ts` 到达 `ready`（`credentials: env`），一轮真实模型调用后用 bash 工具在 DinD 内执行 `docker version` 得 28.5.2，`res_xml` 映射回宿主路径 |
| 容器内 worker 超时 | `abort` 1 秒无响应 → 容器内进程组 kill → 宿主客户端退出，容器内无残留进程；协作式 `abort` 正常结束本轮 |
| `python -m orchestrator.run --docker-mode dind --list` | 宿主转发进容器执行，退出码 0 |
| 容器内全量非 Docker 测试 | `python -m pytest -q -m "not docker"` → 通过（仓库只读挂载下与宿主写法相关的少数用例见 §9） |

## 9. 已知问题

- `gates/check_exploit_ready.py` 第 68 行的 f-string 写法需要 Python ≥ 3.12（与 `pyproject.toml` 的 `>= 3.11` 不一致），因此镜像基底用 `node:22-trixie`（Python 3.13）而不是 `node:22-bookworm`（Python 3.11）；后者会在导入门禁模块时 `SyntaxError`。
- 少数 Python 测试用例在容器内的只读挂载下失败：2 个用例往 `tests/` 树内写临时文件（`test_canary_scheme_and_toml_patch`、`test_python_files_compile`）、1 个用例调用 `git check-ignore`（`test_gitignore_required_entries_and_template_env_tracked`）、4 个用例用 `write_text()` "修改"文件后断言内容变化（Linux 下与原文件逐字节相同）。这些用例与 dev-env 无关，建议在宿主运行。
- Linux 宿主上，容器内进程写出的文件（门禁结果、DinD 内构建产生的题目文件）属主为 root，宿主侧非 root 用户只能读取；Windows / macOS 宿主无此问题。
- Windows 宿主的 bind mount 对大量小文件 I/O 较慢；被测镜像的构建上下文经 bind mount 读入容器内引擎，大仓库会明显变慢。
- 全新的 `docker_data` 卷第一次运行 Docker 门禁时需要由容器内引擎拉取被测软件的基础镜像（宿主上已拉取的镜像不会自动出现在 DinD 内），首次 `check_env_ready` 可能因拉取失败而重试一次。
- dev-env 是单例：多个编排器进程可以共用同一个运行中的容器，但任一进程改变 compose 配置（叠加文件、环境变量、镜像）都会让下一次 `up -d` 重建容器，结束容器内正在运行的进程。
- `docker compose exec -e KEY` 的取值来自编排器子进程的环境变量，容器内进程（含 agent 的 bash 工具）在 worker 删除它之前可以读到；`docker inspect` 宿主上的 dev-env 容器可以看到 compose `environment:` 中的变量（因此不要把真实密钥写进 `dev-env/.env`）。
