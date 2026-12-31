# Cyber-Factory

真实 CVE → 黑盒攻击题（Harbor v1.4）的自动化生产线。基于 [CVE-Factory](https://github.com/livecvebench/CVE-Factory) 的多 agent 编排思路，运行时为 pi SDK，产出对齐 Harbor Task Format v1.4。

设计规格见 [`ARCHITECTURE.md`](ARCHITECTURE.md)（§3 转化模型、§7 流水线阶段、§8 门禁）；各模块的实现说明见 [`docs/`](docs/README.md)。

## 当前状态

M0–M4 的代码已实现并完成 integration（编排器与门禁真实联调）与 hybrid（`docker.mode` 三种形态、方案 C 混合调度）两个集成工作包（`pyproject.toml` 版本 `0.1.0`）。目前已跑过 **5 道真实 CVE**：1 道 RCE 试跑（CVE-2025-3248，Langflow）到达 `done`（报告见 [`docs/pilot/PILOT_REPORT.md`](docs/pilot/PILOT_REPORT.md)）；随后 4 道不同类别的 Web 校准题（WeGIA SQLi、Kanboard 越权、Vite 路径遍历、memos SSRF）组成校准批次，**前 3 个阶段（`check_research` / `check_design` / `check_generated`）最终 4/4 全部通过，但 0/4 到达 `done`**（1 题走到 `built` 后在 Stage 5 失败，瓶颈在 Stage 4 环境构建与门禁超时，叠加当时的外部成本看门狗强杀与模型长轮次超时，详见 [`docs/pilot/CALIBRATION_REPORT.md`](docs/pilot/CALIBRATION_REPORT.md)，选型与计划见 [`docs/pilot/CALIBRATION_BATCH_PLAN.md`](docs/pilot/CALIBRATION_BATCH_PLAN.md)）。校准批次随后用 `--resume --retry-failed` 与编排器内建费用上限（单题 $12 / 批次 $45）**续跑了一次**：4/4 恢复并到达 `built` → `validated`（校准时分别只有 25% / 0%），但**仍 0/4 到达 `done`**——所有题在 Stage 7 `check_zero_leak` 上以 `failed(packaged, cost_limit)` 终止（批次实花约 $45.1 / 新增 $15.2，0 次 `stalled` / `crashed` / 外部强杀）。**目前的硬阻塞只剩两道门禁**：`check_zero_leak`（10 个未通过子项中只有 1 处真实泄露——Vite 的 `OPERATIONS.md` 暴露了金丝雀路径——其余是上游源码树扫描、系统包子串、短产品名等误报）与 `check_instruction_solvable`（3/4 在 Judger 计划步骤 3 失败，详见 [`docs/pilot/RESUME_REPORT.md`](docs/pilot/RESUME_REPORT.md)）。两道门禁的判据随后按 §13 已批准的方案**调整了一次（gates-v2）**：`check_zero_leak` 把标识分为声明标识（产品名 / 版本 / 同源别名，`reskin.product_visible=true` 时放行）与答案标识（CVE / canary / `vuln_params` / `vuln_files`，任何位置判失败），静态目录排除上游源码树、新增可选的 `reskin.served_root`，合法路径探测集 = 清单 ∪ 门禁派生基线（封掉"把路径从清单删掉"的绕过）；`check_instruction_solvable` 收紧了 Judger 的 `<plan>` 契约（runner 落盘前校验）并给执行器补齐 cookie / 表单 / `extract` 语义与失败路由。用 4 道题回放（未放宽判据）：Kanboard 通过；Vite 仍被拦住（真泄露由派生基线探到，owner builder）；memos 与 WeGIA 仍失败但都是**真实问题**而非误报——memos 的线索笔记里含 `/canary/32537214.png`（既是攻击链设计又被列为泄露，与 Vite 同类的自相矛盾），WeGIA 的入口页仍打印上游机构 / 作者名（品牌替换未生效）。详见 [`docs/pilot/GATES_V2_REPORT.md`](docs/pilot/GATES_V2_REPORT.md)。**Kanboard 随后单题续跑到达 `done`**（`--resume --retry-failed`，校准批次第 1 道，两次续跑合计 +$2.40 / 累计 $14.84；交付包 `dist/CAL-2026-12/tasks/cf-639-lantern--base--s51918268/`，包级静态门禁 0 失败）——新判据下 `check_zero_leak` 一次通过，可解性检查在 Designer 修订题面后通过（修法 B 的 cookie / 表单 / `extract` 登录流在真实环境上跑通）；续跑中修掉一个流水线缺陷（`--retry-failed` 现在同时清零 `feedback_depth`）并定位了宿主端口问题（`HOST_PORT` 落在本机动态端口范围，Builder 改为 8268），详见 [`docs/pilot/KANBOARD_RESUME_REPORT.md`](docs/pilot/KANBOARD_RESUME_REPORT.md)。

| 模块 | 内容 | 测试 |
|---|---|---|
| `gates/` | 15 个确定性门禁与统一入口 `python -m gates.run`（§8）；compose 控制的唯一归属（项目名 `docker_project_name`） | `tests/gates/`：217 个非 Docker 用例 + 11 个 `docker` 标记用例 |
| `schemas/` · `templates/` | `task.toml` / `design.json` / 门禁结果 / 包级 manifest 的 JSON Schema；Harbor 题目骨架、noop 脚本、A 级证据 sidecar 模板 | `tests/contracts/` 24 个、`tests/templates/` 35 个非 Docker 用例 + 2 个 Docker 用例 |
| `runner/` | pi SDK worker（一进程一会话，JSON-lines 协议、无进展超时 `stall_timeout_sec`）、`factory_guard` 权限扩展（含 bash 缺省超时、危险命令跨段误伤修复，以及 grep / rg / sed / awk 的模式位置参数不当路径），analyzer 专用的 `web_search` / `fetch_content`，以及 Judger `<plan>` 契约的落盘前结构校验 | `cd runner && npm test`：108 个用例；`npm run typecheck` |
| `orchestrator/` | 状态机、并发 / 限流 / 超时、重试（含协议错误独立计数与 `stalled`/`crashed` 基础设施退避恢复）、`--resume --retry-failed` 续跑、单题 / 批次费用上限、排队与执行用时分开统计、门禁反馈按子项责任人分拆、Intake / Packager、`--fake-workers` / `--real-gates` 演示、`dind.py` 混合调度 | `tests/orchestrator/`：233 个非 Docker 用例 + 3 个 Docker 用例 |
| `agents/` | 七类会话的提示词（四要素写法）与权限一览 | `runner/test/prompt_commands.test.ts` 把提示词中的命令逐条过 guard |
| `docs/` | 各模块实现说明与 M0 静态回归报告 | — |
| `dev-env/` | §11 方案 C 的运行环境（`factory-dind` 容器、runner 同步脚本） | 混合形态端到端用例见 `tests/orchestrator/test_dind_docker.py` |

Python 测试当前非 Docker 用例 **509** 个（`tests/contracts` 24 + `tests/gates` 217 + `tests/orchestrator` 233 + `tests/templates` 35；另有 16 个需要本机 Docker 的 `docker` 标记用例，合计 525 个。其中 412 个来自校准报告与无进展超时合入时的基线，死连接重建与退避重试新增 10 个，续跑批次（`--retry-failed` / 费用上限 / 用时统计）新增 24 个，续跑后的三项修复（门禁反馈分拆 / `--dry-run --resume` 只预览 / guard 模式位置参数）再新增 9 个，gates-v2（零泄露新判据 / `<plan>` 契约 / 执行器语义）再新增 63 个非 Docker + 2 个 Docker 用例）；要求 Python ≥ 3.11，非 Docker 用例已在 3.11 下验证。

## 安装

要求：Python ≥ 3.11（本机 3.13.9）、Node ≥ 22.19（`@earendil-works/pi-coding-agent@1.12.0` 的 `engines` 要求；本机 v26）、
Docker（Stage 4–6 与依赖 Docker 的门禁）。

```bash
pip install -e ".[dev]"          # Python 依赖与 pytest / pytest-asyncio / ruff
cd runner && npm install         # pi SDK 等；国内网络可用 npm_config_registry=https://registry.npmmirror.com npm install
```

## 运行

缺省是 §11 的**混合形态**（`docker.mode: hybrid-dind`）：编排器、Intake、Packager 与 analyzer / designer / generator / judger 会话在宿主运行，
builder / validator / hardener 的 worker 与依赖 Docker 的门禁在 dev-env 的 `factory-dind` 容器内执行（宿主的 `docker.sock` 不挂入容器）。首次使用需要构建 dev-env 镜像
（`docker compose -f dev-env/docker-compose.yaml build`，或由编排器在第一次 `up -d` 时自动构建，需要几分钟）：

```bash
# 单题全流程：一条命令，编排器在进入 Stage 4 前自动 up -d dev-env 并等待 healthy（配置一致时复用已运行的容器）
python -m orchestrator.run --cve CVE-2025-3248                   # 也可传 md 路径；需要模型凭据，见"配置"
python -m orchestrator.run --batch original_cves_md/             # 目录内全部 CVE，多题并发
python -m orchestrator.run --cve CVE-2025-3248 --down-dev-env    # 全部题目结束后关闭 dev-env（默认保留以便复用）

# 纯宿主形态（方案 A）：所有 worker 与门禁都是宿主子进程，直接调用宿主 Docker
python -m orchestrator.run --cve CVE-2025-3248 --docker-mode host
# 整条流水线都在容器内（方案 B）：宿主进程把自己经 docker compose exec 转发进 factory-dind
python -m orchestrator.run --cve CVE-2025-3248 --docker-mode dind

# 不调用模型
python -m orchestrator.run --cve CVE-2025-3248 --fake-workers              # FakeWorker + 假门禁，不依赖 Docker，走完整条流水线到 done
python -m orchestrator.run --cve CVE-2025-3248 --fake-workers --real-gates  # 假 agent + 真实门禁子进程与 Docker（混合形态下在容器内执行），约 3～4 分钟
python -m orchestrator.run --cve CVE-2025-3248 --dry-run                   # 只做 Intake + 静态门禁，不启动 worker
python -m orchestrator.run --cve CVE-2025-3248 --gates-only                # 只跑当前阶段的适用门禁

# 断点续跑与查看
python -m orchestrator.run --cve CVE-2025-3248 --resume          # 从 work/<CVE-ID>/.factory/state.json 恢复（skipped 的题也由此续跑）
python -m orchestrator.run --cve CVE-2025-3248 --resume --retry-failed   # failed(built/validated/packaged) 的题也恢复：回到失败阶段重跑，retries 清零；unsuitable 不受影响
python -m orchestrator.run --cve CVE-2025-3248 --resume --dry-run     # 只预览会恢复到哪个阶段，不改写 state.json
python -m orchestrator.run --list                                # 列出 CVE 与状态

# 费用上限（config.yaml；缺省 0 = 不限）。超限题走编排器正常终止路径：单题 failed(cost_limit)，批次超限后未开始的题 skipped(cost_limit)
orchestrator:
  max_cost_per_task_usd: 12      # 单题累计（跨 --resume 计入此前运行已花的部分）；在一轮会话 settled 之后检查，进行中的轮次可能超出上限
  max_cost_batch_usd: 45         # 整批累计

# 门禁（可脱离编排器单独运行）
python -m gates.run --task work/CVE-2025-3248                    # 全部门禁；--gates check_design,check_generated 可选子集
python -m gates.run --batch dist/<batch> --static                # 对交付包做静态回归
python -m gates.run --task <dir> --static                        # 不依赖 Docker 的门禁 + 混合门禁的静态子项

# 测试
python -m pytest -q -m "not docker"                             # 非 Docker 用例（509 个；校准报告基线 412）；去掉 -m 则连 16 个 Docker 用例一起跑
cd runner && npm test                                            # runner 单元测试（108 个，不触网）
```

退出码约定：门禁 `0` 通过 / `1` 发现缺陷 / `2` 无法判定；编排器在有题终止于 `failed` / `unsuitable` 时返回 `1`。
完整参数（`--phase1` / `--phase2` / `--batch-id` / `--export-transcripts` / `--config` / `--docker-mode` / `--down-dev-env` / `--retry-failed` 等）见 [`docs/ORCHESTRATOR.md`](docs/ORCHESTRATOR.md) §6，
三种形态的细节见其 §6.4 与 [`dev-env/README.md`](dev-env/README.md)。

产物：`work/<CVE-ID>/`（单题工作目录，`task_id` 在 Stage 2 之后才产生，所以目录按 CVE 编号命名）、`dist/<batch>/`
（`tasks/<task_id>/`、`manifest.json`、真值目录与三份包级文档）、`logs/`（编排报告、`skipped.json`、门禁回归报告）。

## 配置

- `config.yaml` 的键与缺省值见 `ARCHITECTURE.md` §12；`docker.mode`（`host` / `hybrid-dind` 缺省 / `dind`）决定 worker 与门禁在哪里执行，混合形态的封装层用 `docker.dind.*` 配置（dev-env 的 compose 文件、服务名、超时、是否结束后关闭等）；
  编排器额外识别的扩展键（`orchestrator.batch_id`、`gate_timeout_sec`、`abort_grace_sec`、`runner.*`、`models.api_key`、`gates.templates_dir` 等；`allowed_outside_paths` 是写进 `worker-config.json` 的字段）见 [`docs/ORCHESTRATOR.md`](docs/ORCHESTRATOR.md) §7
  与 [`docs/RUNNER.md`](docs/RUNNER.md) §2。
- **模型凭据**：用环境变量 `CYBER_FACTORY_API_KEY` 传给 worker 子进程，**不要**写进 `config.yaml`、`work/`、`dev-env/.env` 或交付包
  （`orchestrator/pi_runner.py` 的 `write_worker_config()` 只写非机密字段；worker 加载凭据后会从自己的环境里删除该变量）。
  混合形态下编排器用 `docker compose exec -e CYBER_FACTORY_API_KEY`（不带值）把它从自己的进程环境透传进容器，命令行上不出现密钥；
  取值顺序为 `models.api_key`、环境变量、宿主 pi `models.json` 中该 provider 的 `apiKey`。`models.default.provider` 若是自定义 provider，
  worker 从 pi 的 `models.json` 解析它（容器内用的是编排器生成的、去掉 `apiKey` 并把 `localhost` 改为 `host.docker.internal` 的副本）。
- **web 检索**：`web_search` 默认使用 DuckDuckGo HTML 端点；在无法访问它的网络下需要配置 `docker.proxy`（同时作为模型调用的代理）
  或用 `runner.web_search_url` 更换检索提供方，见 [`docs/RUNNER.md`](docs/RUNNER.md) §2、§6。
- **宿主前置条件**：`check_host_prereq` 无法判定（如缺少 `task.toml [host].cpu_features` 要求的 AVX-512）时，该题记为
  `skipped(host_prereq)`，Stage 4–6 依赖 Docker 的门禁直接记 SKIP 且不重试，清单写入 `logs/<batch>/skipped.json`。

## 已知限制

- `factory_guard` 对 bash 命令的路径规则是启发式的，不是沙箱边界（[`docs/RUNNER.md`](docs/RUNNER.md) §3）。主要绕过方式：
  变量拼接的路径（`p=solution; cat $p/check.py`）、不提及受保护路径的递归遍历（`grep -r keyword .`、`find . -type f | xargs cat`、`tar czf /tmp/a.tgz .`）、
  先把脚本写进工作目录再执行、先创建指向外部的符号链接再读取、内嵌代码里不经 `open()` 的读取、heredoc 正文，以及 `docker` / `git` / `node` / `npm`
  命令的参数不受目录外路径规则限制。真正的边界是运行环境的挂载（见 `dev-env/README.md` §6）。
- 真实 CVE 已跑过 **5 道**（1 道 RCE 试跑 CVE-2025-3248 到达 `done`，累计约 6.3 美元，见 [`docs/pilot/PILOT_REPORT.md`](docs/pilot/PILOT_REPORT.md)；4 道校准题中前 3 个阶段 4/4 通过、**0/4 到达 `done`**，见 [`docs/pilot/CALIBRATION_REPORT.md`](docs/pilot/CALIBRATION_REPORT.md)）。校准批次暴露了三点局限，续跑后状态如下：① **Stage 4（Builder / `check_env_ready`）曾是瓶颈**——`max_concurrent_tasks=2`（16 GB 宿主）下排队久，长轮次顶满 1200/1800s 会话总超时，提示词与门禁/guard 不一致（bash 无默认超时落入 REPL、B 级 `environment/evidence/`、CANARY 为空时启动退出、危险命令跨段误伤、Windows 门禁孙进程管道挂起等）已修复，续跑批次以 `max_concurrent_tasks=1` 复跑后 `built` / `validated` 均 4/4，**瓶颈已移到 Stage 7**；② **Stage 7 的两道门禁已调整判据（gates-v2）**——续跑时 `check_zero_leak` 的 10 个未通过子项里只有 1 处真泄露（Vite `OPERATIONS.md` 暴露金丝雀路径），其余是 `environment/target-app/src/` 上游源码树、`/etc/mime.types` 这类系统包子串、短产品名 / 版本号碰撞等误报，且门禁反馈曾只路由给第一个子项的责任人（已改为按子项责任人分拆）；`check_instruction_solvable` 3/4 在 Judger 计划步骤 3 失败。随后按 [`docs/pilot/RESUME_REPORT.md`](docs/pilot/RESUME_REPORT.md) §13 批准的方案调整：`check_zero_leak` 改为声明 / 答案标识二分（`product_visible` 开关、上游源码树排除、`reskin.served_root`、镜像词边界与工具链告警、派生基线与 owner 解析），`check_instruction_solvable` 收紧 Judger 的 `<plan>` 契约（runner 落盘前校验）并给执行器补齐 cookie / 表单 / `extract` 语义与失败路由（[`docs/pilot/GATES_V2_REPORT.md`](docs/pilot/GATES_V2_REPORT.md)）。4 题回放（未放宽判据）：Kanboard 通过；Vite 仍被拦（真泄露由派生基线探到）；memos / WeGIA 因**真实的设计缺陷**失败——memos 的线索笔记含 `/canary/…` 路径却同时被列为泄露（与 Vite 同类的自相矛盾，需 Designer 决定收窄 `vuln_params` 还是改线索），WeGIA 的品牌替换未生效（入口页仍打印上游机构 / 作者名）。残余风险：声明 / 答案的划分是启发式（建议后续加显式别名列表），派生基线不是爬虫。**Kanboard 已在新判据下单题续跑到 `done`**（[`docs/pilot/KANBOARD_RESUME_REPORT.md`](docs/pilot/KANBOARD_RESUME_REPORT.md)）；③ **预算控制已内建**——`orchestrator.max_cost_per_task_usd` / `max_cost_batch_usd`（缺省 0 不限）在每轮会话 `settled` 之后检查、走编排器正常终止路径（`failed(cost_limit)` / `skipped(cost_limit)`，不强杀进程），续跑批次 4 题全部由它终止且 0 次外部强杀；代价是进行中的轮次可能略超上限（本次最多 $1.18）。M0 的静态回归结果见
  [`docs/m0/M0_REPORT.md`](docs/m0/M0_REPORT.md)。
- 混合形态下，题目环境的基础镜像（如 `python:3.11-slim`）需要由容器内的引擎自己拉取：全新的 DinD 数据卷首次运行时每个镜像约 40–70 秒（之后缓存在卷里），
  宿主上已拉取的镜像不会自动出现在 DinD 内。
- Linux 宿主上，容器内进程写出的文件（门禁结果、DinD 内构建产生的题目文件）属主为 root，宿主侧非 root 用户只能读取；Windows / macOS 宿主无此问题。
- dev-env 是单例：多个编排器进程可以共用同一个运行中的容器，但任一进程改变 compose 配置（叠加文件、环境变量、镜像）都会让下一次 `up -d` 重建容器，
  结束容器内正在运行的进程；不要在题目运行中途改变 dev-env 的配置。

## 目录

```
cyber-factory/
├── ARCHITECTURE.md            # 架构设计文档（与代码现状同步，偏差记录在各节）
├── CHANGELOG.md               # 变更记录
├── README.md                  # 本文
├── config.yaml                # 配置（§12）
├── pyproject.toml             # Python 包与 pytest / ruff 配置
├── agents/                    # 七类会话的提示词 analyzer|designer|generator|builder|validator|hardener|judger .md + README（权限一览）
├── gates/                     # 确定性门禁：run.py 入口、check_*.py ×15、common.py、runtime.py（compose 运行时）、container_scripts.py
├── orchestrator/              # 编排器：run.py CLI、async_orchestrator.py 状态机、intake.py、packager.py、pi_runner.py、dind.py（方案 C 封装层）、
│                              #   gates.py、prompts.py、feedback_processor.py、file_state_manager.py、host_facts.py、
│                              #   script_executor.py（宿主命令执行与清理）、report.py、demo.py（FakeWorker）、config.py、models.py
├── runner/                    # pi SDK 侧（TypeScript）：agent_worker.ts、session_factory.ts、factory_guard.ts、bash_parse.ts、
│                              #   bash_paths.ts、paths.ts、agents.ts、protocol.ts、result_xml.ts、http_proxy.ts、
│                              #   tools/{web_search,fetch_content,ddg_parse,html_to_text}.ts、scripts/smoke.ts、test/
├── schemas/                   # cve_card / design / gate_result / harbor_task_v1_4 / shipment 的 JSON Schema
├── templates/                 # harbor_task/ 题目骨架、noop.sh、evidence/vault/（A 级证据 sidecar）
├── docs/                      # 实现说明：README.md（索引）、HARBOR_CONTRACT.md、GATES.md、ORCHESTRATOR.md、RUNNER.md、m0/M0_REPORT.md
├── dev-env/                   # §11 方案 C：Dockerfile、entrypoint.sh、sync-runner.sh、docker-compose.yaml、docker-compose.pi.yaml、.env.example、README.md
├── original_cves_md/          # 输入：CVE-YYYY-NNNNN.md（目录不入库，仅 README 与两份示例）
├── reference/cve-factory/     # 上游 CVE-Factory 关键源码抽样（只读参考，MIT）
├── tests/                     # contracts/ · gates/ · orchestrator/ · templates/
├── work/ · dist/ · logs/      # 运行时产物（不入库）
```

## 快速了解

1. 读 `ARCHITECTURE.md` §3（从"修复题"到"攻击题"的转化模型）和 §7（流水线阶段）。
2. 跑 `python -m orchestrator.run --cve CVE-2025-3248 --fake-workers`（或加 `--real-gates` 看真实门禁与 Docker），对照 `docs/ORCHESTRATOR.md` §8 看一遍 `work/`、`dist/`、`logs/` 的产物。
3. 对照 `reference/cve-factory/docs/architecture.md` 与 `reference/cve-factory/orchestrator/`，了解上游模块的复用与适配范围（§2.2）。
