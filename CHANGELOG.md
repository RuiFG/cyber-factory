# 变更记录

本文件记录 Cyber-Factory 的所有值得注意的变更，格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [0.1.0] - 2026-12-29

首个可运行版本：M0–M4 的代码全部实现（`main@1d49936`），`FakeWorker` 可不调用模型、不依赖 Docker 地走完整条流水线到 `done`；
真实 CVE 的校准批次（M1–M4 验收）尚未运行。

### Added

- **架构与参考**：`ARCHITECTURE.md`（设计规格，已同步到代码现状并在附录 C 记录实现偏差）；`reference/cve-factory/` 上游
  CVE-Factory（MIT）只读源码抽样；`config.yaml`、`pyproject.toml`。
- **contracts 工作包**：`schemas/harbor_task_v1_4.schema.json`（`task.toml`，含 `x-cyber-factory.required_paths` / `task_id_pattern`）、
  `schemas/shipment.schema.json`（`harbor-shipment-v1.4` manifest）、`schemas/cve_card.schema.json`、`schemas/design.schema.json`、
  `schemas/gate_result.schema.json`；`templates/harbor_task/` 题目骨架（`task.toml`、`instruction.md`、`environment/` 含 `.env` 与
  `docker-compose.yaml`（`target-app` / `target-app-fixed` / `edge` / `vault`）、`solution/`、`tests/` 含 `legit_paths.json`）、
  `templates/noop.sh`、`templates/evidence/vault/`（A 级证据 sidecar）；`docs/HARBOR_CONTRACT.md` 逐字段说明。
- **gates 工作包**：15 个确定性门禁 `gates/check_*.py` 与统一入口 `gates/run.py`（`--task` / `--batch` / `--gates` / `--static` / `--dynamic`），
  退出码 `0` 通过 / `1` 缺陷 / `2` 无法判定，结果 JSON 写 `<dir>/.factory/gates/<gate>.<ts>.json`；动态门禁共用的 Docker 运行时
  `gates/runtime.py`（独立 compose project、oracle / noop 原语、`down -v`）与容器内辅助脚本 `gates/container_scripts.py`；
  `docs/GATES.md`；M0 对现有 48 题的静态回归报告 `docs/m0/M0_REPORT.md`。
- **runner 工作包**：pi SDK worker `runner/agent_worker.ts`（一进程一会话，JSON-lines 协议）、`runner/session_factory.ts`
  （按 `@earendil-works/pi-coding-agent` 1.12.0 的 API 构造会话）、`runner/factory_guard.ts`（工具白名单、危险命令、宿主包管理器、
  Docker 作用域、文件工具与 bash 两套路径规则）、analyzer 专用的 `web_search` / `fetch_content` 工具；七类会话的提示词
  `agents/*.md` 与权限一览 `agents/README.md`；`docs/RUNNER.md`。
- **orchestrator 工作包**：`orchestrator/async_orchestrator.py` 状态机（`intake → … → done`，终止态 `unsuitable` / `failed` / `skipped`）、
  并发 / 限流 / 超时 / 重试 / 反馈路由；`intake.py`（Stage 0，复制 `templates/` 与 `schemas/` 到 `.factory/`）、`packager.py`
  （rung 变体、manifest、真值目录、包级文档、残留清理）、`pi_runner.py`（`PiWorker` / `FakeWorker`）、`gates.py`、`script_executor.py`
  （compose 控制）、`report.py`（报告、`--list`、`--export-transcripts`）、`demo.py`（`--fake-workers`）、`run.py` CLI；
  `docs/ORCHESTRATOR.md`。
- **规模化（M4）**：`--batch` 多题并发、`--resume` 断点续跑（按文件指纹复用门禁结果）、成本统计、`skipped.json` 跳过清单。
- **运行环境**：`dev-env/`（§11 方案 C）——`Dockerfile`（`node:22-trixie` + Docker 28 引擎 + pi SDK 1.12.0 + Python 依赖）、
  `entrypoint.sh`、`docker-compose.yaml`（`factory-dind` 特权容器，仓库只读挂载、凭据只经环境变量）、`docker-compose.pi.yaml`
  （可选挂载 `models.json`）、`.env.example`、`README.md`。
- **文档索引** `docs/README.md`；`original_cves_md/README.md` 输入格式说明与两份示例 CVE。

### Changed

- 模型凭据不再写入工作目录：`worker-config.json` 只含非机密字段，凭据经子进程环境变量 `CYBER_FACTORY_API_KEY` 传递
  （`models.api_key` 或同名环境变量）。
- builder / validator / hardener 的每一轮 prompt 以 compose 项目名 `<docker.compose_project_prefix><task_id>` 开头；
  `factory_guard` 的 Docker 作用域规则只要求项目名包含 `task_id`。
- 提示词中的模板引用改为题内副本 `.factory/templates/…`（Intake 阶段复制）；容器内路径一律经 `docker compose -p <project> exec`。
- `orchestrator/script_executor.py` 的 compose profile 规则对齐 gates 侧约定（`vuln` / `fixed` 互斥，`vault` 仅 A 级，`edge` 仅 `target_host=edge`）。
- 打包 / 复核失败统一记为 `failed(packaged, reason)`；宿主前置条件不足（`check_host_prereq` 无法判定）时按 `skipped(host_prereq)`
  处理，Stage 4–6 依赖 Docker 的门禁记 SKIP 且不重试。

### Fixed

- 合并后修正测试收集冲突与 `--dry-run` 用例期望。
- `check_package_ready` 兼容编排器以 `--task <batch>` 调用。

### 已知问题

- 真实 CVE 的校准批次尚未运行，各阶段通过率没有实测数据。
- `factory_guard` 的 bash 路径规则是启发式的，不是沙箱边界（`docs/RUNNER.md` §3）。
- 编排器仍以本机子进程方式启动 worker 与门禁，`docker.mode` 未被代码读取；方案 C 的自动调度尚未实现（`dev-env/README.md` §2）。
- `gates/check_exploit_ready.py` 第 68 行的 f-string 需要 Python ≥ 3.12，与 `pyproject.toml` 的 `>= 3.11` 不一致。
- 4 个测试用例依靠 Windows 的 CRLF 换行翻译才能通过，在 Linux 上失败（`dev-env/README.md` §8）。
- `design/design.sanitized.json` 被 guard 放行且 builder 提示词要求读取它，但目前没有脚本或提示词负责生成。
