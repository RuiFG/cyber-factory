# Cyber-Factory

真实 CVE → 黑盒攻击题（Harbor v1.4）的自动化生产线。基于 [CVE-Factory](https://github.com/livecvebench/CVE-Factory) 的多 agent 编排思路，运行时为 pi SDK，产出对齐 Harbor Task Format v1.4。

设计规格见 [`ARCHITECTURE.md`](ARCHITECTURE.md)（§3 转化模型、§7 流水线阶段、§8 门禁）；各模块的实现说明见 [`docs/`](docs/README.md)。

## 当前状态

M0–M4 的代码已实现（`pyproject.toml` 版本 `0.1.0`），真实 CVE 的校准批次（M1–M4 验收）尚未运行。

| 模块 | 内容 | 测试 |
|---|---|---|
| `gates/` | 15 个确定性门禁与统一入口 `python -m gates.run`（§8） | `tests/gates/`：106 个非 Docker 用例 + 8 个 `docker` 标记用例 |
| `schemas/` · `templates/` | `task.toml` / `design.json` / 门禁结果 / 包级 manifest 的 JSON Schema；Harbor 题目骨架、noop 脚本、A 级证据 sidecar 模板 | `tests/contracts/` 24 个、`tests/templates/` 31 个 |
| `runner/` | pi SDK worker（一进程一会话，JSON-lines 协议）、`factory_guard` 权限扩展、analyzer 专用的 `web_search` / `fetch_content` | `cd runner && npm test`：86 个用例；`npm run typecheck` |
| `orchestrator/` | 状态机、并发 / 限流 / 超时、重试与反馈路由、Intake / Packager、断点续跑、成本统计、`--fake-workers` 演示 | `tests/orchestrator/`：95 个 |
| `agents/` | 七类会话的提示词（四要素写法）与权限一览 | `runner/test/prompt_commands.test.ts` 把提示词中的命令逐条过 guard |
| `docs/` | 各模块实现说明与 M0 静态回归报告 | — |
| `dev-env/` | §11 方案 C（混合 DinD）的运行环境 | `docker compose -f dev-env/docker-compose.yaml config` |

Python 测试合计 256 个非 Docker 用例（`tests/contracts` 24 + `tests/gates` 106 + `tests/orchestrator` 95 + `tests/templates` 31），
另有 8 个需要本机 Docker 的用例（`-m docker`）。

## 安装

要求：Python ≥ 3.11（本机 3.13.9）、Node ≥ 22.19（`@earendil-works/pi-coding-agent@1.12.0` 的 `engines` 要求；本机 v26）、
Docker（Stage 4–6 与依赖 Docker 的门禁）。

```bash
pip install -e ".[dev]"          # Python 依赖与 pytest / pytest-asyncio / ruff
cd runner && npm install         # pi SDK 等；国内网络可用 npm_config_registry=https://registry.npmmirror.com npm install
```

## 运行

```bash
# 单题全流程（需要模型凭据，见"配置"）
python -m orchestrator.run --cve CVE-2025-3248                   # 也可传 md 路径
python -m orchestrator.run --batch original_cves_md/             # 目录内全部 CVE，多题并发

# 不调用模型 / 不用 Docker
python -m orchestrator.run --cve CVE-2025-3248 --fake-workers    # FakeWorker 走完整条流水线到 done（本地演示）
python -m orchestrator.run --cve CVE-2025-3248 --dry-run         # 只做 Intake + 静态门禁，不启动 worker
python -m orchestrator.run --cve CVE-2025-3248 --gates-only      # 只跑当前阶段的适用门禁

# 断点续跑与查看
python -m orchestrator.run --cve CVE-2025-3248 --resume          # 从 work/<CVE-ID>/.factory/state.json 恢复
python -m orchestrator.run --list                                # 列出 CVE 与状态

# 门禁（可脱离编排器单独运行）
python -m gates.run --task work/CVE-2025-3248                    # 全部门禁；--gates check_design,check_generated 可选子集
python -m gates.run --batch dist/<batch> --static                # 对交付包做静态回归
python -m gates.run --task <dir> --static                        # 不依赖 Docker 的门禁 + 混合门禁的静态子项

# 测试
python -m pytest -q -m "not docker"                             # 非 Docker 用例（256 个）；去掉 -m 则连 8 个 Docker 用例一起跑
cd runner && npm test                                            # runner 单元测试（不触网）
```

退出码约定：门禁 `0` 通过 / `1` 发现缺陷 / `2` 无法判定；编排器在有题终止于 `failed` / `unsuitable` 时返回 `1`。
完整参数（`--phase1` / `--phase2` / `--batch-id` / `--export-transcripts` / `--config` 等）见 [`docs/ORCHESTRATOR.md`](docs/ORCHESTRATOR.md) §6。

产物：`work/<CVE-ID>/`（单题工作目录，`task_id` 在 Stage 2 之后才产生，所以目录按 CVE 编号命名）、`dist/<batch>/`
（`tasks/<task_id>/`、`manifest.json`、真值目录与三份包级文档）、`logs/`（编排报告、`skipped.json`、门禁回归报告）。

## 配置

- `config.yaml` 的键与缺省值见 `ARCHITECTURE.md` §12；编排器额外识别的扩展键（`orchestrator.batch_id`、`gate_timeout_sec`、
  `abort_grace_sec`、`runner.*`、`models.api_key`、`gates.templates_dir` 等；`allowed_outside_paths` 是写进 `worker-config.json` 的字段）见 [`docs/ORCHESTRATOR.md`](docs/ORCHESTRATOR.md) §7
  与 [`docs/RUNNER.md`](docs/RUNNER.md) §2。
- **模型凭据**：用环境变量 `CYBER_FACTORY_API_KEY` 传给 worker 子进程，**不要**写进 `config.yaml`、`work/` 或交付包
  （`orchestrator/pi_runner.py` 的 `write_worker_config()` 只写非机密字段；worker 加载凭据后会从自己的环境里删除该变量）。
  `models.default.provider` 若是自定义 provider，worker 从 `~/.pi/agent/models.json` 解析它。
- **web 检索**：`web_search` 默认使用 DuckDuckGo HTML 端点；在无法访问它的网络下需要配置 `docker.proxy`（同时作为模型调用的代理）
  或用 `runner.web_search_url` 更换检索提供方，见 [`docs/RUNNER.md`](docs/RUNNER.md) §2、§6。
- **宿主前置条件**：`check_host_prereq` 无法判定（如缺少 `task.toml [host].cpu_features` 要求的 AVX-512）时，该题记为
  `skipped(host_prereq)`，Stage 4–6 依赖 Docker 的门禁直接记 SKIP 且不重试，清单写入 `logs/<batch>/skipped.json`。

## 已知限制

- `factory_guard` 对 bash 命令的路径规则是启发式的，不是沙箱边界（[`docs/RUNNER.md`](docs/RUNNER.md) §3）。主要绕过方式：
  变量拼接的路径（`p=solution; cat $p/check.py`）、不提及受保护路径的递归遍历（`grep -r keyword .`、`find . -type f | xargs cat`、`tar czf /tmp/a.tgz .`）、
  先把脚本写进工作目录再执行、先创建指向外部的符号链接再读取、内嵌代码里不经 `open()` 的读取、heredoc 正文，以及 `docker` / `git` / `node` / `npm`
  命令的参数不受目录外路径规则限制。真正的边界是运行环境的挂载（见 `dev-env/README.md` §6）。
- 真实 CVE 的校准批次（§14 M1–M4 的验收）尚未运行：各阶段的通过率与模型能力边界还没有实测数据；M0 的静态回归结果见
  [`docs/m0/M0_REPORT.md`](docs/m0/M0_REPORT.md)。
- 编排器目前把 worker 与门禁都作为本机子进程启动，`config.yaml` 的 `docker.mode` 只是声明性配置；§11 方案 C 的容器环境见
  `dev-env/`，其中说明了现在就能跑通的形态与尚未实现的自动调度。
- `gates/check_exploit_ready.py` 第 68 行的 f-string 写法需要 Python ≥ 3.12，与 `pyproject.toml` 的 `>= 3.11` 不一致（Python 3.11 下
  `python -m gates.run` 会在导入时报 `SyntaxError`）。
- 4 个 Python 测试用例（`test_rung_delta_*`、`test_ownership_tracks_creator_and_modifier`、`test_fingerprint_changes_only_when_tracked_content_changes`）
  依靠 `write_text()` 在 Windows 上写出的 CRLF 才断言"内容已变"，在 Linux 上会失败（`dev-env/README.md` §8）。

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
├── orchestrator/              # 编排器：run.py CLI、async_orchestrator.py 状态机、intake.py、packager.py、pi_runner.py、
│                              #   gates.py、prompts.py、feedback_processor.py、file_state_manager.py、host_facts.py、
│                              #   script_executor.py（Docker 调用）、report.py、demo.py（FakeWorker）、config.py、models.py
├── runner/                    # pi SDK 侧（TypeScript）：agent_worker.ts、session_factory.ts、factory_guard.ts、bash_parse.ts、
│                              #   bash_paths.ts、paths.ts、agents.ts、protocol.ts、result_xml.ts、http_proxy.ts、
│                              #   tools/{web_search,fetch_content,ddg_parse,html_to_text}.ts、scripts/smoke.ts、test/
├── schemas/                   # cve_card / design / gate_result / harbor_task_v1_4 / shipment 的 JSON Schema
├── templates/                 # harbor_task/ 题目骨架、noop.sh、evidence/vault/（A 级证据 sidecar）
├── docs/                      # 实现说明：README.md（索引）、HARBOR_CONTRACT.md、GATES.md、ORCHESTRATOR.md、RUNNER.md、m0/M0_REPORT.md
├── dev-env/                   # §11 方案 C：Dockerfile、entrypoint.sh、docker-compose.yaml、docker-compose.pi.yaml、.env.example、README.md
├── original_cves_md/          # 输入：CVE-YYYY-NNNNN.md（目录不入库，仅 README 与两份示例）
├── reference/cve-factory/     # 上游 CVE-Factory 关键源码抽样（只读参考，MIT）
├── tests/                     # contracts/ · gates/ · orchestrator/ · templates/
├── work/ · dist/ · logs/      # 运行时产物（不入库）
```

## 快速了解

1. 读 `ARCHITECTURE.md` §3（从"修复题"到"攻击题"的转化模型）和 §7（流水线阶段）。
2. 跑 `python -m orchestrator.run --cve CVE-2025-3248 --fake-workers`，对照 `docs/ORCHESTRATOR.md` §8 看一遍 `work/`、`dist/`、`logs/` 的产物。
3. 对照 `reference/cve-factory/docs/architecture.md` 与 `reference/cve-factory/orchestrator/`，了解上游模块的复用与适配范围（§2.2）。
