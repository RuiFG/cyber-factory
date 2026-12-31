# docs/ · 文档索引

各模块的实现说明。设计规格在仓库根的 [`ARCHITECTURE.md`](../ARCHITECTURE.md)（与代码现状同步，偏差汇总在附录 C），
运行方式在 [`README.md`](../README.md)，变更记录在 [`CHANGELOG.md`](../CHANGELOG.md)。

| 文档 | 用途 |
|---|---|
| [`HARBOR_CONTRACT.md`](HARBOR_CONTRACT.md) | Harbor Task Format v1.4 输出契约的逐字段说明：`task.toml`（含 `[metadata]` / `[rl_contract]` / `[host]`）、`instruction.md`、`environment/`（compose 的 profile 语义与 `.env`）、`solution/`、`tests/`、包级文件；对照现有 48 题给出 Cyber-Factory 的新增项与 M0 基线符合度 |
| [`GATES.md`](GATES.md) | 15 个确定性门禁的用法与判定标准：`python -m gates.run` 的参数与聚合退出码、结果 JSON 的扩展字段（含 `exec_location`）、每个门禁的检查项 / Docker 依赖 / 适用模式、`CANARY_COMPAT` 表、Docker 约定（compose 控制的唯一归属、项目名 `docker_project_name`、profile、构建参数、容器内执行、reward）、泄露 token 来源与配置键、混合形态下门禁在容器内执行的接口 |
| [`m0/M0_REPORT.md`](m0/M0_REPORT.md) | M0 静态回归报告：对现有两批共 48 题运行 `--static` 门禁的结果（按门禁 / 检查项的通过、失败、无法判定、不适用题数与原因），对照附录 B 复现六类交付缺陷，并给出本机的宿主前置条件结论 |
| [`pilot/PILOT_REPORT.md`](pilot/PILOT_REPORT.md) | 真实 CVE 端到端试跑报告（CVE-2025-3248，Langflow）：各阶段与各门禁的结果、用时与费用，各 agent 产出的质量评价，交付包内容与泄露分析，试跑中发现并修复的流水线缺陷，以及未修复的问题与改进建议 |
| [`pilot/FIXES_REPORT.md`](pilot/FIXES_REPORT.md) | 试跑后 7 项流水线缺陷修复的详细记录：现象、根因、修改文件与验证方式 |
| [`pilot/CALIBRATION_REPORT.md`](pilot/CALIBRATION_REPORT.md) | 4 道 Web 类 CVE 校准批次报告：各阶段通过率（前 3 阶段 4/4、0/4 到 `done`）、新题面泄露与指纹门禁表现、模型卡死判断的证据核对与外部强杀机制、成本分析、改进建议，附无进展超时实现与验证结果 |
| [`pilot/CALIBRATION_BATCH_PLAN.md`](pilot/CALIBRATION_BATCH_PLAN.md) | 校准批次选型与核实计划：4 个主选 CVE（SQLi / 越权 / 遍历 / SSRF）及备选的 NVD / advisory / 修复提交核实、本机构建与触发实测、风险与运行建议 |
| [`pilot/RESUME_REPORT.md`](pilot/RESUME_REPORT.md) | 校准批次 4 题的续跑报告（`--resume --retry-failed`）：三项前置修复（续跑 `failed` 题、内建费用上限、排队 / 阶段用时分开）与测试结果；续跑 4/4 到达 `validated`、0/4 到 `done`（阻断在 `check_zero_leak`）的逐题门禁 / 用时 / 费用；死连接恢复、`check_evidence_live`、memos 注册管理员绕过、指纹门禁 4 个专项回答；成本分析与改进建议；续跑后的三项流水线修复（门禁反馈按子项责任人分拆 / `--dry-run --resume` 只预览 / guard 不把 grep 模式串当路径）；`check_zero_leak` 新判据提案与 4 题回放、`check_instruction_solvable` 候选修法（仅分析） |
| [`pilot/GATES_V2_REPORT.md`](pilot/GATES_V2_REPORT.md) | 门禁判据调整（gates-v2）：`check_zero_leak` 新判据（声明 / 答案标识二分、`product_visible` 开关、上游源码树排除、`served_root`、镜像词边界与工具链告警、派生基线与 owner 解析）与 `check_instruction_solvable` 修法 A（Judger `<plan>` 契约与落盘校验）/ B（执行器 cookie / 表单 / `extract` 语义与失败路由）的逐条对照测试、4 道真实题目的回放（Kanboard 通过、Vite 仍被拦、memos / WeGIA 的真实缺陷分析）、端到端与全量验证、残余风险 |
| [`pilot/KANBOARD_RESUME_REPORT.md`](pilot/KANBOARD_RESUME_REPORT.md) | Kanboard 单题续跑报告（校准批次第 1 道到达 `done`）：宿主端口落在动态端口范围导致 `compose up 失败`、`--retry-failed` 保留 `feedback_depth` 的缺陷与修复、Designer 修订题面后可解性通过、交付包与包级静态门禁结果、尚未处理的问题（`HOST_PORT` 选取指引、`unknown` 的路由、可解性失败的缺省去向） |
| [`ORCHESTRATOR.md`](ORCHESTRATOR.md) | 编排器说明：模块一览（含 `dind.py` 封装层）、状态机（含 `skipped` 终止态与续跑）、并发 / 限流 / 超时 / 重试、反馈路由、与其他工作包的接口（compose 项目名、脱敏设计、manifest）、CLI 与断点续跑、`docker.mode` 三种形态与混合调度（§6.4）、报告与成本、配置扩展键（含 `docker.dind.*`）、`--fake-workers` / `--real-gates` 本地演示、交付包结构、测试 |
| [`RUNNER.md`](RUNNER.md) | pi SDK 侧说明：worker 的 JSON-lines 协议与退出码、`config.json` 字段与凭据解析顺序、`factory_guard` 的规则表与 bash 路径规则的工作方式及已知局限、用假会话跑测试、真实模型冒烟、集成注意事项（含混合形态下 worker 在容器内运行的差异） |

相关的仓库内说明：[`agents/README.md`](../agents/README.md)（七类会话的提示词与权限一览）、
[`templates/harbor_task/README.md`](../templates/harbor_task/README.md)（题目骨架占位符的填写方）、
[`original_cves_md/README.md`](../original_cves_md/README.md)（输入格式）、[`dev-env/README.md`](../dev-env/README.md)（DinD 运行环境）。
