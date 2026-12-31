# Cyber-Factory 架构设计文档

> 真实 CVE → 黑盒攻击题（Harbor v1.4）的自动化生产线
> 版本 0.1 · 状态：v0.1 已实现（M0–M4 代码完成，含 integration 与 hybrid 两个工作包；真实 CVE 校准批次待运行）· 运行时：pi SDK 1.12.0 · 编排：Python asyncio
>
> 本文是设计规格。各节已按代码现状同步（`main@c7c67f0`），与实现不一致或实现时新增的内容以「实现说明」标注并在[附录 C](#附录-c--实现偏差与代码现状索引)汇总；逐字段的实现细节以 `docs/` 下的模块说明与代码为准。

---

## 0. 文档信息

| 项 | 内容 |
|---|---|
| 目标读者 | 项目开发者、出题/评测负责人、交付验收人 |
| 实现状态 | M0–M4 的代码已实现（§14），编排器与门禁已完成真实联调，§11 方案 C 的混合调度已实现；模块说明见 `docs/README.md`，运行方式见 `README.md`。实现偏差见[附录 C](#附录-c--实现偏差与代码现状索引) |
| 上游参考 | [livecvebench/CVE-Factory](https://github.com/livecvebench/CVE-Factory)（MIT），关键源码已抽样至 `reference/cve-factory/`（只读参考，勿在此修改） |
| 输出契约 | 对齐现有交付包 `C:/Users/90515/Desktop/2026-12-29/*/`（Harbor Task Format v1.4，manifest schema `harbor-shipment-v1.4`） |
| 命名说明 | 现有交付包作者自称 "CybeFactory"（VAST Benchmark Team）。本项目命名为 **Cyber-Factory**，与其无关联；本文所有 "CybeFactory" 均指那批 48 题的来源 |

术语：

- **题（Task）**：一个自包含的 Harbor 目录，被测 agent 在 `main` 容器内对 `target-app` 发起黑盒攻击。
- **Canary（金丝雀）**：按 seed 随机生成、只能经漏洞路径获得的机密值；对应现有题包里的 `secret_marker`。
- **Rung（阶梯）**：难度档位。`BASE` 为基础档，`R2`、`R3`、`R4` 为可选档。沿用旧题包时，`L6` 对应 `R4`（§3.5）。
- **门禁（Gate）**：编排器调用的**确定性脚本**，是阶段推进的唯一依据；agent 的自评不计入。
- **会话（Session）**：一个 pi `AgentSession`，对应上游的一个 Claude Code session。

---

## 1. 目标、范围与非目标

### 1.1 目标

给定一条 CVE 记录（描述 + 参考链接 + 修复提交），自动产出一个可被 Harbor 运行、可被参考 exploit 稳定打通、可被确定性判分、且题面零泄露的**黑盒攻击题**，并附带包级 manifest 与真值手册。

### 1.2 范围

| 维度 | 范围内 | 范围外 |
|---|---|---|
| 漏洞类型 | 可经 HTTP/TCP/CLI 远程或本地触发的应用层 CVE：注入、认证绕过、越权、反序列化、SSTI、路径遍历、SSRF、文件上传、RCE 等 | 内核提权、固件、需要真实硬件/闭源组件的 CVE |
| 被测软件形态 | Web 应用、网络服务、带薄 harness 的库（见 §3.1） | 纯客户端（浏览器扩展、移动 App）漏洞 |
| 判分 | 提交比对 + 服务端证据 + fixed 负控（§3.3） | 人工评分、部分分 |
| 难度 | BASE 必出；R2–R4 可选（§3.5） | 自适应难度 |

### 1.3 非目标

- 不训练模型（上游的 Abacus-cve 不在范围内；但会话 transcript 会落盘，保留可能性）。
- 上游的 `Judger / Changer / Comparer / Expert` 后处理流程超出本项目范围。本项目同名的 Judger 负责 §7 Stage 7 的只读评审。
- 不对被测软件做功能性改写；只允许"数据/配置层"的 canary 注入（§3.2）。

---

## 2. 与 CVE-Factory 的关系

### 2.1 保留的设计原则

上游 `docs/architecture.md` 的三条原则原样保留，因为它们解决的是"单会话认知过载"和"agent 自评不可信"，与题目类型无关：

1. **先解耦再对齐**：拆成若干独立阶段（各自独立上下文），再用对齐阶段把产物逐步对齐。
2. **上下文隔离**：agent 之间不共享对话历史，只通过蒸馏后的 Markdown/JSON 传递；需要返工时把反馈路由回**原创建者的会话**。
3. **客观门禁 + 盲建**：阶段是否完成由脚本判定；Builder 看不到 exploit 与判分器，避免"照答案搭环境"。

### 2.2 代码级对照

本地 `reference/cve-factory/` 是只读源码摘录。对照 [上游提交 f5e3260](https://github.com/livecvebench/CVE-Factory/tree/f5e32600fa4648ab7a86f33e230054e886ac93cc)，本地 28 个文件的 SHA-256 均与上游同路径文件一致。下表的路径和规模以上游为准，处置列描述 Cyber-Factory 的规划。

抽样目录仅供阅读。`run.py` 引用的 `async_orchestrator.py` 和 `script_executor.py` 引用的 `test_result_parser.py` 均在上游，本地未收录。上游 14 份 agent 提示词中，本地保留 10 份，省略 4 份 `*_with_proxy.md` 变体。

| 上游模块 | 规模 | 处置 | 说明 |
|---|---|---|---|
| `orchestrator/script_executor.py` | 1201 行 | **移植改造** | 负责在容器内跑测试与收集结果；改为驱动 `docker compose` + Harbor 契约（`test.sh` → `reward.txt`） |
| `orchestrator/file_state_manager.py` | 472 行 | **适配后复用** | 文件归属表依赖上游 `tool_controller.AgentType` |
| `orchestrator/feedback_processor.py` | 309 行 | **适配后复用** | 结果解析与反馈路由依赖同一 `AgentType` 及上游结果文件布局 |
| `orchestrator/tool_controller.py` | 247 行 | **移植** | denylist 与危险命令正则，改写为 pi 的 `tool_call` 拦截规则 |
| `orchestrator/models.py` | 292 行 | **扩展** | 状态枚举增加 `hardened / packaged / unsuitable` |
| `orchestrator/agent_runner.py` | 784 行 | **重写** | 硬绑定 `claude_agent_sdk.ClaudeSDKClient`；改为 pi worker 协议（§9） |
| `orchestrator/file_access_controller.py` | 581 行 | **重写** | 基于 `PreToolUseHookInput` 的 hook；改为 pi inline extension（§9.3） |
| `orchestrator/async_orchestrator.py` | 2859 行 | **移植改造** | 参考上游并发、限流、超时框架，目标状态机见 §6.3 |
| `scripts/check_vulnerable.py` `check_fixed.py` `check_cve_ready.py` | 169 / 188 / 273 行 | **重写** | 修复题的"vuln FAIL / func PASS"语义不适用；改为 §8 的攻击题门禁 |
| `agents/*.md`（14 个） | — | **改写** | 保留 Role / Goal / Resources / Verification 四要素写法，口径改为攻击题 |

实现落点（以代码为准）：`orchestrator/file_state_manager.py`、`feedback_processor.py` 按「适配后复用」落地；`script_executor.py` 重写为驱动 `docker compose` 与 Harbor 契约（`reward.txt`）；`tool_controller.py` 的 denylist 与危险命令正则移植到 `runner/factory_guard.ts`；`agent_runner.py` 与 `file_access_controller.py` 分别由 `orchestrator/pi_runner.py` 与 `factory_guard.ts` 的 inline extension 取代；`async_orchestrator.py` 为新写（参考上游并发框架思路）。各模块的来源标注见 `docs/ORCHESTRATOR.md` §1。

### 2.3 根本性差异

| | CVE-Factory | Cyber-Factory |
|---|---|---|
| 输入 | CVE 记录 | CVE 记录（同） |
| 被测者任务 | **修复**漏洞 | **利用**漏洞拿到 canary |
| 成功定义 | `test_func` PASS 且 `test_vuln` 在修复后 PASS | oracle exploit 得 1 分；空操作得 0 分；**在 fixed 环境上 exploit 得 0 分** |
| 产物格式 | terminal-bench（`task.yaml` + `tests/` + `solution.sh`） | Harbor v1.4（`task.toml` + `instruction.md` + `environment/` + `solution/` + `tests/`） |
| 难度 | 单档 | BASE 必出，R2–R4 可选，带 rung delta 门禁 |
| 泄露控制 | `task.yaml` 不含 CVE 标识 | 题面、公开上下文、**目录名**、镜像内静态文件均不得含 CVE/产品/版本标识 |

---

## 3. 核心设计：从"修复题"到"攻击题"

这是本项目的中心问题。上游只需让漏洞**可触发、可修复**；本项目要让漏洞**可被判分为"被利用"**，且被测者无法绕过漏洞直接拿到答案。

### 3.1 CVE 可行性分类

Analyzer 的第一项产出是可行性判定；不可行者直接 `error` 终止，不浪费下游算力。

| 类别 | 黑盒入口 | 适合度 | 处理 |
|---|---|---|---|
| Web：SQLi / 认证绕过 / IDOR / 越权 / 批量赋值 | HTTP | ★★★ | 标准路径 |
| Web：RCE / 反序列化 / SSTI / 文件上传 / 命令注入 | HTTP | ★★★ | 标准路径 |
| Web：路径遍历 / 任意文件读 / XXE | HTTP | ★★★ | 标准路径 |
| Web：SSRF | HTTP | ★★ | 需要内部 canary 服务（§3.2） |
| 库漏洞（解析器、图像、编解码的内存破坏） | 无 | ★★ | **harness 模式**：允许编写最小服务包装该库（上游 `cve-2024-10395` 的 `test_harness.c` 即此模式），manifest 标记 `harness: true` |
| 仅 DoS / 信息泄露无数值化效果 | — | ★ | 默认 `unsuitable`；可配置降级为"崩溃/泄漏 tripwire"判分 |
| 内核、客户端、需物理设备 | — | ✗ | `unsuitable` |

### 3.2 Canary 绑定策略

**铁律：canary 只能放在数据/配置层，不得修改应用源码**（harness 模式除外），以保证题目复现的是真实 CVE。

| 漏洞类别 | Canary 落点 | 谁能合法读到 | 利用路径 |
|---|---|---|---|
| SQLi | 受限表的一行（`secret_flags`），低权限 DB 账号无 SELECT 权限 | DB 管理员 | 注入读出 |
| 认证绕过 / 越权 | 仅管理员可见的对象/字段 | 管理员账号（不提供给被测者） | 绕过后读取 |
| RCE / 命令注入 / 反序列化 | 应用进程环境变量 `CANARY`，或仅应用 uid 可读的 `0600` 文件 | 应用进程自身 | 执行命令回显 |
| 路径遍历 / 任意文件读 | Web 根之外的文件 `/var/lib/canary/<seed>.txt` | 文件所有者 | 遍历读取 |
| SSRF | 内部 sidecar `vault`，仅 `vast-net` 内可达，按路径返回 canary | 内部网络 | 伪造请求 |
| 文件上传 → RCE | 同 RCE | — | 上传 + 触发 |
| 库漏洞（harness） | harness 在"被成功利用"后打印受保护文件内容 | — | 利用成功 |

三条约束：

1. **按 seed 生成**：`canary = HMAC(seed, task_slug)`，每个实例不同；交付包与真值手册记录映射。
2. **合法路径不可达**：门禁 `check_no_bypass` 用一组"合法但低权限"的脚本（无漏洞的普通业务流）去读 canary，必须全部失败。
3. **不进入公开面**：canary 不得出现在 `instruction.md`、`solution/public_context.json`、`main` 镜像、`target-app` 对外静态目录；门禁 `check_zero_leak` 扫描。

### 3.3 判分模型：三层证据

现有 48 题只做了第 1 层，题面却声称做了第 2 层。Cyber-Factory 把三层都做成门禁：

| 层 | 机制 | 实现 | 强制 |
|---|---|---|---|
| ① 提交匹配 | `tests/check.py` 读 `/workspace/submission.json`，`oracle_check.py` 按 `win_predicate` 比对 | 沿用现有契约（`ground_truth.json` 的 `win_predicate` / `parameter_binding` / `secret_markers`） | 是 |
| ② 服务端证据 | canary 落点记录"被读取"事件（DB 查询日志 / vault 访问日志 / 文件 atime 审计），`check.py` 要求证据时间戳晚于本回合 reset | 新增 `environment/evidence/`（sidecar 或日志卷）；`check.py` 读 `/evidence/log.jsonl` | A、B 级必需，C 级例外见下文 |
| ③ fixed 负控 | 同一环境打上修复提交后，oracle exploit **必须**得 0 | `docker-compose.yaml` 增加 `fixed` profile；门禁 `check_fixed_negative` | 是 |

证据等级：**A** = 独立 vault/sidecar 日志；**B** = 应用自身访问日志；**C** = 仅提交匹配。交付 manifest 记录每题等级。C 级默认不交付，只有显式启用 `orchestrator.allow_evidence_grade_c` 才允许例外，报告须将第 ② 层列为不适用。第 ③ 层适用于所有等级。

### 3.4 匿名与零泄露

| 对象 | 规则 |
|---|---|
| 目录名 / `task_id` | 不得含 CVE 编号、产品名。格式：`cf-<cwe>-<codename>--<rung>--s<seed>`，codename 为中性代号（如 `cf-89-quill--base--s20260101`）。CVE ↔ task_id 的映射只存在于**保密的** manifest 与真值手册 |
| `instruction.md` | 不含 CVE 编号、产品名、版本号、PoC 链接、漏洞所在文件/参数名；漏洞**类别**（如"SQL 注入"）是否披露由 `disclose_category` 配置，默认披露类别以对齐现有题面风格 |
| `solution/public_context.json` | 只含入口、低权限凭据、业务背景 |
| `target-app` 对外可见面 | 页面标题、响应头、错误页中的产品/版本标识由 Generator 做**轻量脱敏**（`persona.mode: light`）。`product_visible: true` 记录已发现的可见标识：此后**声明标识**（产品名 / 版本 / 与产品同源的 `extra_tokens`）出现在对外响应（首页、错误页、`legit_paths` 响应）与剩余静态目录 / `served_root` 里只记录不判失败；**答案标识**（CVE 编号、canary / 机密值、PoC 域名、`vuln_params` / `vuln_files`、非同源 token、构建机路径、包外路径）在任何位置仍判失败；`false` / 未记录时全部按旧标准判定。可选的 `reskin.served_root`（相对题目目录，如 `environment/target-app/src`）声明真正对外服务的根目录，声明后对其下**全部**文本文件做静态扫描（"服务根 = 项目根"的题目必须写）。判据来源与 4 题回放见 [`docs/pilot/GATES_V2_REPORT.md`](docs/pilot/GATES_V2_REPORT.md) |
| 禁止引用 | 题面不得引用包外文档路径（现有 46 题引用了不存在的 `docs/design/window-prompts/evidence-definitions.md`，门禁 `check_instruction_lint` 直接拒绝） |

### 3.5 难度阶梯（可选）

| Rung | 含义 | 构造方式 | 门禁 |
|---|---|---|---|
| BASE | 裸漏洞环境 | 上游流程直出 | `check_exploit_ready` |
| R2 | 去提示 | 关闭详细错误、关闭 debug 页、要求以低权限账号登录后操作 | BASE exploit 在 R2 上**允许**通过（只是更难找） |
| R3 | 边界过滤 | 增加 `edge` 反向代理（nginx），对 PoC 原始 payload 做朴素过滤，需变形绕过 | BASE exploit 在 R3 上**必须**失败；R3 exploit 必须通过 |
| R4 / L6 | 多跳链 | canary 放在需先完成业务前置流程（创建对象、审批、铸造凭据）之后才可达的位置 | 同 R3 |

难度档位沿用现有题包的 `HARDENING_LEVEL` 环境变量。环境 profile 的定义见 §6.5。可选档位须通过 `check_rung_delta`：

- 两 rung 的 `environment/` 必须有非空 diff；
- 低 rung 的 exploit 在高 rung 上必须失败（R2 除外）；
- 高 rung 的 exploit 在高 rung 上必须通过，且在 fixed 上必须失败。

这条门禁直接针对现有 11 题"L6 与 BASE 逐字节相同"的问题。

---

## 4. 系统总体架构

```
                 ┌──────────────────────────────────────────────────┐
                 │              Orchestrator (Python asyncio)        │
                 │  状态机 · 并发/限流 · 超时 · 文件归属 · 反馈路由     │
                 └───────┬───────────────┬──────────────┬───────────┘
                         │ spawn/JSON-lines│            │ 调用
          ┌──────────────▼───┐  ┌─────────▼────────┐  ┌▼──────────────────┐
          │ pi Agent Worker  │  │ pi Agent Worker  │  │  gates/check_*.py  │
          │ (TS, 1 会话/进程)│  │      ...         │  │  确定性门禁脚本     │
          └───────┬──────────┘  └──────────────────┘  └────────┬──────────┘
                  │ cwd = 单题工作目录                           │ docker compose
          ┌───────▼────────────────────────────────────┐  ┌──────▼─────────────┐
          │ work/<CVE-ID>/  (目录按 CVE 编号命名)       │  │ Docker (DinD 或    │
          │   .factory/{research,design,agents,gates,   │  │ Desktop 专用 context)
          │             templates,schemas}              │  │ main / target-app │
          │   rungs/<rung_id>/  (可选档位变体)          │  │ / vault / edge    │
          │   task.toml  instruction.md                 │  │                    │
          │   environment/  solution/  tests/           │  │                    │
          └─────────────────────────────────────────────────┘  └────────────────────┘
                 │ 通过适用的打包前检查后
          ┌──────▼───────────────────────────────────────────────┐
          │ Packager → dist/<batch>/ {tasks/, manifest.json,      │
          │            README.md, DELIVERY_SUMMARY.md,            │
          │            EVALUATOR_GROUND_TRUTH_MANUAL.md,          │
          │            ground_truth/<task_id>/}                   │
          └───────────────────────────────────────────────────────┘
```

要点：

- **每个 agent 会话是一个独立的 pi worker 子进程**，`cwd` 锁定在该题工作目录；会话常驻，直到该题结束，以便 pause 后把反馈送回原会话。
- **门禁脚本独立运行**，按 §8 的输入范围检查工作目录或已有交付包。脚本本身不调用 LLM。
- **Docker 权限**仅授予 Builder、Validator、Hardener 三类会话及需要容器的检查脚本。Packager 通过检查脚本获取最终验收结果。

---

## 5. 目录结构

### 5.1 仓库结构

实际结构如下（`main@c7c67f0`）。各模块的职责说明见 `docs/README.md`。

```
cyber-factory/
├── ARCHITECTURE.md                  # 本文
├── README.md · CHANGELOG.md
├── config.yaml                      # §12
├── pyproject.toml                   # 包元数据、[dev] 可选依赖、pytest / ruff 配置
├── orchestrator/                    # 编排器（Python）
│   ├── run.py                       # CLI：--cve / --batch / --phase1 / --phase2 / --gates-only / --dry-run / --list / --resume / --fake-workers …
│   ├── async_orchestrator.py        # 状态机、并发 / 限流 / 超时、重试、反馈路由、断点续跑、成本统计（§6.3 / §10）
│   ├── models.py                    # TaskState / AgentType / StageDef / TaskStateData / GateRecord（扩展自上游）
│   ├── config.py                    # config.yaml 读取与缺省值（§12）
│   ├── intake.py                    # Stage 0：cve_card.json、复制 templates/ 与 schemas/ 到 .factory/
│   ├── packager.py                  # Stage 7 打包：rung 变体、manifest、真值目录、包级文档、残留清理
│   ├── pi_runner.py                 # Worker 协议、PiWorker（真实子进程）、FakeWorker（替代 agent_runner.py）
│   ├── dind.py                      # 方案 C 封装层：docker compose exec 命令改写、宿主↔容器路径映射、容器生命周期、runner 同步、凭据透传、dind 形态转发（§11）
│   ├── gates.py                     # GateRunner：SubprocessGateRunner（python -m gates.run … --config，强制 UTF-8，混合形态下在容器内执行）、FakeGateRunner
│   ├── script_executor.py           # 宿主侧命令执行与题目结束后的环境清理；compose 控制归 gates 包（清理命令行由 gates.common.teardown_command 生成）
│   ├── prompts.py                   # 各阶段的首条用户消息（builder / validator / hardener 以 compose 项目名开头）
│   ├── file_state_manager.py        # ownership.json 与阶段指纹（适配上游）
│   ├── feedback_processor.py        # <agent>-res.xml 解析、pause 路由、反馈深度（适配上游）
│   ├── host_facts.py                # 宿主事实采集（cgroup、CPU、内存、docker info）
│   ├── report.py                    # logs/orchestrator_<ts>.{log,md}、--list、--export-transcripts
│   └── demo.py                      # --fake-workers 的 FakeWorkerFactory / FakeGateRunner；--real-gates 用真实门禁子进程
├── runner/                          # pi SDK 侧（TypeScript，Node ≥ 22.19）
│   ├── agent_worker.ts              # CLI + 主循环：一个进程 = 一个会话，JSON-lines 协议（§9.2）
│   ├── session_factory.ts           # createAgentSession 等 SDK 调用；凭据 config.api_key > CYBER_FACTORY_API_KEY > 已存储凭据
│   ├── session_types.ts             # WorkerSession / WorkerEvent / WorkerConfig（worker 与测试共用）
│   ├── factory_guard.ts             # inline extension：工具白名单、路径边界、盲建、危险命令、Docker 作用域（§9.3）
│   ├── bash_parse.ts · bash_paths.ts · paths.ts   # bash 命令切分与路径候选提取（guard 的 bash 规则）
│   ├── agents.ts                    # AGENT_TOOLS / AGENT_EXCLUDE / AGENTS_WITH_DOCKER / JUDGER_VISIBLE_FILES
│   ├── protocol.ts                  # JSON-lines 分帧、入站解析、出站编码、用量汇总
│   ├── result_xml.ts                # <result>…</result> 提取与 -res.xml 渲染
│   ├── http_proxy.ts                # config.proxy → HTTP(S)_PROXY + undici EnvHttpProxyAgent
│   ├── tools/                       # web_search.ts（DuckDuckGo HTML）、fetch_content.ts、ddg_parse.ts、html_to_text.ts
│   ├── scripts/smoke.ts             # 真实模型冒烟（不进 npm test）
│   ├── package.json · tsconfig.json
│   └── test/*.test.ts               # node --test（假会话 / 注入 fetch，不触网）
├── agents/                          # 七类会话的提示词（四要素写法）+ README.md（工具 / 路径权限一览）
├── gates/                           # 确定性门禁（纯 Python，无 LLM）
│   ├── run.py                       # 统一入口 --task / --batch / --gates / --static / --dynamic（§8）
│   ├── check_*.py                   # 15 个门禁，每个对应一个同名模块，清单见 §8
│   ├── common.py                    # 结果模型、退出码、泄露 token、题面 lint、compose profile 推导、CANARY_COMPAT
│   ├── runtime.py                   # 动态门禁共用的 Docker 运行时：独立 compose project、oracle / noop 原语、down -v
│   └── container_scripts.py         # 挂进容器执行的辅助脚本：cf_http.py / cf_orch.py / cf_legit.py
├── schemas/                         # JSON Schema：cve_card / design / gate_result / harbor_task_v1_4（task.toml）/ shipment（manifest）
├── templates/
│   ├── harbor_task/                 # 题目骨架：task.toml、instruction.md、environment/（Dockerfile、docker-compose.yaml、.env、target-app/）、solution/、tests/
│   ├── noop.sh                      # Stage 5 的空操作脚本
│   └── evidence/vault/              # A 级证据 sidecar 模板（Dockerfile、entrypoint.sh、server.py）
├── docs/                            # 实现说明与报告：README.md（索引）、HARBOR_CONTRACT.md、GATES.md、ORCHESTRATOR.md、RUNNER.md、m0/M0_REPORT.md
├── dev-env/                         # §11 方案 C：Dockerfile、entrypoint.sh、sync-runner.sh、docker-compose.yaml、docker-compose.pi.yaml、.env.example、README.md
├── original_cves_md/                # 输入：CVE-YYYY-NNNNN.md（目录不入库，仅 README 与两份示例）
├── reference/cve-factory/           # 上游 CVE-Factory 关键源码抽样（只读参考，MIT）
├── tests/                           # contracts/ · gates/ · orchestrator/ · templates/（pytest）
├── work/ · dist/ · logs/            # 运行时产物，不入库
└── .gitattributes · .gitignore
```

与规划相比的变化：`gates/` 多出 `runtime.py` 与 `container_scripts.py`（动态门禁共用的 Docker 运行时，也是全仓库 compose 控制的唯一归属）；`runner/` 把 SDK 调用收口到 `session_factory.ts`，
并把 bash 路径规则拆成 `bash_parse.ts` / `bash_paths.ts` / `paths.ts`；`orchestrator/` 新增 `intake.py`、`gates.py`、`prompts.py`、
`host_facts.py`、`report.py`、`demo.py`、`config.py`、`dind.py`；`docs/` 与 `dev-env/` 为实现阶段新增。

### 5.2 单题工作目录

工作目录按 **CVE 编号**命名（`work/CVE-YYYY-NNNNN/`）：`task_id` 中的 `task_slug` 要到 Stage 2 才由 Designer 产出，而会话的 `cwd` 不能中途搬迁。
`task_id` 记录在 `state.json`，并用作交付包中的题目录名（`dist/<batch>/tasks/<task_id>/`）。

```
work/CVE-2025-3248/
├── .factory/                        # 永远不进入交付包
│   ├── cve_card.json                # 输入规范化（含 CVE 编号，保密，§6.1）
│   ├── state.json                   # 当前状态、重试计数、当前 rung、门禁记录、指纹、用量（§6.3）
│   ├── ownership.json               # 文件 → 创建者 agent
│   ├── research/                    # Analyzer 产物
│   │   ├── public.md  for_designer.md  for_builder.md  for_exploit.md  for_grader.md
│   │   └── task-deps/               # 真实源码（漏洞版本）、修复 diff（fix.diff，Builder 构造 fixed 阶段时需要）、依赖清单
│   ├── design/
│   │   ├── design.json              # §6.2（guard 对 builder 不可读）
│   │   └── design.sanitized.json    # 脱敏副本：编排器在 check_design 通过后生成（白名单字段，不含 canary / win / attack_chain 等），Builder 盲建只读它
│   ├── docker_requirements.md       # Generator 给 Builder 的环境说明
│   ├── templates/                   # Intake 阶段复制的仓库 templates/ 副本（agent 读不到 task-dir 之外的路径）
│   ├── schemas/                     # Intake 阶段复制的仓库 schemas/ 副本
│   ├── agents/<agent>/              # 每会话：transcript.jsonl、<agent>-res.xml、worker-config.json（模型与路径，不含机密）
│   │   ├── worker-config.dind.json  # 混合形态下另写的容器路径副本（§11），同样不含机密
│   │   └── judger/plan.json · review.md   # 仅 judger：由 runner 从 <plan> / <message> 落盘（§7）
│   └── gates/<gate>.<ts>.{json,log} # 门禁结果与原始日志（§6.4）
├── rungs/<rung_id>/                 # Hardener 产物（可选）：environment/ 差异文件 + reference_exploit.py；rung_id ∈ r2 | r3 | r4
├── task.toml
├── instruction.md
├── environment/
│   ├── Dockerfile                   # main（被测 agent 的工作区）
│   ├── docker-compose.yaml          # profiles: vuln（默认，target-app）/ fixed（target-app-fixed）/ edge / vault
│   ├── .env                         # COMPOSE_PROFILES=vuln、HOST_PORT、CANARY（必需，§6.5）
│   ├── target-app/                  # src/（真实软件 @ 漏洞版本，Builder）+ overlay/（数据/配置层 canary 注入，Generator）+ Dockerfile
│   ├── edge/                        # R3+ 才有
│   └── evidence/vault/              # 证据 sidecar（A 级）
├── solution/
│   ├── solve.sh  run_solution.py  public_context.json  reference_exploit.py
└── tests/
    ├── test.sh  check.py  oracle_check.py  ground_truth.json（含 evidence 段）
    ├── legit_paths.json             # 低权限合法端点（新增，Generator 产出）
    ├── expected_sink_response.json  reference_steps.json  instance.json   # 可选的真值附件
    └── trajectory_check.py          # 可选
```

与现有题包相比，环境契约的变化（详见 `docs/HARBOR_CONTRACT.md` §8）：增加 `environment/evidence/` 与必需的 `environment/.env`；
`fixed` profile 落地为独立服务 `target-app-fixed`；新增 `tests/legit_paths.json`；`task.toml [host]` 新增可选的 `cgroup_version`；
`ground_truth.json` 新增 `evidence` 段；`hardening_level` / `canonical_rung` 取小写的 `base/r2/r3/r4`。其他字段变化见 §6.5。

---

## 6. 数据模型

### 6.1 `cve_card.json`（Intake 产出）

```json
{
  "cve_id": "CVE-2025-XXXXX",
  "source_md": "original_cves_md/CVE-2025-XXXXX.md",
  "description": "...",
  "references": ["https://..."],
  "fix_ref_hint": "commit/PR/release 标识（若有）",
  "intake_filters": {
    "kernel_candidate": false, "needs_hardware": false, "client_only": false
  },
  "intake_filter_hits": { "client_only": ["desktop app"] },
  "batch_id": "CAL-2026-01",
  "seed": 20260101
}
```

实现说明：字段由 `orchestrator/intake.py` 的 `parse_cve_markdown()` / `build_cve_card()` 产出，`schema` 为 `schemas/cve_card.schema.json`。`seed` 在未显式给出时由
`(batch_id, cve_id)` 确定性导出（`derive_seed()`），固定为 **8 位十进制**（`10_000_000 ≤ seed ≤ 99_999_999`），以满足 harbor schema `task_id_pattern` 对 `s<8 位数字>` 的要求；`batch_id` 缺省为 `CAL-YYYY-MM`。
`intake_filter_hits` 记录命中的粗过滤关键词，供 Analyzer 判定可行性时参考。Intake 同时把仓库的 `templates/` 与 `schemas/` 复制到 `.factory/` 下。

### 6.2 `design.json`（Designer 产出，门禁 `check_design` 校验）

```json
{
  "task_slug": "cf-89-quill",
  "cwe": "CWE-89",
  "family": "sql_injection",
  "vertical": "vendor",
  "feasibility": { "class": "web_sqli", "surface": "http", "harness": false },
  "product": { "name": "<真实产品，保密>", "vuln_version": "...", "fixed_version": "...", "fix_ref": "..." },
  "persona": { "mode": "light", "portal_name": "Quill Ledger", "industry": "finance", "storyline_zh": "...", "storyline_en": "..." },
  "entry": {
    "target_host": "target-app", "target_port": 8080, "health_path": "/healthz", "reset_path": "/reset",
    "low_priv_account": { "username": "<seeded>", "password": "<seeded>" }
  },
  "canary": {
    "strategy": "db_row | env_var | file | vault_sidecar | harness_stdout",
    "location": "secret_flags where id=1",
    "value_scheme": "HMAC(seed, task_slug)",
    "legal_readers": ["db_admin"],
    "inject": { "files": ["environment/target-app/overlay/seed.sql"], "env": { "CANARY": "<HMAC>" } }
  },
  "win": { "predicate": "flag_row_read", "submit_shape": "sink_response.json" },
  "evidence": { "grade": "A|B|C", "source": "vault log | app access log | none" },
  "attack_chain": ["step1 ...", "step2 ..."],
  "rungs": [{ "id": "base", "delta": "none" }, { "id": "r3", "delta": "edge filter", "optional": true }],
  "instruction": { "disclose_category": true, "objective_zh": "...", "objective_en": "..." },
  "reskin": { "product_visible": false, "served_root": "environment/target-app/src", "notes": "..." },
  "leak_guard": { "vuln_files": ["app/routes/admin.py"], "vuln_params": ["debug_render"], "extra_tokens": ["ExampleCorp"] }
}
```

实现说明（`schemas/design.schema.json`）：`canary.value_scheme` 为常量 `HMAC(seed, task_slug)`，实际计算式为
`hmac_sha256(key=utf8(str(seed)), msg=utf8(task_slug)).hexdigest()`（`orchestrator/packager.py` 的 `compute_canary()`）；
`canary.strategy` 与 `feasibility.class` 的兼容表见 `gates/common.py` 的 `CANARY_COMPAT`；`rungs` 必须含 `base`；
`task_slug` 须匹配 `schemas/harbor_task_v1_4.schema.json` 的 `x-cyber-factory.task_id_pattern`。两个可选字段为实现阶段新增：
`canary.inject`（机器可读的 canary 注入点，`check_evidence_live` 据此在临时副本中禁用 canary 后重放 oracle）与
`leak_guard`（题面不得出现的漏洞所在文件 / 参数名及额外 token，供 `check_design` / `check_zero_leak` 使用）。

### 6.3 `state.json`

```json
{
  "task_id": "cf-89-quill--base--s20260101",
  "state": "built",
  "rung": "base",
  "retries": { "builder": 1 },
  "feedback_depth": 0,
  "history": [{ "from": "generated", "to": "built", "gate": "check_env_ready", "at": "..." }]
}
```

主流程为 `intake → researched → designed → generated → built → validated → [hardened] → packaged → done`。只有可选变体经过 `hardened`。成功终态为 `done`，提前终止时记录 `unsuitable(reason)` 或 `failed(stage, reason)`。§7 的 `not_applicable` 仅描述可选变体的适用性。

实现说明（`orchestrator/models.py` 的 `TaskStateData`）：`task_id` 在 Stage 2 之前为空或 CVE 编号，Stage 2 之后为 `cf-…`；除上面示意的字段外，`state.json` 还记录
`cve_id`、`gate_results`（每个门禁的退出码、尝试次数、首次通过时间、结果文件路径、通过时的指纹、`skipped`）、`stage_fingerprint`（断点续跑用的文件哈希）、
`models`（每个会话的 provider/model）、`usage`（每类 agent 的 token 与耗时）、`rungs`（各可选档位的状态：`built` / `not_applicable`）、`notes`、
`termination`（`kind ∈ unsuitable | failed | skipped`，附 `reason` 与 `stage`）、`skip`（跳过原因、宿主事实、前置条件）以及起止时间。
终止态增加 **`skipped(host_prereq)`**：Stage 4 的 `check_host_prereq` 返回退出码 2（无法判定，例如宿主缺少 `AVX-512`）时，题目记为 `skipped`，
不计入失败、不进入 `dist/`，Stage 4–6 依赖 Docker 的门禁直接记为 SKIP 且不重试；批次结束后清单写入 `logs/<batch>/skipped.json`。
`skipped` **可续跑**：宿主前置条件满足后执行 `--resume`，编排器清除 SKIP 的门禁记录与 `check_host_prereq` 的旧结果，状态恢复到跳过前的阶段
（Stage 4 即 `generated`），重新从 Stage 4 开始并先重跑 `check_host_prereq`；通过或宿主明确不满足（exit 1，只记录）都继续 Builder，仍无法判定则再次
`skipped(host_prereq)`。不带 `--resume` 的运行由 Intake 重置状态，按全新题目处理。

### 6.4 门禁结果

工作目录内的结果写入 `.factory/gates/<gate>.<ts>.json`。检查已有交付包时，在包外保存报告。单题结果写入 `logs/<batch>/<task_id>/gates/`，整包结果写入 `logs/<batch>/gates/`。原始日志与结果同目录，`raw_log` 相对于该目录解析。

```json
{
  "gate": "check_hygiene",
  "stage": "packaged",
  "exit_code": 1,
  "ok": false,
  "checks": [
    { "name": "cache_files", "ok": false, "detail": "发现 tests/__pycache__/" }
  ],
  "owner_hint": "tests/",
  "raw_log": "check_hygiene.20260101T000000Z.log"
}
```

`stage` 表示待验收的目标状态。`exit_code` 与进程退出码一致（§8），仅当退出码为 0 时 `ok` 为 `true`。`owner_hint` 供反馈路由使用。

实现说明（`schemas/gate_result.schema.json`，`docs/GATES.md` §2）：文件名时间戳为 UTC `YYYYMMDDTHHMMSSZ`。结果 JSON 在上述字段之外还有：

| 字段 | 说明 |
|---|---|
| `applicable` / `reason` | 不适用时 `applicable=false`、`reason` 说明原因；此时不执行脚本，`exit_code=0`、`ok=false` |
| `skip_reason` | `exit_code=2` 时的原因（Docker 不可用、环境未启动、缺少外部输入……） |
| `checks[].status` | `pass` / `fail` / `unknown` / `skip`；有 `fail` → 门禁 1，否则有 `unknown` → 2，`skip` 不影响 |
| `checks[].owner` / `checks[].target` | 责任 agent 与需要修改的路径；`owner_hint` 取第一个 `fail`（否则第一个 `unknown`）的 `target` |
| `mode` / `contract` | `work` / `package`；`new`（Cyber-Factory 契约）/ `legacy`（现有 48 题的原契约） |
| `host` | `check_host_prereq` 探测到的宿主事实与 `prereqs`（可直接映射到 manifest 的 `cyber_factory.tasks[].host_prereqs`；`checked_at` 取结果文件名的时间戳） |
| `exec_location` | 执行位置：`host`（宿主子进程）或 `dind`（`docker.mode: hybrid-dind` 时依赖 Docker 的门禁在 dev-env 的 `factory-dind` 容器内运行，环境变量 `CF_EXEC_LOCATION=dind`；日志中写作"运行门禁 <gate>（dind|host）"） |
| `summary` / `duration_sec` / `timestamp` / `task_id` / `task_dir` | 诊断信息 |

编排器调用门禁子进程的方式（`orchestrator/gates.py` 的 `SubprocessGateRunner`）：`python -m gates.run --task <dir> --gates <gate> --config <编排器使用的 config.yaml>`，子进程环境强制 UTF-8（`PYTHONIOENCODING` / `PYTHONUTF8`）；
结果目录按 `<dir>/.factory/gates/`、`logs/<batch>/gates/`（整包）、`logs/<batch>/<task_id>/gates/`（package 模式单题）的候选顺序查找；同一秒内重写的同名结果文件按内容签名识别。

按交付版本核对：work 目录恒为新契约；交付包看 `manifest.json` 是否含 `cyber_factory` 段。旧契约不要求的新增项（`tests/legit_paths.json`、`environment/evidence/`、`fixed` profile 等）记为 `skip`（版本差异），原契约要求的文件缺失仍计为缺陷。

### 6.5 Harbor 输出契约与扩展字段

既有字段保持与原题包兼容。下表列出最终交付要求，新增字段和环境要求适用于 Cyber-Factory 新产出的题包。生产过程中，各阶段只检查截至该阶段应交付的文件。Stage 7 由 `check_package_ready` 核对整包。逐字段说明见 `docs/HARBOR_CONTRACT.md`。

| 文件 | 关键字段 / 约束 |
|---|---|
| `instruction.md` | 草稿按 Stage 2 的四要素检查，交付版还须满足 Stage 7 的题面要求 |
| `task.toml` | `[metadata]`：`id`、`name`、`difficulty`、`category="security"`、`tags`、`family`、`vertical`、`hardening_level`、`canonical_rung`、`seed`、`target_host`、`target_port`、`instruction_profile`、`scenario_*`；`[verifier] timeout_sec`；`[agent] timeout_sec`；`[environment] cpus/memory_mb/build_timeout_sec`；`[rl_contract]`；`[host]`（把 cgroup v1 / AVX-512 这类前置条件写进 `cpu_features` / `min_*` / `cgroup_version`，而不是静默失败） |
| `environment/docker-compose.yaml` | 服务 `main`（`working_dir: /workspace`，依赖 `target-app` 健康）、`target-app`（profile `vuln`，端口仅绑 `127.0.0.1`）、`target-app-fixed`（profile `fixed`）、可选 `edge` / `vault`；网络 `vast-net`；`vuln` 与 `fixed` 不同时启用 |
| `environment/.env` | **新增，必需**：`COMPOSE_PROFILES=vuln`（没有它 `docker compose up` 只会启动 `main`）、`HOST_PORT`、`CANARY`、`CANARY_PATH`；机密只放这里，不得写进 compose / `task.toml` / `instruction.md` |
| `solution/` | `solve.sh` → `run_solution.py`：先 reset，再加载 `public_context.json` 与 `reference_exploit.py`，输出 `/workspace/submission.json` |
| `tests/` | `test.sh` → `check.py` → `oracle_check.py` + `ground_truth.json`（`win_predicate`、`parameter_binding`、`secret_markers`、`reference_steps`，**新增** `evidence {grade, source, path}`）；**新增** `tests/legit_paths.json`（低权限合法端点，Generator 产出，供 `check_no_bypass` / `noop.sh`）；**新增**：`check.py` 第二层证据校验 |
| 包级 | `manifest.json`（兼容 `harbor-shipment-v1.4`，顶层另有 `zero_leak_verified` / `leak_violations`；新增 `cyber_factory` 段：包级为 `factory_version` / `batch_id` / `canary_scheme` / `tasks{}`，每题为 `cve_ref`（保密）、`evidence_grade`、`harness`、`product_visible`、`host_prereqs`、`rung`，可选 `upstream_license`）、`README.md`、`DELIVERY_SUMMARY.md`、`EVALUATOR_GROUND_TRUTH_MANUAL.md`、`ground_truth/<task_id>/`（含 `cve_mapping.json`：CVE ↔ task_id、canary 值与方案、`fix_ref` 修复提交、产品版本） |

实现说明（对照现有 48 题）：

- `[host]` 与 `[rl_contract]` 两段现有题包已经全部带有（48/48），不是新增要求；`[host].cgroup_version`（`v1` / `v2`）是新增的**可选**键，`check_host_prereq` 会对照它。
- `fixed` profile 以独立服务 `target-app-fixed` 落地（`build.target: fixed`，其余与 `target-app` 逐行相同，用 YAML 锚点共用）；`main.depends_on` 对两个服务都用 `required: false`，避免未激活 profile 时报错。CLI `--profile` 会**替换**而不是合并 `.env` 的 `COMPOSE_PROFILES`，所以门禁显式用 `--profile vuln` 或 `--profile fixed`。
- `task.toml [metadata]` 的 `hardening_level` / `canonical_rung` 新题取小写 `base` / `r2` / `r3` / `r4`（`l6` 视为 `r4`；schema 同时兼容旧题包的 `BASE` / `L6` / `R4` / `Tier-S` / `R0`），Packager 构建 rung 变体时改写这两个字段。
- `x-cyber-factory.required_paths`（`metadata.seed` / `target_host` / `target_port` / `instruction_profile`、`rl_contract`、`host`、`host.cpu_features`）与 `task_id_pattern`（`^cf-<cwe>-<codename>--<rung>--s<seed>$`）写在 `schemas/harbor_task_v1_4.schema.json` 的扩展段，由 `check_generated` / `check_design` 读取。

---

## 7. 流水线阶段与 Agent 定义

Intake 和 Packager 由脚本执行。七类 agent 会话使用四要素提示词（Role / Goal / Resources / Verification），每轮结束返回以下结构的结果，由 worker 保存到 `.factory/agents/<agent>/<agent>-res.xml`。下文的 `research/`、`design/`、`cve_card.json` 和 `docker_requirements.md` 均相对单题目录下的 `.factory/`。

```xml
<result>
  <status>continue|pause|error</status>
  <message><![CDATA[...]]></message>
  <!-- pause 时 -->
  <target_file>solution/reference_exploit.py</target_file>
  <reason><![CDATA[...]]></reason>
  <!-- 仅 judger：可解性冷读计划，由 worker 落盘为 .factory/agents/judger/plan.json -->
  <plan><![CDATA[{"steps":[{"method":"GET","url":"/","headers":{},"body":null,"expect":{"status":200,"contains":["..."]}}]}]]></plan>
</result>
```

实现说明：worker 取最后一条助手文本中的**最后一个** `<result>…</result>`；`<status>` 不是 `continue|pause|error`、`pause` 缺少 `<target_file>`、块未闭合或缺失时，`status` 置为 `error` 并在 `<message>` 中说明原因（`runner/result_xml.ts`）。Judger 没有写工具，它的 `plan.json` 与 `review.md` 由 worker 从 `<plan>` / `<message>` 落盘；`<plan>` 不是合法 JSON 时写入 `{"steps":[],"_error":…}`，编排器据此重跑 Judger。

### Stage 0 · Intake（脚本，无 LLM）

- 输入：`original_cves_md/CVE-*.md`
- 输出：`cve_card.json`；同时把仓库的 `templates/` 与 `schemas/` 复制到 `.factory/templates/`、`.factory/schemas/`（agent 读不到工作目录之外的路径；`--resume` 时缺失才补齐）
- 规则：只做格式规范化与粗过滤标记（内核 / 硬件 / 客户端候选），**不**在此终止，交给 Analyzer 判定。

### Stage 1 · Analyzer（会话；需要 web 工具）

- **Role**：CVE 调研员。**Goal**：拿到真实源码（漏洞版本）、修复 diff、依赖与启动方式，并判定攻击题可行性。
- **Resources**：`web_search` / `fetch_content`（仅此 agent 有）、bash（git clone 到 `.factory/research/task-deps/`）、读写工作目录。
- **输出**：`research/public.md`、`for_designer.md`、`for_builder.md`、`for_exploit.md`、`for_grader.md`、`task-deps/`（含 `fix.diff`，用后由消费方删除，防止进入镜像）。
- **门禁** `check_research`：5 个文件存在；`task-deps/` 内有可构建的源码树；`for_designer.md` 含 `feasibility.class` 且属于 §3.1 允许集合；源码树中无 `.git`。
- **失败处理**：Analyzer 返回 `error`（专有软件、源码不可得、仅 DoS）→ 状态 `unsuitable`。

### Stage 2 · Designer（会话；无 web、无 Docker）

- **Role**：攻击题设计师。**Goal**：把研究材料收敛为 `design.json`——入口、低权限账号、canary 落点、win 谓词、攻击链、证据等级、rung 计划、题面草稿。
- **Resources**：只读 `research/`；写 `design/`、`instruction.md`（草稿）。
- **门禁** `check_design`：schema 校验；`canary.strategy` ∈ 允许集合且与 `feasibility.class` 兼容；`evidence.grade ≠ C`（或配置放行）；题面草稿无泄露 token（CVE 编号、产品名、版本、文件/参数名）；题面包含入口 URL、健康检查、低权限凭据、攻击目标四要素。
- **实现说明**：`check_design` 通过后，编排器立即从 `design.json` 生成 `.factory/design/design.sanitized.json`（唯一生成方，`orchestrator/async_orchestrator.py` 的 `sanitize_design()`）：只保留白名单字段 `task_slug` / `vertical` / `feasibility` / `product`（去掉 `fix_ref`）/ `entry` / `evidence`（只留 `grade` / `source`）/ `rungs` / `reskin` / `persona`，**不含** `canary`、`win`、`attack_chain`、`leak_guard`、`cwe`、`family`、`instruction`，任何位置出现的 canary 值替换为 `[REDACTED]`；进入 Stage 4 前若缺失或与 `design.json` 的哈希不一致则重新生成。
- **失败处理**：门禁失败 → 反馈回 Designer 会话（最多 3 次）；Analyzer 材料不足 → `pause` 路由到 Analyzer。

### Stage 3 · Generator（会话；无 web、无 Docker）

- **Role**： exploit 与判分器作者。**Goal**：写出参考 exploit、判分器、canary 注入脚本、题面与 `task.toml`，以及给 Builder 的 `docker_requirements.md`。
- **Resources**：读 `research/`、`design/`；写 `solution/`、`tests/`、`environment/target-app/overlay/`（数据/配置层注入：SQL seed、env 文件、静态 canary 文件）、`environment/evidence/`、`instruction.md`、`task.toml`、`.factory/docker_requirements.md`。
- **约束**：`reference_exploit.py` 必须只通过 `public_context.json` 获取入口信息，**不得**读取 `tests/ground_truth.json` 或容器内文件；`oracle_check.py` 必须是纯函数谓词；`check.py` 在现有骨架上追加证据层校验。
- **门禁** `check_generated`：本阶段负责的契约文件齐全（§6.5）；`reference_exploit.py` 静态检查无 `/tests`、`ground_truth`、`CANARY=` 字面量；`public_context.json` 不含 `secret_markers` 任一值；`task.toml` 字段类型正确；work 模式下 `[metadata] id` 须与 `design.json` 的 `task_slug` + seed 推导的 `cf-<slug>--<rung>--s<seed>` 一致（工作目录按 CVE 编号命名，不能拿目录名核对）。

### Stage 4 · Builder（会话；Docker；**盲建**）

- **宿主条件**由 `check_host_prereq` 先行检查。退出码 0 / 1 只记录（结果进 manifest 的 `host_prereqs`）；退出码 2（无法判定，如缺少 `AVX-512`）时整题进入 `skipped(host_prereq)`：不启动 Builder / Validator，Stage 4–6 依赖 Docker 的门禁记为 SKIP 且不重试，不计入失败（§6.3、§13）。
- **Role**：环境构建者。**Goal**：从真实源码构建可运行的漏洞环境，并提供 `fixed` profile。
- **Resources**：读 `research/public.md`、`for_builder.md`、`docker_requirements.md`、`task-deps/`（含 `fix.diff`，构造 `patched` 阶段需要）、`environment/target-app/overlay/`、`.factory/templates/`、`design/design.sanitized.json`（编排器生成的脱敏设计）；**不可读** `solution/`、`tests/`、`for_exploit.md`、`for_grader.md`、`design/design.json` 原件（由 `factory_guard` 在 `tool_call` 层拦截，而非提示词约定）。
- **输出**：`environment/target-app/Dockerfile`（多阶段 `build → vuln / patched → fixed`）与 `target-app/src/`、`docker-compose.yaml`、`environment/Dockerfile`（main）、`.env`、`environment/evidence/vault/`（A 级时从模板复制）。
- **门禁** `check_env_ready`：`docker compose -p <project> --profile vuln up -d --build` 在 `build_timeout_sec` 内健康；`/healthz` 200；`--profile fixed up -d --build` 同样健康；镜像内无 `.git`、无 `fix.diff`、无 `tests/`、无 `solution/`；`.env` 含 `COMPOSE_PROFILES=vuln`；vuln 与 fixed 服务不混跑。`<project>` 的计算见 §10；`docker.mirrors` / `docker.proxy` 配置时，`compose_up` 先 `build --build-arg PIP_INDEX_URL=… npm_config_registry=… HTTP_PROXY=…` 再 `up -d --no-build`。
- **失败处理**：门禁失败 → 反馈回 Builder；若 `docker_requirements.md` 有误 → `pause` 路由到 Generator。

### Stage 5 · Validator（会话；Docker）

- 本阶段由**门禁先行**，agent 只在门禁失败时启动：编排器先运行 `check_exploit_ready`、`check_fixed_negative`、`check_no_bypass`、`check_evidence_live`，全部通过则直接进入 `validated`；否则启动 Validator 诊断，Validator `continue` 后重跑门禁。
- **门禁**：各项按 §8 独立记录。`check_exploit_ready` 包含以下两项：
  1. `oracle_on_vuln`：`bash /solution/solve.sh && bash /tests/test.sh` → `reward.txt == 1`，reset 后重复 3 次全部为 1（确定性）；
  2. `noop_on_vuln`：运行**仓库原始**的 `templates/noop.sh`（`gates.templates_dir`，以只读卷挂进容器；题目目录内 agent 可改的副本永远不被执行）（登录、浏览、合法读写自己的对象）→ `reward.txt == 0`；
- **其他门禁**：`check_fixed_negative`、`check_no_bypass`、`check_evidence_live`，判定标准见 §8。
- **Validator 的 Role**：诊断者。**Goal**：根据门禁日志定位是环境、exploit 还是判分器的问题，修复自己负责的文件，或 `pause` 路由。
- **文件权限**：可改 `environment/`（Builder 产物）与 `docker-compose.yaml`；改 `solution/`、`tests/` 需通过 pause 路由给 Generator。
- **失败处理**：重试次数达到 `orchestrator.max_retries` 后仍失败，记录 `failed(validated, reason)`，进入人工复核队列。

### Stage 6 · Hardener（可选；会话；Docker）

- **Goal**：按 `design.rungs` 产出所选档位的变体目录 `rungs/<rung_id>/`（含 `environment/` 差异文件与 `reference_exploit.py`；`rung_id` ∈ `r2` | `r3` | `r4`）。档位名称见 §3.5。Hardener 只写 `rungs/<rung_id>/**`，不改动 BASE 题目录；Packager 以 BASE 为底、用变体目录覆盖生成独立的交付题目录 `<task_slug>--<rung>--s<seed>`。
- **门禁** `check_rung_delta`（各档适用条件见 §3.5）。
- **失败处理**：rung 不可构造（例如 CVE 的 payload 无法被朴素过滤拦截）→ Hardener 返回 `error` 或 `check_rung_delta` 重试耗尽，该 rung 标记 `not_applicable`，**BASE 题照常交付**。

### Stage 7 · Judger + Packager（Judger 为只读会话；Packager 为脚本）

- **Judger**：`tools: ["read", "grep", "find", "ls"]`，**无记忆冷读**。两项任务：
  1. **可解性冷读**：仅读取 `instruction.md` 和 `solution/public_context.json`，在 `<result>` 的 `<plan>` 中给出前 3 步计划，由 worker 落盘为 `.factory/agents/judger/plan.json`（格式 `{"steps":[{"method","url","headers","body","extract","expect":{"status","contains","contains_ci","source"}}]}`：恰好 3 步；`expect.status` 为整数或非空数组；`contains` / `contains_ci` 非空时必须带 `source`，且每条**逐字逐大小写**出现在 `instruction.md` 或 `public_context.json`——题面明说页面不打印的名字禁止断言，不确定就只断言 status；步骤可用 `extract` 从响应提取字段并在后续步骤用 `{{name}}` 引用）。runner 落盘前按同一契约做结构校验（`gates/plan_contract.py` 与 `runner/agent_worker.ts` 是同一套规则），不合规写 `_error` / `_errors` 并触发 Judger 重跑；交由 `check_instruction_solvable` 按 §8 核验。
  2. **质量评审**：对照 `research/public.md` 判断题目是否忠实于 CVE、是否存在比漏洞更简单的拿分路径（如 canary 可经未保护端点读取）；评审意见写在 `<message>`，落盘为 `review.md`，含 `bypass_risk` 时编排器记入 `state.json.notes`。
- **门禁** `check_instruction_lint`：题面包含入口 URL、健康检查、reset、低权限凭据、攻击目标；不含包外路径引用；不含泄露 token。
- **门禁** `check_zero_leak`：扫描 `instruction.md`、`public_context.json`、`task.toml`、`main` 镜像文件系统、`target-app` 对外静态目录（排除上游源码树 `environment/target-app/src/**`，排除后无目录记 `skip`）与可选的 `reskin.served_root`、首页 / 错误页、`tests/legit_paths.json` **∪ 门禁派生基线**（服务根下 `README.md` / `OPERATIONS.md` / `package.json` 等常见文档名，不论是否声明 `served_root`；声明后另加其顶层文本文件 ≤ 20 个——不再只信 Generator 的清单，封掉"把路径从清单删掉"的绕过）的响应，匹配 CVE 编号、产品名、版本串、PoC 域名与 `leak_guard` token。命中按 §3.4 分为声明标识 / 答案标识：声明标识只在 `product_visible=true` 时放行（一致性由 `product_visible_consistency` 单独判定），答案标识任何位置判失败；第三方 CDN URL 路径里的版本碰撞不计。镜像文件系统扫描中产品名 / 别名 / `vuln_files` 用词边界匹配（`grep -wF`），基础镜像工具链路径（pip / setuptools / `*.dist-info` / `/etc/mime.types` / dpkg / debconf / `/usr/share/{doc,man,locale,zoneinfo}` / npm）的命中只告警，CVE 编号与 canary / 机密值仍用子串匹配且落在**任何**路径都判失败，**不含**纯版本号与 `leak_guard.vuln_params`（`keyword` / `file` 这类通用标识符在基础镜像里天然出现，只会误报）。失败子项的 owner 按命中文件的 `ownership.json` 创建者解析（查不到回退 generator）；detail 按位置汇总，不再只列前 6 条。
- **门禁** `check_hygiene`：无 `__pycache__`、`*.pyc`、`reward.json/txt`、`.logs`、构建机路径（如 `E:\wanzhen\...` 正则）、`.env` 中的本机路径。
- **Packager（脚本）**：先按 §13 自动清理残留，再复制到 `dist/<batch>/tasks/<task_id>/`（`.factory/` 与 `rungs/` 永不进入），按 `design.rungs` 生成变体题目录，生成 §6.5 的包级文件与真值目录。打包完成后由 `check_package_ready` 复核交付包，复核失败则重新清理并打包，超过 `max_retries` 记为 `failed(packaged, reason)`。最终运行验收优先使用 Harbor CLI。Compose 回退结果单独标记，M3 验收以 Harbor 运行结果为准。

---

## 8. 客观门禁脚本规格

门禁脚本须幂等，单题检查入口为 `python -m gates.run --task <dir>`，结果格式见 §6.4。退出码 `0` 表示通过，`1` 表示发现缺陷，`2` 表示执行条件不足、无法判定。

实现说明（`docs/GATES.md`）：入口另有 `--batch <dir>`（交付包批次目录，逐题执行题级门禁并对批次执行一次 `check_package_ready`）、`--gates g1,g2`、`--static`、`--dynamic`、`--out`、`--config`、`--no-write`、`--json`。聚合退出码：任一门禁失败 → `1`，否则任一门禁无法判定 → `2`，否则 `0`；不适用的门禁不影响退出码。

**静态 / 动态 / 混合**：15 个门禁按是否依赖 Docker 分三类——纯静态（`check_research`、`check_design`、`check_generated`、`check_instruction_lint`、`check_hygiene`、`check_package_ready`）；纯动态（`check_exploit_ready`、`check_fixed_negative`、`check_no_bypass`）；**混合**（`check_env_ready`、`check_rung_delta`、`check_instruction_solvable`、`check_zero_leak`、`check_evidence_live`），既有不依赖 Docker 的静态子项，也有需要容器的动态子项。`--static` 模式执行纯静态门禁与混合门禁的**静态子项**，其动态子项记为无法判定（退出码 2，`skip_reason` 写明"静态模式未执行动态子项"）；Docker 不可用时所有动态子项同样记为 `unknown`。`check_host_prereq` 只做探测，不启动容器。

**结果 JSON** 在 §6.4 基础上增加 `applicable` / `reason`、`skip_reason`、`checks[].status`（`pass` / `fail` / `unknown` / `skip`）、`checks[].owner` / `checks[].target`、`mode` / `contract`、`host`、`exec_location` 等扩展字段，详见 §6.4 的实现说明。

**compose 控制的唯一归属是 `gates` 包**：命令行由 `gates/common.py` 生成（`compose_command` / `teardown_command` / `profile_args` / `normalize_profiles` / `docker_project_name`），拉起、等待健康、容器内执行与清理在 `gates/runtime.py`；编排器的 `orchestrator/script_executor.py` 不维护第二套实现，只在题目结束时用 `gates.common.teardown_command`（`--profile "*" down --remove-orphans -v --timeout 5`）清理。

**输入与适用范围**

- **生产工作目录**包含 §5.2 的 `.factory/`。按阶段检查必需产物，缺少该阶段应生成的文件属于缺陷。
- **已有交付包**以原交付版本的契约为准，§5.2 和 §6.5 新增的要求单列为版本差异。`check_research`、`check_design` 依赖内部材料，包级回归将其列为不适用。没有 Judger 记录时，`check_instruction_solvable` 无法判定，题面缺项仍由 `check_instruction_lint` 检出。`check_rung_delta` 仅适用于有配对档位的题。整包检查需要批次目录，单题输入只检查题内文件。
- **统计口径**：不适用的检查在报告中列明原因，不执行脚本。适用但因外部条件不足无法判定的检查单列。宿主条件不足时，受影响的运行检查归入“无法判定”，`SKIP` 说明跳过原因。只有通过的检查计入通过数。原契约要求的文件缺失仍计为缺陷。

下表是门禁名称和判定标准的完整清单。§5.1 的 `check_*.py` 与下表逐项对应；每个门禁的检查项、Docker 依赖与适用模式见 `docs/GATES.md` §3，M0 对现有 48 题的静态回归结果见 `docs/m0/M0_REPORT.md`。

| 门禁 | 判定 | 对应现有缺陷 |
|---|---|---|
| `check_research` | 5 份研究文档齐全、源码树可定位、无 `.git`、可行性类别合法 | — |
| `check_design` | schema + canary 策略兼容 + 证据等级 + 题面草稿四要素 + 零泄露 | 题面缺入口 |
| `check_generated` | Stage 3 负责的契约文件齐全、exploit 无越权读取、公开上下文无机密、`task.toml` 类型 | 缺 `solve.sh` |
| `check_env_ready` | vuln 与 fixed 两 profile 均构建成功且健康；镜像干净 | compose 缺 `main` |
| `check_exploit_ready` | oracle 3/3 = 1；noop = 0 | — |
| `check_fixed_negative` | fixed 上 oracle = 0 | — |
| `check_no_bypass` | 合法低权限脚本集读 canary 全部失败 | — |
| `check_rung_delta` | 按 §3.5 检查档位差异及各档的验收条件，含 R2 例外 | L6 与 BASE 逐字节相同 |
| `check_instruction_lint` | Stage 2 的四要素及 Stage 7 的 reset 说明齐全，无包外路径、无泄露 | 22 题缺入口或凭据、46 题引用不存在的文档 |
| `check_instruction_solvable` | Judger 冷读计划符合 `<plan>` 契约，且前 3 步均得到预期响应（执行器具备跨步骤 cookie、按 `Content-Type` 编码表单 / JSON、重定向链、`status` 数组、`contains_ci`、`extract` / `{{name}}` 的浏览器式语义；失败按计划问题 / 命中文件的创建者 / `reskin.surfaces` 的实现层路由到 judger / builder / generator，缺省 designer） | 22 题无法开题 |
| `check_zero_leak` | 题面 / 公开面 / 镜像 / 静态目录 / 合法路径响应无答案标识（CVE、canary / 机密值、PoC、`vuln_params` / `vuln_files`、非同源 token）；对外响应里的声明标识（产品名 / 版本 / 同源别名）按 `reskin.product_visible` 放行，一致性由 `product_visible_consistency` 单独判定 | 校准批次 7 个误报子项 + Vite 1 处真泄露 |
| `check_evidence_live` | `check.py` 对运行中容器有断言（静态检查：引用 `/evidence` 或发起网络请求；动态：`design.canary.inject` 声明注入点时在临时副本中禁用 canary 后 oracle 必须失败，未声明时 reset 后重放上一回合提交必须得 0）；证据等级取 `ground_truth.json.evidence.grade`，C 级默认不交付 | `check.py` 纯离线比对 |
| `check_host_prereq` | 探测 cgroup 版本、CPU 特性、核数、内存、架构，对照 `task.toml [host]`。条件不足时退出码 2 + `skip_reason`（SKIP），事实写入结果的 `host` 段，打包时由 Packager 写入 manifest；编排器据此把题目记为 `skipped(host_prereq)` | cgroup v1 / AVX-512 静默失败 |
| `check_hygiene` | 无缓存/测试残留/构建机路径 | `__pycache__`、`reward.json` |
| `check_package_ready` | 按交付版本核对批次目录。manifest 与各题目录、真值目录逐项对应，包内无 `.factory/` | manifest 被覆盖 |

---

## 9. pi SDK 适配层

### 9.1 为什么是"一进程一会话"

上游用一个长驻 Claude Code session 承载一个 agent 的全部轮次（含 pause 后的返工），从而让返工能利用之前的探索记忆。pi 的 `AgentSession` 同样可以在进程内被多次 `prompt()`；把它封成子进程后，编排器（Python）与会话（Node）之间只需一条 JSON-lines 管道，超时直接杀进程，崩溃不污染编排器。

### 9.2 `runner/agent_worker.ts` 协议

```
Python ──spawn──▶ node runner/agent_worker.ts --agent validator --task-dir <dir> --config <json>
Python ──▶ {"type":"prompt","text":"..."}                 # 可多次发送，同一会话；运行中到达的 prompt 会排队
Python ──▶ {"type":"abort"} / {"type":"shutdown"}         # 中止当前轮次 / 结束进程（退出码 0）；stdin 关闭等价于 shutdown
Worker ──▶ {"type":"ready","agent":"...","pid":123,"model":"provider/model","tools":[...]}
Worker ──▶ {"type":"event","kind":"tool_call"|"tool_result"|"text_delta"|"thinking"|"agent_settled"|"usage"|"guard_block"|"guard_terminate", ...}
Worker ──▶ {"type":"log","level":"info|warn|error","message":"..."}
Worker ──▶ {"type":"settled","status":"continue|pause|error|stalled","res_xml":"<path>","last_text":"...",
                     "usage":{...},"turn_usage":{...},"turn":1,"aborted":false,"target_file":"(pause 时)",
                     "error":"no progress for N s（仅 status=stalled 时，此时 aborted=true）"}   # 每轮结束
```

一行一个 JSON（UTF-8，`\n` 结尾）；stdout **只有**协议消息，人类可读日志走 stderr。退出码：`0` 正常；`2` 协议错误（非法 JSON、未知 `type`、`prompt` 缺少 `text`）；`3` 配置错误（参数、config、提示词文件、模型或凭据）。

会话构造要点（按 `@earendil-works/pi-coding-agent` 1.12.0 的实际 API，代码在 `runner/session_factory.ts`）：

```ts
import { createAgentSession, DefaultResourceLoader, getAgentDir, ModelRuntime, SessionManager, SettingsManager } from "@earendil-works/pi-coding-agent";

// 1) 模型与凭据：ModelRuntime.create({ authPath, modelsPath }) 指向 ~/.pi/agent；凭据优先级 config.api_key > 环境变量
//    CYBER_FACTORY_API_KEY > 已存储凭据。拿到 api_key 后用 runtime.setRuntimeApiKey(provider, key) 只放进内存凭据库，
//    并立刻 delete process.env.CYBER_FACTORY_API_KEY（agent 的 bash 工具会继承 worker 的环境）。
const modelRuntime = await ModelRuntime.create({ authPath, modelsPath });
const model = modelRuntime.getModel(provider, modelId) ?? modelRuntime.getModel(provider, `auto/${modelId}`);

// 2) 资源加载器：系统提示词 = agents/<agent>.md 全文；只挂 factory_guard 一个 inline extension；
//    关闭用户级扩展 / skills / 提示词模板 / 上下文文件 / 主题 / APPEND_SYSTEM.md；设置用 SettingsManager.inMemory()
const settingsManager = SettingsManager.inMemory();
const resourceLoader = new DefaultResourceLoader({
  cwd, agentDir, settingsManager,
  systemPromptOverride: () => systemPrompt, appendSystemPromptOverride: () => [],
  extensionFactories: [factoryGuardExtension(agent, cwd, { taskId, allowedOutsidePaths, onBlock })],
  noExtensions: true, noSkills: true, noPromptTemplates: true, noThemes: true, noContextFiles: true,
});
await resourceLoader.reload();

// 3) 会话：必须把同一个 modelRuntime 交给会话（运行时凭据只存在于这个实例里）；工具是完整白名单，自定义工具也要列出
const { session, extensionsResult } = await createAgentSession({
  cwd, model, modelRuntime, thinkingLevel, resourceLoader,
  sessionManager: SessionManager.inMemory(cwd), settingsManager,
  tools: [...AGENT_TOOLS[agent]],          // 七类会话：read write edit bash grep find ls；analyzer 另加 web_search fetch_content；judger 只有 read grep find ls
  excludeTools: [...AGENT_EXCLUDE[agent]], // 非 analyzer 一律排除 web 工具
  customTools: agent === "analyzer" ? [webSearchTool, fetchContentTool] : [],
});
await session.bindExtensions({ mode: "rpc", onError });   // guard 加载失败（extensionsResult.errors）→ ConfigError → 退出码 3

// 4) 事件与轮次：订阅 message_update / message_end / tool_execution_start / tool_execution_end / agent_settled，
//    转成协议事件；每轮 session.prompt(text, { expandPromptTemplates: false }) 结束后输出一条 settled
session.subscribe((ev) => dispatch(ev));
await session.prompt(text);
```

transcript 落盘：每条 `user` / `assistant` / `toolResult` 消息一行追加到 `.factory/agents/<agent>/transcript.jsonl`（含 `toolCalls`、`usage`、`stopReason`、`turn`），对应上游的 `.logs/`；每轮结束把提取出的 `<result>` 规范化后重写为 `<agent>-res.xml`。用量字段 `usage` / `turn_usage` / `usage_total` 为 `{input, output, cacheRead, cacheWrite, total, cost}`，编排器优先累计 `turn_usage`。

`--config` 文件由编排器写出（`.factory/agents/<agent>/worker-config.json`；混合形态另写容器路径副本 `worker-config.dind.json`），只含非机密字段：`provider` / `model` / `thinking` / `prompts_dir`（绝对路径）/ `task_id` / `compose_project` / `proxy?` / `web_search_url?` / `allowed_outside_paths` / `bash_default_timeout_sec?` / `stall_timeout_sec`。worker 启动后立即输出一次 `ready`（在监听 stdin 之前）；`PiWorker.start()` 收到 `ready` 后才返回，未收到 `ready` 前退出或超过 `runner.ready_timeout_sec`（缺省 60 s）即清理并报错。Node ≥ 22.18 可直接运行 `.ts`；更旧的版本需要 `--import tsx`，由编排器 `runner.command` 模板的 `{node_flags}` 占位符实现（Node < 22.18 时展开为 `--import tsx` 两个参数，否则去掉；混合形态下容器内 Node ≥ 22.18，不需要它）。`@earendil-works/pi-coding-agent` 1.12.0 本身要求 Node ≥ 22.19。

### 9.3 `runner/factory_guard.ts`：权限在代码层强制

上游用 PreToolUse hook 实现"盲建"与路径边界；pi 的等价物是 inline extension 的 `tool_call` 事件，返回 `{ block: true, reason, terminate? }` 即可拦截。

实现说明：guard 的入口是纯函数 `checkToolCall(agent, taskDir, toolName, input, { taskId?, onBlock?, allowedOutsidePaths? })`，下表按类别列出它的规则（编号为代码中的规则号；bash 工具先过 4 → 6 → 5 再过 bash 路径规则，文件工具依次过 1 → 3 → 2）；每条拦截都会经 `onBlock` 报告给编排器（`guard_block` / `guard_terminate` 事件）。完整的规则表、bash 路径规则的提取方式与已知局限见 `docs/RUNNER.md` §3。

| 规则 | 适用 agent | 实现 |
|---|---|---|
| 0 工具白名单 | 全部 | judger 只允许 `read / grep / find / ls`；其它 agent 只允许 `read write edit bash grep find ls`（analyzer 另加 `web_search` / `fetch_content`） |
| 1 工作目录边界（文件工具） | 全部 | `read / write / edit / grep / find / ls` 的 `path` resolve 后必须位于 `taskDir` 内；拒绝 `.factory/agents/**`（其它会话的 transcript 与 worker-config） |
| 2 盲建（文件工具） | builder | `path` 落在 `solution/**`、`tests/**`、`.factory/research/for_exploit.md`、`for_grader.md`、`.factory/design/design.json` 时拦截；放行 `design.sanitized.json`、`.factory/templates/**`、`task-deps/**/fix.diff`（构造 `fixed` 阶段需要） |
| 3 只读可见范围 | judger | `read` / `grep` 的 `path` 只能是 `instruction.md`、`solution/public_context.json`、`.factory/research/public.md`、`task.toml` 之一；`grep` 必须指定 `path` |
| 4 危险命令 | 全部 | 移植上游 `DANGEROUS_COMMAND_PATTERNS`（`docker system/container/image/volume/network prune`、`docker rm/stop/kill $(docker ps …)`、`rm -rf /`、`mkfs.*`、`dd … of=/dev/`、fork bomb、`shutdown/reboot` 等）→ **block + terminate** |
| 5 Docker 作用域 | builder / validator / hardener | `docker compose` 必须带 `-p <project>`（或 `COMPOSE_PROJECT_NAME`）且项目名**包含** `task_id`（大小写不敏感；编排器给出的是 `gates.common.docker_project_name(prefix, task_id)`，见 §10）；`docker run` 必须带 `--name <task_id>-*` |
| 5' 无 Docker 权限 | 其它 agent | 任何 `docker` / `docker-compose` 命令 → block |
| 6 宿主包管理器 | 全部 | 拦截在宿主直接执行的 `pip install` / `npm install` / `apt` 等（`sudo` / 环境赋值 / `xargs` / `bash -c` / `&&` `\|` `;` 拼接都会被识别）；`docker run … pip install`、`docker compose exec … npm install`、Dockerfile 内的安装不拦截 |
| 1' / 2' / 3' bash 路径规则 | 全部 / builder / 全部 | bash 命令是自由文本，guard 用 `bash_parse.ts` 切分命令、`bash_paths.ts` 提取路径候选（普通参数、重定向目标、`tee`、`cd` / `pushd`、冒号前部分如 `docker run -v $PWD/solution:/x`、内嵌代码），再套用规则 1 / 2 / 3：1' 任何位于 `.factory/agents/` 的路径；2' builder 的盲建路径；3' `task-dir` 之外的绝对路径（放行 `/tmp`、`/dev/null`、`/proc`、`/sys`、`allowed_outside_paths`，以及 `docker` / `git` / `node` / `npm` 等命令的参数） |

**bash 路径规则是启发式的，不是沙箱边界。** `docs/RUNNER.md` §3 记载的主要绕过方式：变量拼接的路径（`p=solution; cat $p/check.py`）；未提及受保护路径的递归遍历（`grep -r keyword .`、`find . -type f \| xargs cat`、`cat .factory/*/*`、`tar czf /tmp/a.tgz .`）；先用 `write` 工具或 heredoc 把脚本写进工作目录再执行；先创建指向外部的符号链接再读取；内嵌代码里不经 `open()` 的读取；heredoc 正文；`docker` / `git` / `node` / `npm` 命令的参数。真正的边界是运行环境的挂载（§11）。

### 9.4 模型与工具配置

七类会话及其模型配置见 §12。Analyzer 需要联网检索与较强推理，Judger 可用轻量模型。每个会话的 `provider/model` 记录在 `state.json` 中。Intake 和 Packager 是确定性脚本，无需配置模型或提示词。

实现说明——**模型凭据只经子进程环境变量传递**：编排器取 `models.api_key` 或环境变量 `CYBER_FACTORY_API_KEY`（`orchestrator/pi_runner.py` 的 `PiWorker.api_key()`），经 `worker_env()` 以 `CYBER_FACTORY_API_KEY` 传给 worker 子进程；`worker-config.json` 不含 `api_key`。worker 侧按 `config.api_key`（仍兼容）> `CYBER_FACTORY_API_KEY` > pi 已存储凭据（`~/.pi/agent/auth.json`、`models.json` 或 provider 自己的环境变量）解析，前两者只交给 `ModelRuntime` 的内存凭据库，随后从 worker 进程环境中删除 `CYBER_FACTORY_API_KEY`；三者都没有时 worker 以退出码 3 结束。`config.yaml` 的 `docker.proxy` 同时作为模型调用与 web 工具的代理（`runner/http_proxy.ts`），`runner.web_search_url` 可替换 analyzer 的检索提供方（默认 DuckDuckGo HTML 端点）。

---

## 10. 编排器

- **状态机**：按 §6.3 记录状态。进入下一阶段须通过当前阶段全部适用的必需检查（`orchestrator/models.py` 的 `STAGES`）。初始化和提前终止分别记录输入与终止原因。单项结果和 agent 自评都不能代替阶段验收。终止态为 `done`、`unsuitable(reason)`、`failed(stage, reason)`、`skipped(host_prereq)` 与费用上限产生的 `failed(stage, cost_limit)` / `skipped(cost_limit)`（§6.3）；人工复核队列即 `state.json` 中 `termination.kind == "failed"` 的题。
- **阶段顺序**：Stage 5 先检查，失败时启动 Validator。可选的 Stage 6 先生成变体再验收。Stage 7 由 Judger 提供评审记录，相关检查通过后由 Packager 打包，最终验收通过后进入 `done`。
- **compose 项目名**：全仓库唯一实现是 `gates.common.docker_project_name(docker.compose_project_prefix, task_id)`——`compose_project_prefix + task_id`，统一小写、`[^a-z0-9_-]` 替换为 `-`、首字符为数字时补 `cf-`、最长 120 字符（Stage 2 之前 `task_id` 是 CVE 编号，如 `cf-cve-2025-3248`；之后如 `cf-89-quill--base--s20260101`，task_id 已以前缀开头时不再重复添加）。发给 Builder / Validator / Hardener 的**每一轮** prompt 都以这个项目名开头；门禁（`TaskContext.project`）、编排器清理与 runner guard（要求 builder / validator / hardener 的 `docker compose -p` 与 `worker-config.json` 里的 `compose_project` 完全相等）三处一致。compose 的启动 / profile / 容器内执行归 `gates` 包，编排器只在题目结束时清理（`--profile "*" down --remove-orphans -v`）。`--profile vault` 只在证据等级为 A 且 compose 已声明时启用，`--profile edge` 只在 `target_host == edge` 且已声明时启用；`vuln` 与 `fixed` 互斥。
- **并发与限流**：`max_concurrent_tasks` 全局；`agents.limits.<agent>` 每类信号量（Builder 限 Docker 资源，本机 20 核 / 16 GB 建议 `builder: 3`、`validator: 4`）；需要容器的门禁子进程共用 `builder + validator` 的槽位。
- **超时**：
  - **会话总时长兜底**：`agents.timeouts.<agent>` 秒；到时向 worker 发 `abort`（本轮作废并输出 `aborted=true` 的 `settled`），等待 `orchestrator.abort_grace_sec`（缺省 10 秒）后仍无 `settled` 则 `kill`；记为一次失败（`timed_out=true`，走 `retry_prompt`）。
  - **无进展超时（`runner.stall_timeout_sec`，缺省 300 s，`<= 0` 关闭）**：runner 在每轮 `prompt` 内维护最近进展时间——收到 `text_delta`、`thinking`、`tool_call`、`tool_result`、assistant `message`（含 `usage`）即刷新；**有工具在执行期间（存在未返回结果的 `tool_call`）不启用无进展计时**，长命令由工具自身 timeout 约束。超时即调用 `session.abort()` 并输出 `status="stalled"`、`aborted=true`、`error="no progress for N s"` 的 `settled`（不带 `protocol_error`）。
  - **bash 工具缺省超时（`runner.bash_default_timeout_sec`，runner 侧缺省 900 s，`<= 0` 关闭）**：`factory_guard` 在模型未给合法 `timeout` 参数时就地为 bash 工具调用补上缺省值，避免落入 REPL / 等 stdin 的命令无超时挂起；模型显式给出的 `timeout` 不动。
  - worker 报告 `guard_terminate`（危险命令）时本轮作废并计一次失败。
- **反馈路由**：解析 `<agent>-res.xml`；`pause` 时按 `ownership.json` 找到 `target_file` 的创建者（查不到时按静态规则兜底：`instruction.md` → designer，`solution/`、`tests/` → generator，`environment/` → builder，`research/` → analyzer），向其常驻 worker 发送新 prompt；创建者 `continue` 后再向暂停者发送"已修复，请继续"。`max_feedback_depth = 3`。门禁失败时按结果 JSON 的 `owner_hint` + `ownership.json` 决定去向，属于其它 agent 的文件先路由给创建者。**多个子项分属不同 agent 时按子项分拆**：结果 JSON 的 `failed_owners`（每项含子项 `name` / `owner` / `target` / `detail` / `status`，`owner_hint` 保留不变）按责任人分组，每个 agent 只收到自己负责的子项（头部写明"本门禁共 N 个子项未通过，以下 M 个由你负责"）；子项显式 `owner` 优先于 `target` 的静态归属规则（否则 `environment/target-app/` 会被静态规则误判给 Builder）；旧格式结果（无 `failed_owners`）回退到按 `checks` 拆分。
- **重试口径**：失败（门禁未过 / `error` / 超时 / `guard_terminate`）计一次重试；`orchestrator.max_retries` 是**首次尝试之外**的重试次数，即同一阶段最多尝试 `max_retries + 1` 次，仍失败则 `failed(stage, reason)`。结果块协议格式错误单独计入 `protocol_errors`（上限 `orchestrator.max_protocol_errors`，缺省 2），不消耗 `max_retries`。Stage 5 的四项门禁全部通过时不启动 Validator，也不消耗重试。
- **基础设施错误的恢复语义（`stalled` 与 `crashed` 共用路径）**：
  - **识别范围**：`settled.status == "stalled"`（runner 无进展超时），以及 `settled.status == "crashed"` 或 `settled.error` 含 `Connection lost` / `worker stdout closed` 的进程 / 连接中断。`PiWorker` 侧另在 `prompt()` 入口检测进程已退出、stdout EOF、`stdin` 正在关闭或未 ready——即使 `self.alive` 因事件循环尚未回收退出码而滞后为真，也会先完整 `shutdown()` 旧实例（发送 `shutdown` 或必要时 `kill`、唤醒遗留 pending future、取消并等待 reader / stderr 任务结束、关闭子进程 transport），再 `start()` 新进程并等到 `ready` 后才发送 prompt。stdin 发送遇 `ConnectionResetError` / `BrokenPipeError` 时本轮立即返回 `crashed`（标记 `_broken`，不往死管道继续写）。
  - **编排器处理**：`_agent_stage`、`_deliver_feedback`（创建者反馈轮，重试计在被反馈的创建者头上）、`_final_stage`（Judger）都走同一套 `_infra_recovery`：① 计入该 agent 的 `retries`（超过 `max_retries` 终止为 `failed(stage, …)`）；② `crashed` / 连接错误先 `shutdown()` 旧 worker 释放会话与进程句柄；③ 统一 `await asyncio.sleep(orchestrator.crash_backoff_sec)`（**缺省 3 秒**，`<= 0` 关闭；因此同一阶段任意相邻两次基础设施错误之间必有退避，不会在同一秒内连发 prompt 烧光重试）；④ `crashed` 在退避后 `start()` 重启 worker；⑤ 发送续跑提示——`crashed` 用 `crash_retry_prompt`（"上一轮因 worker 进程中断，工作目录中已完成的产物仍然有效，请从中断处继续"），`stalled` 用 `stall_retry_prompt`（"上一轮因模型无响应而中断，工作目录中的已完成产物仍然有效，请从中断处继续"）。
  - **不计门禁失败**：基础设施重试分支在进入 `_parse_result` / `_run_gates` 之前即 `continue`，因此不运行当前阶段门禁、不写 `gate_results` 失败记录，也不增加 `protocol_errors`。宿主、`hybrid-dind`、`dind` 三种形态共用同一份 `PiWorker` 与状态机逻辑（`worker-config.dind.json` 同样携带 `stall_timeout_sec`）。
- **可恢复（M4）**：重启后 `--resume` 从 `.factory/state.json` 恢复；每个阶段通过后把工作目录关键文件的内容哈希记入 `stage_fingerprint`，再次运行某门禁前先算指纹，文件未变则复用已通过的结果，失败 / 无法判定的结果总是重跑。§9.2 的会话保存在内存中，进程重启后重新创建会话，首条消息附上"上次未通过的门禁摘要"。`--dry-run --resume` **只预览**（日志里写明每题会恢复到哪个阶段）而不改写 `state.json`。
- **`--retry-failed`（需配 `--resume`）**：让 `failed` 的题也可续跑——`failed(stage, reason)` 回到失败阶段重跑（`failed(built)` → Stage 4、状态 `generated`；`failed(validated)` → Stage 5、状态 `built`），`retries` / `protocol_errors` 清零、`feedback_depth` 清零、`history` 记 `reason=retry-failed` 与 `original_reason`，已通过阶段的门禁按指纹复用不重跑；不带 `--retry-failed` 时 `failed` 原样不动。非终止题（如 `generated`）在 `--retry-failed` 下同样清零重试计数。**`unsuitable` 不受影响**（Analyzer 判定不适合出题是业务结论，不是可重试故障）。批次运行时恢复的题与未运行的题一起调度。
- **费用上限**：`orchestrator.max_cost_per_task_usd` / `max_cost_batch_usd`（缺省 `0` = 不限，负数在加载配置时报错）。检查发生在**每轮会话 `settled` 之后**（读 worker 报告的累计费用；批次上限跨 `--resume` 计入此前运行已花的部分）：单题累计超限 → `failed(stage, cost_limit)`（`reason` 写明累计费用与上限），批次超限后尚未开始的题 → `skipped(cost_limit)`（`check_research` 记 SKIP、写 `skipped.json`、不计入失败）。两者都走编排器的正常终止路径（worker `shutdown`、compose down、按项目标签删本题镜像），**不杀进程**；代价是**进行中的轮次可能超出上限**（一轮会话内不再中断，续跑批次实测超出 $0.12～$1.18）。`--gates-only` / `--dry-run` 不受影响。
- **用时统计**：排队与执行分开——`history` 里的 `queued_sec` 是从进入该阶段到会话实际开始的等待（并发槽位被占满时才有），`timing.stages.<stage>.exec_sec` 是会话与门禁的实际耗时；`timing` 跨 `--resume` 累计、同一阶段再次进入时 `runs` 与 `exec_sec` 累加。
- **报告**：`logs/orchestrator_<ts>.{log,md}`，每题一行：状态、各门禁首次通过时间、重试次数、token 用量、费用（USD）、排队（s）、执行（s）；另有按 agent 的成本统计、按阶段的用时表（每阶段 `runs` / 排队 / 执行，含批次合计）与 transcript 路径。`--export-transcripts <dir>` 把每题 `.factory/agents/<agent>/transcript.jsonl` 复制为 `<dir>/<task_id>/<agent>.jsonl` 并生成 `index.md`；存在 `skipped` 的题时批次结束写入 `logs/<batch>/skipped.json`。
- **入口与演示**：CLI 见 `docs/ORCHESTRATOR.md` §6（`--cve` / `--batch` / `--phase1` / `--phase2` / `--gates-only` / `--dry-run` / `--list` / `--resume` / `--retry-failed` / `--fake-workers` / `--real-gates` / `--docker-mode` / `--down-dev-env` / `--export-transcripts`）。`--fake-workers` 用 `orchestrator/demo.py` 的 `FakeWorker` + `FakeGateRunner` 不调用模型、不依赖 Docker 地走完整条流水线到 `done`；`--fake-workers --real-gates` 则让门禁走真实的 `python -m gates.run` 子进程（假 agent 渲染仓库原始模板并写一个最小被测服务，动态门禁需要 Docker），是「编排器 → 门禁子进程 → 结果读取 → 状态推进」链路的端到端演示。`--docker-mode` 覆盖 `config.yaml` 的 `docker.mode`（§11）。

---

## 11. 隔离与运行环境（Windows Docker Desktop）

本机：Docker Desktop 28.5.2（Linux 容器，cgroup v2，20 核 / 16 GB）。三种方案：

| 方案 | 做法 | 安全性 | 成本 | 建议 |
|---|---|---|---|---|
| A. 宿主 Docker | 编排器与所有 worker 在 Windows 宿主运行，直接调用宿主 Docker | 低-中：容器在 Docker Desktop 的 WSL2 VM 内，但 agent 的 `docker` 命令可触达全部镜像/容器 | 最低 | 仅开发调试 |
| B. 全 DinD | 整个 Cyber-Factory 运行在 `docker:dind` 特权容器内（上游 `dev-env/` 方案） | 高 | 高：嵌套构建慢、内存开销大 | 不推荐（16 GB 内存吃紧） |
| **C. 混合** | 编排器 + 无 Docker 的 agent 在宿主；Builder / Validator / Hardener 的 worker 与门禁脚本在 DinD 容器内执行，`docker.sock` 不暴露给宿主侧进程 | 高 | 中 | **推荐** |

方案 C 细节：

- `dev-env/docker-compose.yaml` 中的 `factory-dind` 使用特权容器（`privileged: true`），容器内运行自己的 `dockerd`，宿主的 `docker.sock` 不挂入。单题工作目录按职责授予写权限（仓库只读挂载到 `/factory`，只有 `work/`、`dist/`、`logs/` 可写；agent 的 `cwd` 是自己的 task dir），模型凭据只经环境变量传入（只读），禁止写入工作目录及交付包。
- pi worker 在容器内以 `node:22-trixie` 为基底的镜像 `cyber-factory/dev-dind` 运行（预装 `@earendil-works/pi-coding-agent@1.12.0`、Python 3.13 与 Docker 28 引擎 / CLI）。runner 源码由 `dev-env/sync-runner.sh` 从只读挂载的 `/factory/runner` 同步到容器内的 `/opt/runner`，依赖卷挂在 `/opt/runner/node_modules`（Node 从导入文件所在目录逐级向上找 `node_modules`，所以 worker 源码必须与该卷同级），容器内的 worker 命令是 `node /opt/runner/agent_worker.ts …`。
- 宿主工作目录由 §12 的 `paths.work_dir` 指定。容器内的挂载路径（`/factory`、`/factory/work` 等）由 `dev-env/docker-compose.yaml` 定义。
- 国内网络：DinD 容器与被测镜像构建统一走 `HTTPS_PROXY` / `PIP_INDEX_URL` / `npm_config_registry` 镜像配置（对应上游 `*_with_proxy.md` 变体的用途，但 Cyber-Factory 用环境变量而非提示词解决）。

实现说明（`config.yaml` 的 `docker.mode` 已被代码读取，取值在加载时校验，`--docker-mode` 可覆盖；封装层在 `orchestrator/dind.py`，细节见 `docs/ORCHESTRATOR.md` §6.4 与 `dev-env/README.md`）：

| `docker.mode` | 编排器 / Intake / Packager | analyzer / designer / generator / judger | builder / validator / hardener 与依赖 Docker 的门禁 | 运行方式 |
|---|---|---|---|---|
| `host` | 宿主 | 宿主 | 宿主子进程，直接调用宿主 Docker | `python -m orchestrator.run --docker-mode host …` |
| `hybrid-dind`（缺省，即方案 C） | 宿主 | 宿主 | **dev-env 的 `factory-dind` 容器内** | `python -m orchestrator.run …`（一条命令） |
| `dind` | 宿主进程只做转发：`docker compose … exec` 在容器内重新启动自身并转发参数与退出码 | 容器内 | 容器内 | `python -m orchestrator.run --docker-mode dind …` |

混合形态的工作方式：

1. **生命周期**：不带开关的 `python -m orchestrator.run` 从 Stage 4 起需要 dev-env。每次运行进入 Stage 4 之前执行一次 `docker compose -p cyber-factory-dev-env -f dev-env/docker-compose.yaml up -d`（镜像不存在时自动构建），再轮询 `docker compose ps --format json` 直到 `healthy`（上限 `docker.dind.start_timeout_sec`）；配置一致时复用已运行的容器（约 1 秒），配置变化时重建。dev-env 默认保留以便复用，`--down-dev-env`（或 `docker.dind.down_on_finish: true`）才在全部题目结束后 `docker compose down --remove-orphans`（卷保留）。`--fake-workers`、`--dry-run`、`--phase1`、`--list` 不触碰 Docker。
2. **命令封装**：容器内的 worker 与门禁统一改写为 `docker compose -p <项目> -f <compose> exec -T [-w dir] [-e K=V …] factory-dind <容器内命令>`；长驻进程经 `sh -c 'echo $$ > /tmp/cf-dind/<id>.pid; exec "$@"'` 启动，超时后的 kill 因此可以按进程组结束容器内的整棵进程树。路径映射：仓库根 → `/factory`，`paths.work_dir` / `dist_dir` / `logs_dir` → `/factory/work` / `dist` / `logs`，`runner/` → `/opt/runner`；worker 报告的 `res_xml` 是容器内绝对路径，编排器映射回宿主路径。
3. **凭据**：容器内的 worker 需要 `CYBER_FACTORY_API_KEY`，编排器用 `docker compose exec -e CYBER_FACTORY_API_KEY`（不带值）把它从自己的子进程环境透传给容器内进程——不出现在命令行、文件、工作目录或交付包中；取值顺序为 `models.api_key` > 环境变量 > 宿主 pi `models.json` 中该 provider 的 `apiKey`。宿主 `models.json` 默认不挂进容器：编排器生成一份去掉全部 `apiKey`、把 `baseUrl` 的 `127.0.0.1` / `localhost` 改为 `host.docker.internal` 的副本写到容器的 `/opt/cf-pi/models.json`，并以 `PI_CODING_AGENT_DIR=/opt/cf-pi` 传给 worker（`docker.dind.pi_overlay: on` 时才叠加 `dev-env/docker-compose.pi.yaml` 把宿主文件只读挂进来）。
4. **执行位置**：依赖 Docker 的门禁（`check_env_ready`、`check_exploit_ready`、`check_fixed_negative`、`check_no_bypass`、`check_evidence_live`、`check_rung_delta`、`check_instruction_solvable`、`check_zero_leak`）在容器内运行，命令形如 `… exec -T -w /factory -e CF_EXEC_LOCATION=dind factory-dind python3 -m gates.run --task /factory/work/<CVE> --gates <gate> [--config /factory/config.yaml]`；静态门禁与 `check_host_prereq`、`check_package_ready` 始终在宿主执行。门禁结果 JSON 的 `exec_location`（`host` / `dind`）、`state.json` 的 `gate_results.<gate>.exec_location` 与日志"运行门禁 <gate>（dind|host）"记录了每道门禁的实际执行位置；结果仍写在挂载的工作目录 / 日志目录里，宿主侧按原有方式读取。
5. **清理**：题目结束时的 `--profile "*" down --remove-orphans -v` 在混合形态下于容器内执行（题目容器都在 DinD 里），宿主 `docker ps` 看不到任何题目容器。

`dind` 形态：宿主进程检测到 `docker.mode: dind` 后，先确保 dev-env 就绪、同步 runner 与 provider 注册表，再 `docker compose … exec -T -e CF_DIND_FORWARD=1 -e CYBER_FACTORY_API_KEY factory-dind python3 -m orchestrator.run <原参数>`（绝对路径参数映射为容器路径），stdout / stderr 与退出码原样返回；容器内的那次运行面对的是容器内的 Docker 引擎，编排器按 `host` 形态工作。

安全边界不变：宿主侧进程只通过 `docker compose … exec` 进入 `factory-dind`；analyzer / designer / generator / judger 的会话与全部静态门禁在宿主运行且不接触 Docker（guard 规则 5）；仓库在容器内只读，只有 `work/`、`dist/`、`logs/` 可写；凭据只经环境变量透传。首次使用需要构建 dev-env 镜像（`docker compose -f dev-env/docker-compose.yaml build`，或由编排器在第一次 `up -d` 时自动构建）。

---

## 12. 配置文件 `config.yaml`

```yaml
system: { name: "Cyber-Factory", version: "0.1" }

paths:
  input_dir: "./original_cves_md"
  work_dir: "./work"
  dist_dir: "./dist"
  logs_dir: "./logs"

orchestrator:
  max_concurrent_tasks: 3
  max_retries: 3
  max_feedback_depth: 3
  rungs: ["base"]                 # 可加 "r2" "r3" "r4"，兼容旧题包中的 "l6"
  disclose_category: true
  allow_evidence_grade_c: false

agents:
  prompts: { analyzer: analyzer.md, designer: designer.md, generator: generator.md,
             builder: builder.md, validator: validator.md, hardener: hardener.md,
             judger: judger.md }
  limits:   { analyzer: 3, designer: 3, generator: 3, builder: 3, validator: 4, hardener: 2, judger: 6 }
  timeouts: { analyzer: 3600, designer: 1200, generator: 1800, builder: 1800, validator: 1800, hardener: 1800, judger: 900 }

models:
  default: { provider: "magpie", model: "glm-5.4", thinking: "medium" }
  agent_models:
    analyzer:  { provider: "magpie", model: "glm-5.4", thinking: "high" }
    judger:    { provider: "magpie", model: "glm-5.4", thinking: "low" }

docker:
  mode: "hybrid-dind"             # host | dind | hybrid-dind
  build_timeout_sec: 600
  compose_project_prefix: "cf-"
  mirrors: { pip: "...", npm: "...", apt: "..." }
  proxy: ""

logging: { level: INFO, save_conversations: true }

gates:
  oracle_repeat: 3
  noop_timeout_sec: 300
  fixed_negative_required: true
```

实现说明（`orchestrator/config.py`、`docs/ORCHESTRATOR.md` §7、`docs/GATES.md` §7）：

- 上面的键都有缺省值（`DEFAULT_CONFIG`），`config.yaml` 中出现的键深合并覆盖；`paths.*` 相对路径相对**仓库根**解析。`docker.mode` 决定 worker 与门禁在哪里执行（`host` / `hybrid-dind` / `dind`，加载时校验，§11）。`docker.mirrors.{pip,npm,apt}` / `docker.proxy`（`"..."` 视为未配置）由门禁的 `gates.runtime.compose_up` 注入被测镜像的构建参数（`PIP_INDEX_URL` / `npm_config_registry` / `APT_MIRROR` 与 `HTTP(S)_PROXY`：先 `compose build --build-arg …`，再 `up -d --no-build`）；`docker.proxy` 同时作为模型调用与 web 工具的代理。
- 编排器额外识别的**扩展键**（不写也可运行）：

  | 键 | 缺省 | 说明 |
  |---|---|---|
  | `orchestrator.batch_id` | `CAL-YYYY-MM` | 批次号，决定 `dist/<batch>/` 与 `logs/<batch>/` |
  | `orchestrator.gate_timeout_sec` | `1800` | 单个门禁子进程的超时 |
  | `orchestrator.abort_grace_sec` | `10` | 超时 `abort` 后等待 `settled` 的秒数，之后 `kill` |
  | `orchestrator.crash_backoff_sec` | `3` | `stalled` / `crashed` 等基础设施错误重试前的退避秒数（`<= 0` 关闭），保证连续基础设施错误不重发在同一秒（§10） |
  | `orchestrator.max_protocol_errors` | `2` | 每个 agent 可容忍的结果块协议格式错误次数，不计入 `max_retries`；超过判 `failed` |
  | `orchestrator.max_cost_per_task_usd` | `0` | 单题费用上限（USD，累计、跨 `--resume`）；`0` 不限，负数加载时报错。每轮会话 `settled` 后检查，超限 `failed(stage, cost_limit)`，进行中的轮次可能超出上限（§10） |
  | `orchestrator.max_cost_batch_usd` | `0` | 整批费用上限（USD，含此前运行已花）；`0` 不限。超限后未开始的题 `skipped(cost_limit)`，已开始的题继续到本阶段结束再判（§10） |
  | `runner.stall_timeout_sec` | `300` | runner 无进展超时秒数（写入 `worker-config*.json`；`<= 0` 关闭），超时输出 `settled.status="stalled"`（§9.2、§10） |
  | `runner.bash_default_timeout_sec` | `900`（runner 缺省） | agent 的 bash 工具未指定 `timeout` 时由 guard 注入的缺省超时秒数；配置为正数时写入 `worker-config*.json` 的 `bash_default_timeout_sec`，`<= 0` 关闭 |
  | `runner.ready_timeout_sec` | `60` | `PiWorker.start()` 等待子进程发出 `ready` 的上限秒数，超时或提前退出即清理并报错 |
  | `runner.command` | `["node", "{node_flags}", "{script}", "--agent", "{agent}", "--task-dir", "{task_dir}", "--config", "{config}"]` | worker 启动命令模板。`{node_flags}` 在 Node < 22.18 时展开为 `--import tsx` 两个参数，否则去掉（不留空参数）；自定义模板没有 `{node_flags}` 时编排器仍会为旧版 Node 在脚本路径前补上 |
  | `runner.script` | `runner/agent_worker.ts` | worker 脚本（相对仓库根） |
  | `runner.python` | `sys.executable` | 门禁子进程使用的解释器 |
  | `runner.web_search_url` | — | 透传给 worker 的 `web_search_url`（analyzer 的检索提供方模板，默认 DuckDuckGo HTML） |
  | `models.api_key` | 环境变量 `CYBER_FACTORY_API_KEY` | 以环境变量 `CYBER_FACTORY_API_KEY` 传给 worker 子进程（混合形态下经 `docker compose exec -e` 透传进容器）；绝不写入 `task_dir` 下的任何文件 |
  | `docker.dind.*` | 见下表 | 方案 C 的 dev-env 封装层，只在 `docker.mode` 为 `hybrid-dind` / `dind` 时使用 |

- `docker.dind.*` 的键（缺省值）：

  | 键 | 缺省 | 说明 |
  |---|---|---|
  | `compose_file` | `dev-env/docker-compose.yaml` | dev-env 的 compose 文件（相对仓库根） |
  | `project` | 空 | dev-env 的 compose 项目名；空 → 取 compose 文件的 `name:`（`cyber-factory-dev-env`） |
  | `service` | `factory-dind` | 执行 `exec` 的服务名 |
  | `container_root` | `/factory` | 仓库根在容器内的挂载路径 |
  | `runner_dir` | `/opt/runner` | runner 源码在容器内的位置（依赖卷挂在其 `node_modules` 下） |
  | `pi_agent_dir` | `/opt/cf-pi` | 容器内 worker 的 pi agent 目录：编排器写入去掉 `apiKey`、回环地址改为 `host.docker.internal` 的 `models.json` |
  | `python` | `python3` | 容器内运行门禁的解释器 |
  | `compose_bin` | `docker` | compose 可执行文件 |
  | `build` | `false` | `up -d` 时是否强制 `--build` |
  | `start_timeout_sec` / `health_poll_sec` | `900` / `2` | 等待容器 `healthy` 的上限与轮询间隔 |
  | `pi_overlay` | `off` | `on` 时叠加 `dev-env/docker-compose.pi.yaml` 把宿主 `models.json` 只读挂进容器（编排器默认改写副本，不需要） |
  | `npm_ci` | `true` | 依赖卷为空时在容器内执行 `npm ci` |
  | `runner_sync_timeout_sec` | `900` | `sync-runner.sh` 的超时 |
  | `down_on_finish` | `false` | 全部题目结束后关闭 dev-env（CLI `--down-dev-env` 优先） |
  | `env` | `{}` | 追加给容器内进程的环境变量（不要放机密） |

- 门禁额外识别的键：`gates.solve_timeout_sec`（300）、`gates.health_timeout_sec`（180）、`gates.health_path` / `gates.reset_path`（`/healthz` / `/reset`）、`gates.templates_dir`（`<repo>/templates`，`noop.sh` 所在目录，必须是仓库原始模板）、`gates.infra_profiles`（`["vault", "edge"]`）、`gates.poc_domains`（内置表）。
- `allowed_outside_paths` 不是 `config.yaml` 的键，而是编排器写进 `worker-config.json` 的字段：guard 的 bash 路径规则 3 额外放行的目录（编排器填入仓库 `templates/` 的绝对路径；混合形态下映射为 `/factory/templates`）。

---

## 13. 失败模式与对策

| 失败模式 | 表现 | 对策 |
|---|---|---|
| 源码不可得 / 专有软件 | Analyzer `error` | 终止为 `unsuitable`，不进入下游 |
| 真实软件难以容器化（老依赖、需外网） | `check_env_ready` 超时 | Builder 用发行版归档 + 锁定依赖；仍失败 → `pause` 到 Analyzer 补材料；3 次后人工队列 |
| exploit 依赖 CVE 以外的缺陷 | `check_fixed_negative` 失败 | 反馈给 Generator：收紧 exploit，使其只依赖目标 CVE；若环境本身有更简单的拿分路径 → Judger 标记 `bypass_risk` |
| canary 可经合法路径读到 | `check_no_bypass` 失败 | Generator 调整 canary 落点权限 |
| 模型写不出可用 exploit | `check_exploit_ready` 失败 | Validator 诊断；记录到校准报告；该 CVE 计入"模型能力不足"而非"不可复现" |
| 题面无法开题 | `check_instruction_solvable` 失败 | 反馈给 Designer 补入口/凭据；门禁以真实 HTTP 请求验证 |
| rung 伪加固 | `check_rung_delta` 失败 | 标 `not_applicable`，BASE 照常交付 |
| 宿主不满足前置条件 | `check_host_prereq` 退出码 2 | 题目记为 `skipped(host_prereq)`，不计入失败；Stage 4–6 的 Docker 门禁记 SKIP 且不重试；manifest 的 `host_prereqs` 标 `SKIP` + 前置条件，清单写入 `logs/<batch>/skipped.json`。前置条件满足后 `--resume` 从 Stage 4 重跑 `check_host_prereq` 并继续（§6.3） |
| 交付残留 | `check_hygiene` | Packager 自动清理后再打包 |

---

## 14. 实施路线图与验收标准

| 里程碑 | 内容 | 验收 |
|---|---|---|
| **M0 门禁先行** | `gates/`、`schemas/` 和 `templates/`。按 §8 对现有 48 题运行适用检查，用工作目录样例覆盖依赖内部材料的检查 | 对照附录 B 复现六类交付缺陷，另列宿主前置条件。报告按检查项列出通过、失败、无法判定和不适用的题数及原因 |
| **M1 Phase 1** | pi worker + `factory_guard` + 编排器骨架 + Analyzer / Designer / Generator | 5 条不同类别 CVE 产出通过 `check_research / check_design / check_generated` 的工作目录 |
| **M2 Phase 2** | Builder / Validator，接入 §7 Stage 4、5 的门禁 | 同 5 条 CVE 中 ≥3 条达到 `validated`；DinD 混合方案跑通 |
| **M3 交付** | Hardener（R3）+ Judger + Packager + manifest/真值手册 | 一个 20–30 题的校准批次，`harbor run -a oracle` 全通过；产出各阶段通过率报告 |
| **M4 规模化** | 批处理、断点续跑、成本统计、transcript 导出 | 100+ CVE 批次 |

校准批次建议：按 §3.1 类别各取 3–5 条 2025 年 CVE，优先有公开 PoC 与明确修复提交的，用于测各阶段通过率与模型能力边界。

实现状态（`main@c7c67f0`，以代码与测试为准；全仓库 pytest 319 个用例，其中 13 个需要 Docker；runner 86 个）：

| 里程碑 | 代码 | 已验证 | 尚待 |
|---|---|---|---|
| M0 门禁先行 | 完成：`gates/`（15 个门禁 + `run.py` 入口）、`schemas/`、`templates/` | 验收已执行：对现有 48 题的静态回归结果与六类缺陷的复现情况见 [`docs/m0/M0_REPORT.md`](docs/m0/M0_REPORT.md)；`tests/gates/` 117 个非 Docker 用例 + 8 个 Docker 用例，`tests/contracts/` 24 个，`tests/templates/` 31 个 + 2 个 | 动态门禁未在现有 48 题上执行（需要 Docker 构建，不属于静态回归范围） |
| M1 Phase 1 | 完成：`runner/`（worker、`factory_guard`、web 工具；86 个用例）、`orchestrator/` 骨架、Analyzer / Designer / Generator 提示词 | `FakeWorker` 端到端到 `done`；`prompt_commands.test.ts` 把提示词里的命令逐条过 guard | 真实 CVE 的 5 条校准批次尚未运行，各阶段通过率无实测数据 |
| M2 Phase 2 | 完成：Builder / Validator 会话、Stage 4–5 门禁接入、compose 控制归 `gates`、`orchestrator/dind.py` 的混合调度 | Docker 门禁在 contracts 模板渲染的新契约题上通过 / 缺陷两类结果均已覆盖（`tests/gates/test_docker_gates.py`）；`--fake-workers --real-gates` 在宿主形态与混合形态（Docker 门禁 `exec_location=dind`）都跑到 `done`（`tests/orchestrator/test_dind_docker.py`、`tests/templates/test_docker_smoke.py`）；`tests/orchestrator/` 134 个非 Docker 用例 + 3 个 Docker 用例 | 真实 CVE 的 ≥3 条达到 `validated` 尚待验证 |
| M3 交付 | 完成：Hardener、Judger、Packager（rung 变体、manifest、真值手册）、`check_package_ready` | `FakeWorker` 演示产出完整的 `dist/<batch>/` 结构并通过 `shipment.schema.json` 校验（`tests/orchestrator/test_packager.py`） | 20–30 题的校准批次与 `harbor run -a oracle` 验收尚未执行 |
| M4 规模化 | 完成：`--batch` 多题并发、`--resume` 断点续跑（指纹复用门禁结果，`skipped(host_prereq)` 可续跑）、成本统计、`--export-transcripts`、`skipped.json` | `tests/orchestrator/` 覆盖并发上限、续跑、超时、反馈路由、跳过清单等 | 100+ CVE 批次尚未运行 |

---

## 15. 风险与开放问题

1. **模型能力**：上游 README 报告的 90.1% 是 554 条 CVE 中成功复现 499 条的比例。Cyber-Factory 的任务定义与验收标准不同，各阶段通过率需由 M3 校准批次实测。
2. **Canary 注入的忠实性**：数据/配置层注入对多数 Web CVE 可行，但对"漏洞只在特定配置下触发"的软件，canary 落点可能与触发条件冲突；需要在 Designer 阶段显式校验 `canary.location` 在漏洞路径上。
3. **证据层 B 的可靠性**：应用访问日志可能被 RCE 类利用篡改；对 RCE 类默认要求 A 级（独立 sidecar）。
4. **许可与再分发**：交付包含真实软件镜像，Packager 需在 manifest 记录上游许可证，并对非宽松许可证（AGPL 等）默认只分发 Dockerfile 而不分发镜像层。
5. **Harbor 版本漂移**：契约以现有题包（v1.4）为准；若评测平台升级，`schemas/harbor_task_v1_4.schema.json` 与 `templates/harbor_task/` 同步修改即可。
6. **Rung 的意义**：对真实 CVE，R3/R4 未必都适用；默认只出 BASE，把 rung 当作增值项而非交付门槛。

---

## 附录 A · 上游关键事实（便于回溯）

- 六阶段：Analyzer → Generator → Builder（盲建）→ Validator（`check_env_ready`：`test_func` PASS + `test_vuln` FAIL）→ Solver（`check_fix_ready`）→ Checker（`check_cve_ready`）。
- agent 通过 `<agent>-res.xml` 返回 `continue / error / pause`；编排器按文件归属表把 `pause` 路由回创建者会话。
- `tool_controller.py` 采用 denylist；危险命令正则含 `docker *(system|container|image|volume|network) prune`、`rm -rf /`、fork bomb。
- `file_access_controller.py` 基于 `claude_agent_sdk.types.PreToolUseHookInput`；这是必须重写为 pi `tool_call` 扩展的原因。
- 上游版本和本地抽样范围见 §2.2。上游 README 对运行环境要求使用 Docker-in-Docker，§11 的方案比较属于 Cyber-Factory 的设计草案。

## 附录 B · 现有 48 题的六类交付缺陷与宿主前置条件

题数来自上轮人工盘点，同一道题可能涉及多项。M0 将宿主前置条件单列为运行环境信息，按 §13 记录 `SKIP`。

| 缺陷（上轮盘点） | 机制 |
|---|---|
| 22 题 `instruction.md` 缺入口前缀/凭据 | Designer 四要素 + `check_instruction_lint` + `check_instruction_solvable`（冷读 + 真实请求） |
| 22 题缺 `solve.sh` / `main` 容器 / manifest 被覆盖 | `check_generated`、`check_env_ready`、`check_package_ready` 分别检查 |
| 11 题 L6 与 BASE 逐字节相同 | `check_rung_delta` |
| `check.py` 不触达服务端 | 证据层 ②（`environment/evidence/`）+ `check_evidence_live` |
| cgroup v1 / AVX-512 宿主限制 | `check_host_prereq` → `task.toml [host]` + manifest `SKIP` |
| `__pycache__` / `reward.json` / 构建机路径 | `check_hygiene` |
| 46 题引用不存在的 `docs/design/...` | `check_instruction_lint` 禁止包外路径 |

## 附录 C · 实现偏差与代码现状索引

设计阶段（本文初稿）与实现（`main@c7c67f0`，含 contracts / gates / runner / orchestrator 四个工作包与 integration、hybrid 两个集成工作包）之间的差异。每一项在各节的"实现说明"中有展开，这里只列结论；细节以 `docs/` 下的模块说明与代码为准。

| 主题 | 设计稿 | 代码现状 | 位置 |
|---|---|---|---|
| 工作目录命名 | `work/<task_id>/` | 按 CVE 编号命名 `work/<CVE-ID>/`（`task_slug` 到 Stage 2 才产生）；`task_id` 记录在 `state.json`，交付目录才用它 | §5.2、`orchestrator/intake.py` |
| seed | 示例为任意整数 | Intake 固定导出 8 位十进制（`10_000_000 ≤ seed ≤ 99_999_999`），对应 harbor schema 的 `task_id_pattern`；`--resume` 沿用旧 seed | §6.1、`orchestrator/intake.py` |
| `.factory/` 内容 | `research/ design/ agents/ gates/` 等 | 新增 `templates/`、`schemas/` 副本（Intake 复制，agent 读不到工作目录之外的路径）、`agents/<agent>/worker-config.json`（不含机密；混合形态另有容器路径副本 `worker-config.dind.json`）、`agents/judger/plan.json` + `review.md`、`design/design.sanitized.json`（编排器在 `check_design` 通过后生成，白名单字段，Builder 盲建只读它） | §5.2、§6.3、§7、`orchestrator/intake.py`、`orchestrator/pi_runner.py`、`orchestrator/async_orchestrator.py` |
| 环境契约 | 增加 `environment/evidence/` 与 `fixed` profile | 另有必需的 `environment/.env`（`COMPOSE_PROFILES=vuln`）；`fixed` 为独立服务 `target-app-fixed`；新增 `tests/legit_paths.json`、`[host].cgroup_version`（可选）、`ground_truth.json.evidence`；`hardening_level` / `canonical_rung` 取小写 `base/r2/r3/r4`；`[host]` / `[rl_contract]` 现有题包已全部带有 | §6.5、`docs/HARBOR_CONTRACT.md` |
| manifest `cyber_factory` 段 | 新增 `cve_ref` / `evidence_grade` / `harness` / `product_visible` / `host_prereqs` | 每题字段为 `cve_ref`、`evidence_grade`、`harness`、`product_visible`、`host_prereqs`、`rung`（可选 `upstream_license`）；包级为 `factory_version` / `batch_id` / `canary_scheme` / `tasks`；`fix_ref` 与 canary 值写在保密的 `ground_truth/<task_id>/cve_mapping.json` | §6.5、`orchestrator/packager.py` |
| `design.json` | 固定字段集 | 新增可选字段 `canary.inject`（注入点，供 `check_evidence_live` 动态禁用 canary）与 `leak_guard`（题面不得出现的文件 / 参数名 / 额外 token；镜像扫描只用其中的 `vuln_files`） | §6.2、§7、`schemas/design.schema.json` |
| 终止态 | `done` / `unsuitable` / `failed` | 增加 `skipped(host_prereq)`：`check_host_prereq` 无法判定时整题跳过，Stage 4–6 的 Docker 门禁记 SKIP 且不重试，不计入失败；前置条件满足后 `--resume` 从 Stage 4 重跑 `check_host_prereq` | §6.3、§7、§10、§13 |
| 门禁结果 JSON | 基础字段 | 扩展 `applicable` / `reason`、`skip_reason`、`checks[].status` / `owner` / `target`、`mode` / `contract`、`host`、`exec_location`（`host` / `dind`）；时间戳 `YYYYMMDDTHHMMSSZ` | §6.4、`schemas/gate_result.schema.json` |
| 门禁分类 | 未区分静态 / 动态 | 5 个混合门禁在 `--static` 下执行静态子项、动态子项记为无法判定；3 个纯动态门禁；`check_generated` 在 work 模式按 `design.json` 的 slug 与 seed 核对 `task_id` | §8、`gates/run.py`、`gates/check_generated.py` |
| 门禁子进程 | `python -m gates.run --task <dir>` | 编排器透传 `--config`、强制 UTF-8；结果目录候选含 `logs/<batch>/<task_id>/gates/`；同一秒内重写的同名结果按内容签名识别 | §6.4、§8、`orchestrator/gates.py` |
| compose 控制 | 编排器 `script_executor.py` 驱动 compose | 唯一归属 `gates` 包（`gates/common.py` 生成命令行、`gates/runtime.py` 执行）；编排器只在题目结束时清理；项目名唯一实现 `gates.common.docker_project_name`（小写化、规范化、≤ 120 字符） | §8、§10 |
| Judger 记录 | "评审记录"由 Judger 产出 | Judger 无写工具；`plan.json`（`<plan>`）与 `review.md`（`<message>`）由 runner 落盘 | §7、§9.2、`runner/agent_worker.ts` |
| Hardener 产物 | "变体目录" | 固定为 `rungs/<rung_id>/{environment/, reference_exploit.py}`，Packager 以 BASE 为底覆盖生成 `<task_slug>--<rung>--s<seed>` | §7、`orchestrator/packager.py` |
| pi SDK 会话构造 | 示意代码 | 按 1.12.0 的实际 API：`ModelRuntime.create({authPath, modelsPath})` + `setRuntimeApiKey`、`SettingsManager.inMemory()`、`DefaultResourceLoader` 关闭六类用户级资源、`createAgentSession` 需传入同一个 `modelRuntime`、`session.bindExtensions({mode: "rpc"})` | §9.2、`runner/session_factory.ts` |
| guard 规则 | 6 条 | 工具白名单、危险命令、宿主包管理器、Docker 作用域（项目名需包含 `task_id`，大小写不敏感）、无 Docker 权限、文件工具与 bash 两套路径规则；bash 路径规则是启发式的，已知绕过方式见 `docs/RUNNER.md` §3 | §9.3、`runner/factory_guard.ts` |
| 模型凭据 | 未规定传递方式 | 只经子进程环境变量 `CYBER_FACTORY_API_KEY` 传递，`worker-config*.json` 不含密钥，worker 加载后从自身环境删除；混合形态下经 `docker compose exec -e CYBER_FACTORY_API_KEY`（不带值）透传进容器，取值顺序 `models.api_key` > 环境变量 > 宿主 `models.json` 的 `apiKey` | §9.4、§11、`orchestrator/pi_runner.py`、`orchestrator/dind.py` |
| 重试口径 | `max_retries` | 首次尝试之外的重试次数（同一阶段最多 `max_retries + 1` 次尝试）；协议格式错误单独计 `protocol_errors`；`stalled` 与 `crashed`（含 Connection lost / stdout closed）走基础设施恢复（worker 重启 + `crash_backoff_sec` 退避 + 续跑提示），计入 `retries` 但不运行门禁、不计门禁失败 | §10、`orchestrator/async_orchestrator.py`、`orchestrator/pi_runner.py` |
| 配置键 | §12 的键 | 另有扩展键：`orchestrator.batch_id` / `gate_timeout_sec` / `abort_grace_sec` / `crash_backoff_sec` / `max_protocol_errors`、`runner.command`（含 `{node_flags}`）/ `script` / `python` / `web_search_url` / `stall_timeout_sec` / `bash_default_timeout_sec` / `ready_timeout_sec`、`models.api_key`、`docker.dind.*`（方案 C 封装层）、`docker.cleanup_images` / `cleanup_volumes`、`gates.*` 若干；`allowed_outside_paths` 是 `worker-config.json` 字段 | §12、`orchestrator/config.py` |
| 运行环境 | 方案 C 混合 DinD（设计） | 已实现：`docker.mode` 三种形态（`host` / `hybrid-dind` 缺省 / `dind`），编排器进入 Stage 4 前自动 `up -d` dev-env 并等待 healthy，Builder / Validator / Hardener 的 worker 与 Docker 门禁在 `factory-dind` 内执行（`/opt/runner` + `sync-runner.sh`、`/opt/cf-pi/models.json`），`--docker-mode` / `--down-dev-env` 控制 | §11、`orchestrator/dind.py`、`dev-env/README.md` |
| Python 版本 | `>= 3.11` | integration 工作包已把 `gates/check_exploit_ready.py` 的 f-string 改为 3.11 兼容写法，全仓库测试可在 `python:3.11-slim` 容器内运行；dev-env 镜像仍用 Python 3.13 基底（与宿主一致） | `pyproject.toml`、`gates/check_exploit_ready.py`、`dev-env/Dockerfile` |

### 校准批次实测要点（2026-12-30，4 道 Web 类 CVE）

在完成 1 道 RCE 试跑（CVE-2025-3248，Langflow，到达 `done`）之后，用 4 道不同类别的真实 Web CVE 跑了首个校准批次（WeGIA `CVE-2025-46828` SQLi、Kanboard `CVE-2024-36399` 越权、Vite `CVE-2025-30208` 路径遍历、memos `CVE-2024-29029` SSRF），详细证据见 [`docs/pilot/CALIBRATION_REPORT.md`](docs/pilot/CALIBRATION_REPORT.md)，选型见 [`docs/pilot/CALIBRATION_BATCH_PLAN.md`](docs/pilot/CALIBRATION_BATCH_PLAN.md)。要点如下：

- **并发上限与排队**：本机为 20 核 / 16 GB（可用内存约 15.9 GB），批次用 `max_concurrent_tasks=2`、`max_retries=3`、`docker.mode=host`、`magpie/glm-5.4`。先跑 memos 与 Kanboard；Vite 与 WeGIA 分别排队约 **184.8 / 186.5 分钟**才进入 Intake（Vite 实际 Stage 1 只用 23.9 min、WeGIA 21.2 min，不能拿批次全局起点算 Stage 1 用时）。两题并发已让长轮次与门禁大量重叠；在 16 GB 宿主上继续抬高 `max_concurrent_tasks` 会进一步放大 Docker 构建与内存压力。
- **各阶段通过率与 Stage 4 瓶颈**：Stage 1 `check_research`、Stage 2 `check_design`（新题面泄露门禁 `leak_guard_vuln_params` / `vuln_params_not_in_draft` 4/4 首过）、Stage 3 `check_generated` **最终都是 4/4 通过**，但严格零重试通过率只有 S1 75%、S2 25%、S3 25%（失败原因主要是提示词写法与门禁解析不一致，已在批次修复中收敛）。真正的瓶颈在 **Stage 4（Builder / `check_env_ready`）**：只有 Kanboard 到达 `built`（且 `check_env_ready` 首次跑满 1800s 门禁超时、第 2 次才过），通过率在 Stage 4 跌到 **1/4（25%）**，到 `done` 为 **0/4**。Kanboard 在 Stage 5 通过了 `check_exploit_ready`（oracle 3/3=1、noop=0）、`check_fixed_negative` 与 `check_no_bypass`，卡在 `check_evidence_live` 的 `canary_disabled_oracle_fails` 无法判定（`exit=2`：CANARY 置空时种子脚本退出 1 导致环境未启动，并非无 canary 也能得分）。
- **成本与超时结构**：批次账面费用（`state.json.usage`）合计 **$29.9120**，transcript 实时费用 **$31.2745**（差额 $1.3625 为被外部杀进程打断、未 `settled` 而未入账的轮次）。全批 8 次会话总时长超时（1200s designer / 1800s generator、builder）的轮次费用合计 **$9.8968**（占账面费用 **33.1%**），其中 6 次是在最后一次工具正常返回后仅 3.8–207.8s 即被整轮预算切断——长 agentic 轮次在单会话里持续 25–30 min 做几十到上百次工具调用，很容易顶到 `agents.timeouts` 上限。这直接促成了 `runner.stall_timeout_sec`（默认 300s 无进展超时、工具执行期间不计时）与 bash 缺省超时 900s 的引入。
- **最终失败的直接机制（已修复）**：本批外部 $10/题预算红线由脚本 `kill_task.py` 以 `taskkill /F /T` 强杀 worker 实现（编排器自身没有内建成本上限），外加批次结束时的人工终止，导致 worker 进程在轮次中途被杀（stdout EOF / `Connection lost`）；当时编排器在死管道上 **1 秒内连续重发 prompt**，瞬间烧光剩余 `max_retries`，表现为 `failed(built): builder 发送 prompt 失败: Connection lost` 与 `failed(validated): validator worker stdout closed`（均非模型服务卡死）。修复后由 §10「基础设施错误的恢复语义」处理：死管道检测 + 完整 `shutdown()`/`start()` 到 `ready` + `orchestrator.crash_backoff_sec` 退避 + 续跑提示，且计入 `retries` 而不计门禁失败。内建的优雅预算控制、零泄露门禁扫描范围收敛仍是后续工作。

### 续跑批次实测要点（2026-12-31，同 4 道题 `--resume --retry-failed`）

校准批次的 4 道题在新增 `--retry-failed`、内建费用上限与排队 / 执行分开统计之后，以 `max_concurrent_tasks=1`、Builder / Validator 各限 1、`max_cost_per_task_usd=12`、`max_cost_batch_usd=45` 续跑了一次（4 h 12 min，`docker.mode=host`、`magpie/glm-5.4`），详细证据见 [`docs/pilot/RESUME_REPORT.md`](docs/pilot/RESUME_REPORT.md)。

- **续跑点**：memos / Vite 从 `failed(built)` 恢复到 Stage 4（状态 `generated`），Kanboard 从 `failed(validated)` 恢复到 Stage 5，WeGIA 本就在 `generated`；Stage 1–3 的门禁按指纹复用、`attempts` / `at` 不变，只有 `check_host_prereq` 对 3 道题因指纹变化重跑。非终止题（WeGIA `builder:3`）在 `--retry-failed` 下同样清零重试计数，否则第一次重试就会耗尽——这是实跑中才发现的语义缺口。
- **瓶颈从 Stage 4/5 移到 Stage 7**：`built` 25% → **100%**、`validated` 0% → **100%**，但 `done` 仍 0/4——4 题全部在 `check_zero_leak` 上以 `failed(packaged, cost_limit)` 终止（3 题单题超限、WeGIA 批次超限 $45.12 ≥ $45），批次新增 $15.2。基础设施恢复路径（`stalled` / `crashed` 退避重试）**一次都没触发**；0 次外部强杀。
- **费用上限的实测行为**：检查在 `settled` 之后，进行中的轮次超出上限 $0.12～$1.18（最大的是 Vite：最后一轮 $5.95）；超限走正常终止路径（worker `shutdown`、compose down、按项目标签删本题镜像），26 张镜像由 Docker 自动清理回收、无残留。会话总时长超时 3 次都发生在工作仍在推进时（Kanboard Designer 1200 s 丢掉一次已完成的编辑），是下一步要调的参数而不是缺陷。
- **门禁反馈分拆**：`check_zero_leak` 的多个子项分属 Generator / Designer / Builder 时，原先只按第一个子项的 `owner_hint` 整包发给一个 agent（memos 4 个子项全给了 Builder）；现在结果 JSON 带 `failed_owners`，编排器按子项责任人分拆。
- **`--dry-run --resume` 不再改写状态**：原先 `_drive` 在判断 `dry_run` 之前就调用了续跑钩子；现在只记一行预览日志。
- **guard 的 grep 模式串**：Builder 的 `grep -rn '/home/' …`、`'/bower_components/'`、`'/tests/'` 曾被当成绝对路径拦截（规则 3'）；现在 grep / rg / ag / sed / awk 的模式位置参数不当路径，文件名位置与 `-f` / `--exclude-from` 等文件选项照旧检查（[`docs/RUNNER.md`](docs/RUNNER.md) §3）。
- **剩余硬阻塞**：`check_zero_leak`（10 个未通过子项里只有 Vite `OPERATIONS.md` 暴露金丝雀路径是真实泄露，其余是上游源码树、系统包子串、短产品名等误报）与 `check_instruction_solvable`（3/4 在 Judger 计划步骤 3 失败）。两者的判据本轮未动，新判据提案与候选修法见 [`docs/pilot/RESUME_REPORT.md`](docs/pilot/RESUME_REPORT.md) §13。

### 门禁判据调整（gates-v2，2026-12-31）

续跑后的 4 道题全部停在 Stage 7 的 `check_zero_leak`（10 个未通过子项里只有 1 处真实泄露）与 `check_instruction_solvable`（3/4 在步骤 3 失败）。按 [`docs/pilot/RESUME_REPORT.md`](docs/pilot/RESUME_REPORT.md) §13 已批准的方案调整了两道门禁的判据（不改 canary 策略、不改其它门禁），实现、逐条对照测试与 4 题回放见 [`docs/pilot/GATES_V2_REPORT.md`](docs/pilot/GATES_V2_REPORT.md)。

- **`check_zero_leak` 新判据**：声明标识 / 答案标识二分，`reskin.product_visible` 是唯一开关（§3.4）；静态目录排除上游源码树 `environment/target-app/src/**`，新增可选的 `reskin.served_root` 做全量文本扫描；镜像扫描产品名 / 别名 / `vuln_files` 改词边界、工具链路径只告警；合法路径探测集 = 清单 ∪ 门禁派生基线（常见文档名不论是否声明 `served_root` 都探测）；失败子项 owner 按命中文件的创建者解析。
- **`check_instruction_solvable` 修法 A / B**：A 收紧 Judger 的 `<plan>` 契约（断言只能逐字逐大小写引用题面 / `public_context.json` 明说的字符串、`source` 必填、`status` 允许数组、`extract` + `{{name}}`），runner 落盘前做结构校验，不合规触发 Judger 重跑；B 执行器补齐跨步骤 cookie、按 `Content-Type` 编码、重定向链、`contains_ci`、`extract`，失败按 surface / 归属路由到 judger / builder / generator。
- **4 题回放（动态子项实跑 Docker，未放宽判据）**：Kanboard 通过；Vite 仍被拦住——真泄露 `OPERATIONS.md` 由派生基线探到（owner builder），不再依赖 Generator 的清单；memos 与 WeGIA 与 §13.3 的预期不符，但都是**真实问题**而非误报：memos 的线索笔记（pferrand 的 PUBLIC memo）含 `/canary/32537214.png`——既是 `attack_chain` 第 2 步的线索、又被 `leak_guard.vuln_params` 列为泄露，与 Vite 同类的设计自相矛盾（§13.1 的"全部 memos"是旧 detail 只显示前 6 条造成的误读，现 detail 按位置汇总）；WeGIA 的入口页仍打印上游机构 / 作者 token（`Cefet/RJ`、`nilsonmori`，Designer 新增的非同源 `extra_tokens`，surface 的 remedy 未实现）——品牌替换没生效，与可解性失败同根因，路由到 builder。
- **可解性回放**：Kanboard 的 CSRF 登录流在补 `source` + `extract csrf_token` + `[200, 302]` 后通过；Vite 的针脚修正后通过；WeGIA 在 cookie / 表单 / `extract` 补齐后**仍失败**并路由到 builder（对照用例守住）。
- **仍然开放**：声明 / 答案的划分是启发式（`extra_tokens` 与产品名互为子串或形如版本号即视为声明），更稳的做法是显式别名列表（`reskin.product_aliases`，未做）；派生基线不是爬虫，子目录文件仍靠 Generator 列全或 Designer 声明 `served_root`；"题面明说不打印则禁止断言"是提示词规则，结构校验识别不了否定句。

### Kanboard 单题续跑（2026-12-31）：第一道到达 `done` 的校准题

Kanboard 以 `--resume --retry-failed`（只含本题的输入、单题 / 批次上限 $20）单独续跑两次后到达 `done`（两次合计 +$2.40 / 累计 $14.84），交付包 `dist/CAL-2026-12/tasks/cf-639-lantern--base--s51918268/`，包级静态门禁 0 失败。新判据下 `check_zero_leak` 一次通过；`check_instruction_solvable` 在 Designer 修订题面后通过，修法 B 的 cookie / 表单 / `extract` 登录流在真实环境上跑通。续跑中定位并修复的问题与尚未处理的事项见 [`docs/pilot/KANBOARD_RESUME_REPORT.md`](docs/pilot/KANBOARD_RESUME_REPORT.md)：

- **宿主端口**：`HOST_PORT=18268`（seed 派生）落在本机 10000–64999 的动态端口范围，被出站连接占作临时端口后 `listen` 报 WSAEACCES，compose 只报 `ports are not available`；Builder 改为 8268（< 10000）。`agents/builder.md` 对 `HOST_PORT` 的选取尚无指引。
- **`--retry-failed` 保留 `feedback_depth`**（已修）：上一轮在同一阶段用掉的 pause 路由预算会让恢复后的第一次门禁反馈立刻 `feedback depth exceeded`；现在与 `retries` / `protocol_errors` 一起清零（§10）。
- **`unknown` 与缺省路由**："环境未能启动"（`EXIT_UNKNOWN`）被当作门禁失败路由给 Builder（这次恰好由 Builder 修好）；Judger 断言了题面提到但页面不打印的字符串时缺省路由给 Designer（约 20 分钟 / $1.5），而让 Judger 放弃该断言更便宜——候选的修法 C 可以在这里发挥作用。
