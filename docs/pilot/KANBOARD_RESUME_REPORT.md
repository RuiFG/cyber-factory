# Kanboard 单题续跑报告：第一道到达 `done` 的校准题

> 日期 2026-12-31。题目 Kanboard（CVE-2024-36399，越权 / CSRF），`task_id = cf-639-lantern--base--s51918268`，批次 `CAL-2026-12`。
> 前置：gates-v2（零泄露新判据 + 可解性修法 A / B，[`GATES_V2_REPORT.md`](GATES_V2_REPORT.md)）已合并到 `main@8388b07`；回放预期 Kanboard 的两道 Stage 7 门禁都能通过。
> 运行：`python work/resume_kb/launch.py`（= `python -m orchestrator.run --batch work/resume_kb/input --config work/resume_kb/config.yaml --docker-mode host --resume --retry-failed`），
> 配置复制自 `work/resume/config.yaml`，只改 `paths.input_dir`（只含 Kanboard）与费用上限（单题 / 批次均 $20，累计口径——本题此前已花 $12.44）。

## 1. 结果

| 项 | 数值 |
|---|---|
| 终态 | **`done`**（校准批次 4 题中的第 1 道；加上试跑的 Langflow，共 2 道到达 `done`） |
| 本题累计费用 | $14.84（本次两次续跑合计 +$2.40：第一次 $0.78，第二次 $1.62） |
| 续跑用时 | 第一次 718 s（失败），第二次 1374 s（到 `done`） |
| Stage 7 门禁 | `check_instruction_lint` / `check_instruction_solvable` / `check_zero_leak` / `check_hygiene` 全部通过，`check_package_ready` 通过 |
| 交付包 | `dist/CAL-2026-12/tasks/cf-639-lantern--base--s51918268/`；包级静态门禁 `python -m gates.run --batch dist/CAL-2026-12 --static` 0 失败（23 次门禁调用：9 通过、8 `--static` 模式下的"无法判定"、6 不适用） |
| Docker | 编排器结束时按 compose 项目标签删除本题镜像；宿主无 `cf-*` 容器 / 镜像 / 数据卷残留 |

`--resume --retry-failed` 两次都把 `failed(packaged, …)` 恢复到 `hardened`、从 `stage7:judger` 重新驱动；Stage 1–6 的门禁一次都没有重跑。

## 2. 第一次续跑为什么失败（两个问题）

### 2.1 环境：宿主端口被占（`compose up 失败`）

Stage 7 的动态子项（`check_zero_leak` 的 4 个 `dynamic:*`、`check_instruction_solvable` 的 `plan_steps_execute`）全部报"环境未能启动，无法判定：compose up 失败"：

```
Container cf-639-lantern--base--s51918268-target-app-1  Starting
Error response from daemon: ports are not available: exposing port TCP 127.0.0.1:18268 -> 127.0.0.1:0:
  listen tcp4 127.0.0.1:18268: bind: An attempt was made to access a socket in a way forbidden by its access permissions.
```

镜像构建全部命中缓存，失败在端口绑定。Builder 的诊断（transcript 末条）：本机 TCP 动态端口范围是 **10000–64999**（`netsh int ipv4 show dynamicport tcp`，Hyper-V / WSL2 调整过的非默认值），`HOST_PORT=18268`（由 seed 末 5 位派生）落在其中，被一条出站连接（`wegame.exe`）占作临时本地端口；连接存活期间操作系统拒绝在该端口 `listen`（WSAEACCES），相邻端口 18267 / 18269 / 18080 绑定正常。**这是宿主条件，不是题目或门禁的问题**——上一轮同一端口在 01:50Z 是能起的。

Builder 的修复：`environment/.env` → `HOST_PORT=8268`（< 10000，避开本机 10000–64999、Linux 32768+、Windows 默认 49152+ 的临时端口范围）；顺手发现并修掉一个隐患——`fix.diff` 被早先的会话按 `docker_requirements.md` 的"构建后删除"从构建上下文里删掉了，BuildKit 每次 `--build` 都需要它算 `patched` 层的缓存键，`--profile fixed up -d --build` 会报 `"/fix.diff": not found`，于是把 `fix.diff` 恢复到 `environment/target-app/`（哈希相同，仍只经 `RUN --mount=type=bind` 读取、不进镜像层）并在 Dockerfile 头部注明。自检：vuln / fixed 两个 profile 均 `up -d --build` 成功、`/login` 200、低权限表单登录 302 → `/dashboard` 200、`/board/2` 403、镜像干净、容器无残留。

### 2.2 流水线：`--retry-failed` 保留了 `feedback_depth`，一次反馈就用完了预算

Builder 回复 `continue` 后，编排器要把同一门禁的第二个子项路由给 Generator，此时 `FeedbackTracker.depth` 已到 3 = `max_feedback_depth`：

```
门禁反馈路由 GATE FAILED: check_instruction_solvable, GATE FAILED: check_zero_leak → builder
…
门禁反馈路由 GATE FAILED: check_zero_leak → generator
离开 stage7:judger（state=failed …）
结束：failed(packaged, feedback depth exceeded (GATE FAILED: check_zero_leak))
```

根因：`_resume_failed_for_retry` 清空 `retries` / `protocol_errors` 但**保留** `feedback_depth`（本题上一轮在 Stage 7 用掉了 2 次 pause 路由）。`FeedbackTracker` 的深度按设计是"当前阶段内"的计数，`--retry-failed` 是对失败阶段的一次新尝试，保留旧预算会让恢复后的第一次门禁反馈立刻超限——门禁根本没有在修好的环境上重跑。

修复（`eec690c`）：恢复 `failed` 题时 `ctx.tracker.reset()`（`counts` 保留供报告），`notes` 记 `feedback_depth N → 0`；非终止题的 `--retry-failed` 同理。回归用例 `tests/orchestrator/test_resume_retry_failed.py::test_retry_failed_gets_fresh_feedback_budget`（旧代码下必败：保留的深度让路由直接 `depth exceeded`）；原 `…_keeps_feedback_depth` 改为 `…_resets_feedback_depth`。

## 3. 第二次续跑：到 `done`

1. Judger 第 1 轮：计划符合契约 A（`plan_valid` 通过）。`check_zero_leak` 与 `check_hygiene` 通过（环境已在 8268 端口起来）；`check_instruction_solvable` 的 `plan_steps_execute` 失败 1/3：step 1 `GET /login` 提取 `csrf_token` ✓、step 2 表单登录（302 → 200 重定向链）✓——**修法 B 的 cookie / 表单 / `extract` 语义在真实环境上跑通**；step 3 `GET /dashboard` 正文不含题面所说的 `Onboarding Sandbox` → 按缺省路由给 Designer（`instruction.md`）。
2. Designer 修订 `instruction.md`（L21–L43）：写明凭据提交到 `POST /?controller=AuthController&action=check`、成功为 HTTP 302（`Location: /dashboard`）、直接 POST 到 `/login` 不会建立会话，并补上 dashboard 的 onboarding 说明与三步自检；`design.json` 同步。
3. Judger 第 2 轮：计划 3 步全部满足预期——`GET /login`（`contains` ×2，`extract csrf_token`）→ `POST /?controller=AuthController&action=check`（表单编码，302）→ `GET /dashboard`（200，`contains "Onboarding Sandbox"`，`source: instruction.md L30, L40`）。
4. 打包 → `check_package_ready` 通过 → `done`。

反馈深度：本次用了 1 次（Designer），`retries.judger = 1`。

## 4. 这次续跑暴露的、尚未处理的问题

1. **`HOST_PORT` 的选取没有指引**：`agents/builder.md` 只说"Builder 填写 `HOST_PORT`"。由 seed 派生的 5 位端口在这台 Windows 宿主上必然落进 10000–64999 的动态端口范围，随时可能被任一出站连接占用（WSAEACCES 而不是 EADDRINUSE，compose 只报"ports are not available"）。建议在 Builder 提示词里加一句：`HOST_PORT` 选 < 10000 的端口（避开 Linux 32768+ / Windows 49152+ 的临时端口范围，以及 Windows 被 Hyper-V / WSL2 调整后的 10000–64999），并在 `check_env_ready` 失败时把"端口被占"与"环境本身起不来"区分开。本次是靠 Builder 自己诊断修掉的，花了约 10 分钟、$0.75。
2. **"环境未能启动"（`EXIT_UNKNOWN`）被当作门禁失败路由给 Builder**：这次结果是好的（Builder 是环境的责任人，而且真的修好了），但对纯宿主条件问题（端口、Docker 守护进程）更合理的做法是先按基础设施重试/报 `unknown`，再决定是否打扰 agent。暂不改。
3. **可解性失败缺省路由给 Designer**：Judger 断言了题面提到、但页面不打印的字符串时，改题面（Designer，约 20 分钟 / $1.5）只是两种收法之一，另一种是让 Judger 放弃该断言（更便宜）。这与 [`GATES_V2_REPORT.md`](GATES_V2_REPORT.md) §5 第 5 条一致——结构校验识别不了否定句；候选的修法 C（编排器在 Judger 落盘计划后先试执行前 3 步再回灌一轮）可以在这里把 $1.5 的 Designer 轮次换成约 $0.3 的 Judger 轮次。
4. 第一次启动时 Judger 的 worker 进程刚起就退出（`code=3221225786` = `STATUS_CONTROL_C_EXIT`）：是启动它的那条 shell 命令被中断时带进了 Ctrl+C 事件，编排器按基础设施错误退避 3 s 重启后正常。属操作问题，不是流水线缺陷；记在这里以免下次误判。

## 5. 产物位置

- 交付包：`dist/CAL-2026-12/tasks/cf-639-lantern--base--s51918268/`（`environment/`、`instruction.md`、`solution/`、`task.toml`、`tests/`；无 `.factory/`、无 `reward.*`、无 `__pycache__`）。
- 题目工作目录：`work/CVE-2024-36399/`（`.factory/state.json` 的 `history` 含两条 `retry-failed`、`timing.stages.packaged.runs = 3`）。
- 日志：`logs/orchestrator_20261231_194314.md`（第一次，`failed(packaged, feedback depth exceeded)`）、`logs/orchestrator_20261231_202302.md`（第二次，`done`）、`logs/resume_kb_stdout.log`；包级静态门禁 `logs/pkg_gates_kb/`。
- 配置与启动器：`work/resume_kb/config.yaml`、`work/resume_kb/launch.py`。
