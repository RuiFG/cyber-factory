# Hardening 报告 —— 服务指纹泄露门禁与题目镜像清理

分支 `klein/cf-hardening`（基于 `main@9f7c15a`），HEAD `c734ac4`，未合并、未 push。
提交顺序：`417a092` wip（上一位 worker 中断前的进度，按续做说明原样提交为安全网）→ `6358952` → `e348926` → `26dda7d` → `427a78e` → `ecdc30a` → `c734ac4`。

## ① 文件清单（`git diff --stat 9f7c15a..HEAD`，23 个文件，+1689 / −65）

| 文件 | 任务 | 说明 |
|---|---|---|
| `gates/check_zero_leak.py` | 1 | 新增动态子项 `legit_paths_fingerprint` 与 `product_visible_consistency`；四个动态子项在 Docker 不可用 / `--static` / 环境未启动时统一记 `unknown` |
| `gates/runtime.py` | 1 | `capture_legit_paths(session)`：以 capture 模式调用容器内 `cf_legit.py`，回传每条响应的响应头与正文 |
| `gates/container_scripts.py` | 1 | `cf_legit.py` 新增 `capture` 模式（不传 canary，回传 `headers` / `body`，正文缺省最多 256 KB）；非 capture 模式输出不变 |
| `gates/common.py` | 1 / 2 | `TaskContext.product_visible()`；`COMPOSE_PROJECT_LABEL`、`NOCANARY_PROJECT_SUFFIX`、`task_project_names()`、`image_list_command()`、`image_remove_command()`、`OPTIONAL_RUNG_ORDER` |
| `gates/check_evidence_live.py` | 2 | 改用常量 `NOCANARY_PROJECT_SUFFIX`（与 `task_project_names` 同源） |
| `agents/generator.md` | 1 | 新增硬性规则 8「对外可见面的脱敏（服务指纹）」：自测合法路径响应、脱敏只能用配置层手段、不得修改应用源码；自检项同步 |
| `agents/designer.md` | 1 | `reskin.product_visible` 必须如实填写（逐个考虑未认证 / 低权限可达的端点、首页、错误页、响应头）；自检项同步 |
| `agents/builder.md` | 3 | 新增硬性规则 10「临时脚本不留在工作目录」与自检项 |
| `orchestrator/config.py` | 2 | 扩展键 `docker.cleanup_images`（缺省 `true`）、`docker.cleanup_volumes`（缺省 `true`）与两个属性 |
| `orchestrator/script_executor.py` | 2 | `task_projects()` / `list_images()` / `cleanup_images()`；`cleanup_task(..., remove_images=)`；`_docker_command()` 统一宿主 / 混合形态路径；`devenv_command` 只对 compose 命令做 `-f` 映射 |
| `orchestrator/async_orchestrator.py` | 2 | `TaskRunResult.cleanup`、`TaskContext.cleanup`；`_cleanup_docker()` 终止态删镜像；`_cleanup_images_batch()` 批次收尾补做 |
| `orchestrator/prompts.py` | 3 | `CONTRACT_ROOT_ENTRIES`、`leftover_entries()`、`leftover_files_text()`；`stage_prompt` / `rung_prompt` 末尾附遗留文件提示（Judger 不附） |
| `orchestrator/report.py` | 2 | 报告 md 新增「Docker 资源回收」一节 |
| `docs/GATES.md` | 4 | `check_zero_leak` 新子项、`cf_legit.py` capture 模式、本题 compose 项目名与镜像清理命令、`docker.cleanup_*` 配置键、已知限制 |
| `docs/ORCHESTRATOR.md` | 4 | 新增 §6.5「题目结束后的资源回收（镜像与卷）」；§6.1 续跑补「遗留文件提示」；§6.4 / §1 / §5 / §7 / §10 同步 |
| `tests/gates/test_zero_leak_fingerprint.py` | 1 | 新文件，15 个用例（mock HTTP 响应：命中 / 未命中 / 无 legit_paths / Docker 不可用 / 静态模式 / 环境未启动 / 一致性 / `cf_legit.py` capture 模式本地 HTTP 实测） |
| `tests/gates/test_docker_gates.py` | 1 | 新增 `test_zero_leak_fingerprint_detects_version_endpoint_on_real_container`（docker 标记）；原 zero_leak 用例补两个新子项为 pass 的断言 |
| `tests/orchestrator/test_script_executor.py` | 2 | `FakeDockerRunner` + 5 个执行器层用例（范围恰好等于本项目、无镜像不 rmi、开关、卷、失败只报告） |
| `tests/orchestrator/test_image_cleanup.py` | 2 | 新文件，17 个编排器层用例（见 ③） |
| `tests/orchestrator/test_dind.py` | 2 | 新增 `docker rmi -f` 的 ID 不被路径映射的回归用例 |
| `tests/orchestrator/test_prompts.py` | 1 / 3 | Generator / Designer 提示词与门禁一致的用例；遗留文件提示的 3 个用例 |
| `tests/orchestrator/test_orchestrator.py` | 3 | phase1 → 根目录遗留 `.selfcheck2.sh` → phase2 续跑的端到端用例 |
| `tests/orchestrator/test_report.py` | 2 | 「Docker 资源回收」一节的用例 |

未修改：`README.md`、`ARCHITECTURE.md`、`CHANGELOG.md`、`config.yaml`、`runner/**`、`templates/**`、`docs/RUNNER.md`、交付包 `C:/Users/90515/Desktop/2026-12-29/`。

## ② 测试与验证输出（原样，HEAD `c734ac4`）

```
$ python -m pytest -q -m "not docker"
...........................                                              [100%]
387 passed, 14 deselected in 147.37s (0:02:27)

$ ruff check orchestrator tests/orchestrator
All checks passed!

$ cd runner && npm run typecheck
> tsc -p . --noEmit

$ npm test
ℹ tests 95
ℹ pass 95
ℹ fail 0

$ python -m pytest -q -m docker        # 本机 Docker 28.5.2 linux/x86_64，完整集合一次跑完
..............                                                           [100%]
14 passed, 387 deselected in 637.56s (0:10:37)
```

Docker 用例实跑结果（全部通过，无 skip）：

- `tests/gates/test_docker_gates.py` 9 个：含新增的 `test_zero_leak_fingerprint_detects_version_endpoint_on_real_container`（真实容器上复现 U1 并被新子项拦截）与原 `test_zero_leak_dynamic_pass_and_leaky_image`（新子项在其中实际执行并通过）；
- `tests/orchestrator/test_dind_docker.py` 3 个：混合形态一条命令跑到 `done`、worker 协议经真实容器透传、`dind` 自身转发——编排器逐题清理在 DinD 容器内真实执行；
- `tests/templates/test_docker_smoke.py` 2 个。

与 main 的对比：main 为 342 passed（`-m "not docker"`）+ 95（npm）；本分支 387 + 95，新增 45 个非 docker 用例（任务 1：15 + 2；任务 2：5 + 17 + 1 + 1；任务 3：3 + 1），另新增 1 个 docker 用例（在 14 之内）。

另：`ruff check tests/gates/test_docker_gates.py` 报 1 个既有的 I001（导入块顺序，main 上就有；本分支只在该文件末尾新增了一个用例），不在任务要求的范围内，未动。

## ③ 每项修改的现象、根因与设计取舍

### 任务 1 · 服务指纹泄露门禁（§3.4 零泄露，PILOT_REPORT U1）

**现象**：试跑中被测服务未认证的 `GET /api/v1/version` 返回 `{"package":"Langflow","version":"1.2.0"}`，被测者一次请求即可识别产品并查到 CVE；`check_zero_leak` 的动态项只扫 main 镜像、首页与错误页，全部通过；`design.json` 的 `reskin.product_visible` 记为 `false`（`reskin.notes` 里却写了 "Intrinsic and unavoidable: … GET /api/v1/version"），manifest 因此写 `zero_leak_verified: true`。

**根因**：门禁的动态扫描没有覆盖"合法路径的响应"这一对外可见面；`check_no_bypass` 对同一批路径只查 canary；`product_visible` 没有任何客观核对。

**实现**：

- `legit_paths_fingerprint`（`gates/check_zero_leak.py::fingerprint_check`）：环境启动后按 `tests/legit_paths.json` 逐条请求，**与 `check_no_bypass` 用同一个容器内脚本 `cf_legit.py`**（`gates/runtime.py::capture_legit_paths`），只是开启 `capture` 模式——登录约定不会在两道门禁之间分叉，容器内也不需要任何 token（canary / 产品名都不进容器），匹配在宿主侧由门禁完成。响应头与正文纳入 `LeakTokens` 全部类别 + 通用 CVE 编号正则；`build_path` / `out_of_package_path` 两类只针对题面与文件，服务响应正文里的 `docs/index.html` 链接不是泄露，跳过。命中即失败，`owner=generator`，`target=environment/target-app/overlay/`，detail 形如 `GET /api/v1/version [product_name] 'Langflow'`，并写明"脱敏只能用配置层手段，不得修改应用源码"。
- `product_visible_consistency`（`consistency_check`）：指纹扫描或首页 / 错误页扫描命中产品名 / 版本串两类，而 `design.json` 的 `reskin.product_visible` 为 `false` → 失败，`owner=designer`，提示"改为 true 或由 Generator 用配置层手段脱敏"。`product_visible` 为 `true` 时一致性通过，但泄露本身仍由指纹子项判失败（与 §3.4 "仍按 §8 的零泄露标准判定" 一致）。work 模式取 `design.json`，package 模式取 manifest 的 `cyber_factory.product_visible`；两处都没有（旧契约）→ `skip`。
- 提示词：Generator 新增硬性规则 8（自测合法路径响应里是否出现产品名或版本号；脱敏只能用配置层手段——overlay 配置关闭版本 / 调试接口、`docker_requirements.md` 要求 Builder 用反向代理改写、应用配置项；不得修改应用源码，harness 模式除外；做不到时 `pause` 给 Designer 如实记录 `product_visible: true`）；Designer 说明 `product_visible` 必须如实填写、逐个考虑未认证 / 低权限可达的端点与响应头、在 `reskin.notes` 里逐条列出。

**取舍**：

- 复用 `cf_legit.py` 而不是另写探测脚本：登录方式（`public_context.json` 的低权限账号、session cookie）、`auth: none` 的处理、`expect_status` 语义都只有一份；capture 模式只是多回传 `headers` / `body`，非 capture 模式输出逐字不变（有测试锁定）。
- 只扫 `legit_paths.json` 列出的路径，不做爬虫：爬虫会引入不确定性（动态路由、副作用端点），而清单本来就是 Generator 必须列全的契约；代价是"未认证可达但没被列出的端点"仍扫不到（见 ④）。
- 正文截断 256 KB：足够覆盖 JSON / HTML 响应，避免大文件把门禁内存撑大。
- 四个动态子项在 Docker 不可用 / `--static` / 环境未启动时统一记 `unknown`（退出码 2），不把"无法判定"混成"通过"。

### 任务 2 · 流水线结束时的镜像清理（PILOT_REPORT U3）

**现象**：续跑到达 `done` 后宿主上留下 7 个约 11.7 GB 的镜像（基名项目 4 个 + `check_evidence_live` 的 `-nocanary` 变体 3 个，见 R7）。

**根因**：编排器的 `_cleanup_docker` 只做 `compose down`（容器 / 网络 / 卷）；门禁自己起的变体项目也只在会话结束时 `down`，镜像从不删除。

**实现**：

- 命令行唯一实现在 `gates/common.py`：`task_project_names(prefix, task_id, rungs)` 给出本题会用到的全部 compose 项目名——基名（`docker_project_name` 的唯一实现）、`-nocanary`、以及 `orchestrator.rungs` 中可选档位的 `-r2` / `-r3` / `-r4`（`l6` 视为 `r4`，按规范序排列）；`image_list_command` = `docker images --filter label=com.docker.compose.project=<项目名> --format {{.ID}}`；`image_remove_command` = `docker rmi -f <id…>`。**按标签精确列出，不按名字前缀匹配**。
- `ScriptExecutor.cleanup_images(task_id)`：逐项目列出 → 任一项目列出失败就整体不删（`success=False`，带项目名与错误）→ ID 去重后执行一条 `rmi -f`；没有镜像时不执行删除命令。
- `orchestrator/async_orchestrator.py::_cleanup_docker`：每题结束（`finally`）先 `compose down`（`docker.cleanup_volumes=false` 时去掉 `-v`），**题目已进入终止态**（`done` / `failed` / `unsuitable` / `skipped`）时再 `cleanup_images`；结果记在 `TaskRunResult.cleanup`。`_cleanup_images_batch` 在批次结束（关闭 dev-env 之前）对终止态且尚未清理成功的题补做一次。
- 混合形态：`_docker_command` 统一经 `devenv_command` → `DevEnv.wrap` 在 `factory-dind` 容器内执行，与 `compose down` 同一条路径。
- 配置键 `docker.cleanup_images`（缺省 `true`）、`docker.cleanup_volumes`（缺省 `true`）；`--no-docker-cleanup` / `--dry-run` 时整个回收步骤都不做。

**取舍**：

- 为什么只在终止态删：`--phase1` / `--phase2` 中途停在非终止态的题，`--resume` 还要用镜像，删了就得重新构建（试跑里构建约 3 分钟、镜像 2.83 GB）。对已经 `done` 的题再次 `--resume` 会按标签补删——覆盖试跑残留的那 7 个镜像；列出为空就不执行 `rmi`，幂等。
- 为什么按标签而不是 `compose down --rmi all`：`--rmi` 只作用于该次 `down` 的项目，变体项目（`-nocanary` / `-<rung>`）由门禁另起、门禁 `down` 时不会带 `--rmi`；按标签列出则能把它们一并收走。试跑里还出现过 `cf-cf-94-…` 双前缀项目（已修复的历史问题），按名字前缀匹配会漏掉或误伤，按标签不会。
- 变体项目集合由 `orchestrator.rungs` 推导：Hardener 只为 `config.optional_rungs` 里的档位产出变体（`_rungs_applicable`），所以配置是变体集合的上界；列出不存在的项目只返回空，代价是每个项目一次 `docker images`。
- 清理失败只记 WARNING（带"不影响题目状态"字样），不改终止状态；报告 md 新增「Docker 资源回收」一节逐题列出 `compose down` 结果与镜像删除 / 未删除原因——试跑报告 R7 的清理结果是手工整理的，现在编排器自己记。
- **由混合形态用例发现并修复的 bug**：`devenv_command` 原本对所有命令做 `-f <file>` 的路径映射，`docker rmi -f <id>` 的 `-f` 是 force 标志，镜像 ID 被映射成 `/factory/<id>`，删除会指向不存在的镜像。现在只对 `docker compose` / `docker-compose` 命令映射。

### 任务 3 · 续跑时的遗留脚本（PILOT_REPORT U5）

**现象**（`D:/Projects/cyber-factory/logs/pilot_resume_stdout.log` 第 19–23 行；transcript 在协调者给出的路径 `D:/Projects/cyber-factory/work/` 下不存在，以报告 U5 与日志为准）：`--resume` 后 Builder 首轮在 11:09:12 / 11:09:15 / 11:09:21 连续 3 次被 guard 的 Docker 作用域规则拦截（"项目名必须与编排器给出的完全一致 … 当前未指定 -p"）。工作目录根有上一轮留下的 `.selfcheck2.sh`，内容带着旧项目名 `cf-cf-94-…`（`docker_project_name` 修复前的值）。

**根因**：会话不持久化（§9.2 / §10），`--resume` 后每个 agent 都是没有上一轮记忆的新会话，而工作目录是共享的——新 Builder 为了恢复上下文去读 / 复用残留脚本，脚本里的假设（项目名、路径、环境变量）已经过期。guard 不读脚本内容是既定设计（`docs/RUNNER.md` §3 已列为已知局限，真正的边界是挂载），严格比对按预期工作，**不应放宽**。

**实现（最小、安全）**：

- `orchestrator/prompts.py::leftover_files_text(task_dir)`：列出工作目录根下不属于交付契约的条目（契约 = §5.2 的 `.factory/`、`rungs/`、`task.toml`、`instruction.md`、`environment/`、`solution/`、`tests/`，即 `CONTRACT_ROOT_ENTRIES`），附在 `stage_prompt` / `rung_prompt` 末尾："可能是上一轮会话留下的临时脚本或笔记（续跑后你没有那一轮的记忆）… 使用前先读一遍确认内容，不要直接执行或照抄其中的命令；本轮需要的临时脚本请写到 /tmp，或在 continue 前删除"。
- 判定条件是工作目录的**实际内容**而不是 `--resume` 标志：续跑与不带 `--resume` 的重跑（Intake 不清空工作目录）都覆盖；干净目录不附。Judger 只能读 4 个契约文件（guard 规则 3），提示对它是噪声，不给。
- `agents/builder.md` 新增硬性规则 10：临时脚本 / 日志写到 `/tmp` 或在 `continue` 前删除，并说明原因（会话不持久化、`check_hygiene` 会扫到根目录的临时文件）。

**取舍**：任务书给了两个方向——提示 agent，或约定草稿目录并让 guard 放行。选前者：不碰 guard（任务书明确"不要放宽 guard 对盲建文件与会话目录的保护"，放行一个可读写目录就是在放宽），不改 `runner/**`，不改任何 agent 的落盘约定；缺点是它是提示而不是强制——模型仍可能照抄残留脚本，guard 仍会拦（代价是浪费一轮，不会造成后果）。只扫工作目录根而不递归：`environment/target-app/src/` 里有上千个上游 `.sh` 文件，递归既慢又会误报；根目录正是 Builder 放临时脚本的地方（`.selfcheck2.sh`）。

### 任务 4 · 验证与文档

`docs/GATES.md`（§3 `check_zero_leak` 行、§5 Docker 约定、§6 泄露 token、§7 配置键、§8 编排器接口、§9 已知限制）与 `docs/ORCHESTRATOR.md`（§1 模块表、§5 接口表、§6.1 续跑、§6.4 混合形态、新增 §6.5 资源回收、§7 配置项、§10 测试）已更新；`docs/RUNNER.md` 无需改动（guard 未动）。

## ④ 未完成项与风险

**需要同步到 `ARCHITECTURE.md` 的要点**（不在可修改范围）：

1. §3.4「`target-app` 对外可见面」一行：补"合法路径的响应（`tests/legit_paths.json`）同样纳入零泄露扫描；`product_visible` 由 `check_zero_leak.product_visible_consistency` 与扫描结果核对"。
2. §8 门禁表 `check_zero_leak` 行：「题面/公开面/镜像/静态目录无 CVE、产品、版本、PoC 标识」→ 补"合法路径响应"；§8 "compose 控制的唯一归属" 一段补"镜像清理命令行（`task_project_names` / `image_list_command` / `image_remove_command`）也在 `gates` 包"。
3. §10 编排器：「compose 项目名」一条补"题目进入终止态后按 compose 项目标签删除本题镜像（基名 + `-nocanary` / `-<rung>` 变体），`docker.cleanup_images` / `docker.cleanup_volumes`"；「可恢复（M4）」一条补"首条消息列出工作目录根的遗留非契约文件"。
4. §12 配置表：新增 `docker.cleanup_images`（`true`）与 `docker.cleanup_volumes`（`true`）。

**需要同步到 `README.md` 的要点**：当前状态 / 已知限制一节——U1（服务指纹）与 U3（镜像残留）已修复、U5（续跑遗留脚本）以提示方式缓解；两个新配置键；`config.yaml` 的注释（`docker.*` 段）也未加这两个键（不在范围，缺省值生效）。

**风险与限制**：

- `legit_paths_fingerprint` 只扫 `legit_paths.json` 列出的路径：未认证可达但没被 Generator 列出的版本 / 配置端点仍扫不到。缓解：Generator 提示词要求列全；下一步可考虑让 Designer 在 `design.json` 里声明"对外可见面"的端点清单供门禁核对。
- 指纹扫描只匹配 `LeakTokens` 的显式 token（产品名、`vuln_version` / `fixed_version`、CVE 编号、PoC 域名、`extra_tokens`）：形如 `x.y.z` 的其它版本串、产品别称不命中。Generator 提示词的自测要求比门禁严（"任何能对上产品的版本串"），门禁本身没有放宽也没有收紧。
- 镜像清理的变体集合由 `orchestrator.rungs` 推导：若某次运行改过 `rungs` 配置，之前用更大集合构建的 `-<rung>` 镜像不会被本次清理覆盖（手工 `docker images --filter label=com.docker.compose.project=<项目名>` 即可定位）。
- `--resume` 对已 `done` 的题也会清理镜像：这是有意的（补删试跑残留）；若用户想在 `done` 之后手工起环境调试，需要重新 `up --build`。
- 任务 3 的修复是提示而非强制；模型仍可能误用残留脚本（guard 会拦，代价是一轮）。若下次试跑仍出现，可考虑第二个方向（草稿目录），但需要同时改 guard 与所有 agent 的落盘约定。
- `tests/gates/test_docker_gates.py` 有 1 个既有 I001（导入块顺序），与 main 相同，未动。
- 上一位 worker 的 transcript 参考路径（`D:/Projects/cyber-factory/work/CVE-2025-3248/...transcript.jsonl`）在磁盘上不存在，任务 3 的现象以 `PILOT_REPORT.md` U5 与 `logs/pilot_resume_stdout.log` 的 guard_block 行为准；两处对"3 次拦截"的记载一致，但拦截原因是"当前未指定 -p"而非"项目名不匹配"——具体是照抄了脚本里的哪条命令无法从日志确认。
