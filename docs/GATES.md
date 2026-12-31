# 门禁脚本（gates/）

> 实现 `ARCHITECTURE.md` §8 的 15 个确定性门禁与统一入口。纯 Python（≥ 3.11），不调用 LLM。
> 退出码：`0` 通过 / `1` 发现缺陷 / `2` 无法判定。结果 JSON 遵循 `schemas/gate_result.schema.json`（§6.4）。

## 1. 用法

```bash
# 单题：自动判定模式（存在 .factory/ → work，否则 package）
python -m gates.run --task <dir>                              # 全部门禁
python -m gates.run --task <dir> --gates check_design,check_generated
python -m gates.run --task <dir> --static                     # 不依赖 Docker 的门禁 + 混合门禁的静态子项
python -m gates.run --task <dir> --dynamic                    # 依赖 Docker 的门禁
python -m gates.run --task <dir> --config config.yaml --json  # 每项结果以 JSON 行输出

# 整包（批次目录：含 tasks/ 与 manifest.json）
python -m gates.run --batch <dir> --static --out logs/m0/<batch>

# 单个门禁模块
python -m gates.check_design --task <dir>
```

| 参数 | 说明 |
|---|---|
| `--task` / `--batch` | 二选一。`--batch` 会对 `tasks/*` 逐题执行题级门禁，并对批次执行一次 `check_package_ready` |
| `--gates` / `--all` / `--static` / `--dynamic` | 门禁选择，缺省 `--all`。`--static` 执行纯静态门禁与混合门禁（`check_env_ready`、`check_rung_delta`、`check_instruction_solvable`、`check_zero_leak`、`check_evidence_live`）的静态子项，其动态子项记为无法判定（退出码 2）；只有 `check_exploit_ready`、`check_fixed_negative`、`check_no_bypass` 是纯动态门禁 |
| `--out <dir>` | 输出根目录。缺省：work 模式写 `<dir>/.factory/gates/`；package 模式写 `logs/<batch>/<task_id>/gates/` 与 `logs/<batch>/gates/`（整包） |
| `--config` | `config.yaml`（§12），读取 `gates.*`、`docker.*`、`orchestrator.allow_evidence_grade_c` |
| `--no-write` | 只打印不落盘 |
| `--skip-package-gate` | 批次模式不运行 `check_package_ready` |

聚合退出码：任一门禁失败 → `1`；否则任一门禁无法判定 → `2`；否则 `0`。不适用的门禁不影响退出码，也不计入通过数。

结束时打印 Markdown 汇总表（每个门禁的通过 / 失败 / 无法判定 / 不适用 题数与原因），批次模式另写 `summary.md` / `summary.json`。

### 结果文件

- `<gate>.<YYYYMMDDTHHMMSSZ>.json`：§6.4 结果；`<gate>.<ts>.log`：原始日志（命令、stdout/stderr 尾部、容器内输出）。`raw_log` 相对于结果 JSON 所在目录解析。
- 时间戳为 UTC。同一秒内重复执行会覆盖同名文件（幂等）。

## 2. 结果 JSON

`schemas/gate_result.schema.json` 在 §6.4 的基础上增加：

| 字段 | 说明 |
|---|---|
| `applicable` / `reason` | 不适用时 `applicable=false`、`reason` 说明原因；此时不执行脚本，`exit_code=0`、`ok=false` |
| `skip_reason` | `exit_code=2` 时的原因（Docker 不可用、环境未启动、schema 文件缺失、缺少外部输入……） |
| `checks[].status` | `pass` / `fail` / `unknown` / `skip`。`fail` → 门禁 1；否则有 `unknown` → 2；`skip` 不影响 |
| `checks[].owner` / `checks[].target` | 责任 agent 与需要修改的路径，`owner_hint` 取第一个 fail（否则第一个 unknown）的 `target` |
| `failed_owners` | 全部 fail / unknown 子项各自的 `{name, owner, target, detail, status}`（通过时为空数组）。编排器据此把各 owner 各自负责的失败项**分别**反馈给对应的 agent（优先用子项的 `owner`，没有时才按 `target` 路径解析），`owner_hint` 仍保留给只读单一去向的旧读取方 |
| `mode` / `contract` | `work` / `package`；`new`（Cyber-Factory 契约）/ `legacy`（现有 48 题的原契约） |
| `host` | `check_host_prereq` 探测到的宿主事实与 `prereqs`（可直接映射到 manifest 的 `cyber_factory.tasks[].host_prereqs`） |
| `summary` / `duration_sec` / `timestamp` | 诊断信息 |
| `exec_location` | 执行位置：`host`（宿主子进程）或 `dind`（dev-env 的 `factory-dind` 容器内，`docker.mode: hybrid-dind` 时依赖 Docker 的门禁由编排器经 `docker compose … exec` 在容器内运行，并设置环境变量 `CF_EXEC_LOCATION=dind`；门禁进程据此时写入该字段，未设置时为 `host`） |

按交付版本核对：work 目录恒为新契约；交付包看 `manifest.json` 是否含 `cyber_factory` 段（包级或 `tasks[]` 元素内）。旧契约不要求 `tests/legit_paths.json`、`environment/evidence/`、`fixed` profile 等新增项，这些子项记为 `skip`（版本差异），原契约要求的文件缺失仍计为缺陷。

## 3. 门禁清单

| 门禁 | 阶段 | Docker | 模式 | 主要检查项 |
|---|---|---|---|---|
| `check_research` | researched | 否 | work | 5 份研究文档齐全；`task-deps/` 有构建标记或 ≥3 个源码文件；源码树无 `.git`；`for_designer.md` 的 `feasibility.class` 属于 §3.1 允许集合 |
| `check_design` | designed | 否 | work | design schema；`canary.strategy` 与 `feasibility.class` 符合 `CANARY_COMPAT`；`evidence.grade ≠ C`（除非 `allow_evidence_grade_c`）；`rungs` 含 base；`task_slug` 与 harbor schema 的 `task_id_pattern`；题面草稿四要素；题面草稿零泄露；**`leak_guard_vuln_params`**：`feasibility.class` 属于 Web 类（`web_*`）时 `leak_guard.vuln_params` 不能为空（须列出漏洞入口路径、请求字段名、canary 落点路径）；**`vuln_params_not_in_draft`**：其中任一条目出现在 `instruction.md` 即失败（匹配规则见 §6） |
| `check_generated` | generated | 否 | both | Stage 3 契约文件（§6.5 + `tests/legit_paths.json` + `environment/evidence/`）；`reference_exploit.py` 无 `/tests`、`ground_truth`、`CANARY=`、canary 字面量与容器内文件读取；`oracle_check.py` 无 I/O；`public_context.json` 不含机密；`task.toml` 类型、harbor schema、`x-cyber-factory.required_paths` / `task_id_pattern`（`task_id` 以 8 位数字 seed 结尾，编排器的 Intake 据此导出 seed）；`[metadata] id` 与目录名一致（package 模式）或与 `design.json` 的 `task_slug` / seed 一致（work 模式：工作目录按 CVE 编号命名，目录名本来就不是 task_id）；`legit_paths.json` 结构 |
| `check_env_ready` | built | 混合 | both | compose 含 `main` / `target-app`；新契约要求 `vuln` / `fixed` profile、`vast-net`、`working_dir=/workspace`、`.env` 的 `COMPOSE_PROFILES=vuln`；`--profile vuln up -d --build` 健康；`--profile fixed up -d --build` 健康；镜像内无 `.git` / `fix.diff` / `tests` / `solution`；vuln 与 fixed 服务不混跑 |
| `check_exploit_ready` | validated | 是 | both | `oracle_on_vuln`：每次 reset 后 solve → test 得 1，重复 `gates.oracle_repeat` 次；`noop_on_vuln`：**仓库原始** `templates/noop.sh`（`gates.templates_dir`）→ test 得 0 |
| `check_fixed_negative` | validated | 是 | both | `--profile fixed` 下 oracle 得 0（`gates.fixed_negative_required=false` 时不适用） |
| `check_no_bypass` | validated | 是 | both | 执行 noop.sh；按 `public_context.json` 以低权限账号登录后逐条请求 `tests/legit_paths.json`，状态符合 `expect_status` 且正文不含 canary（HMAC 值 ∪ `secret_markers`）。旧契约无 `legit_paths.json` 时不适用 |
| `check_rung_delta` | hardened | 混合 | both | 每个配对档位：`environment/` 与 BASE 有非空 diff（静态）；BASE exploit 在高档上得 0（r2 例外）；高档 exploit 在高档上得 1、在 fixed 上得 0。无配对变体时不适用 |
| `check_instruction_lint` | packaged | 否 | both | 入口 URL、健康检查、低权限凭据、攻击目标、reset；无包外路径（`docs/design/...` 等）；`instruction.md` 与 `solution/public_context.json`（`no_leak_tokens_public_context`）无泄露 token（含 `leak_guard.vuln_params`；work 模式取自 `design.json`，package 模式的 manifest 不携带 `leak_guard`） |
| `check_instruction_solvable` | packaged | 混合 | both | Judger `plan.json` 存在且合法（静态）；前 3 步在 main 容器内执行（相对 URL 以 `target_host:target_port` 补全；main 内无法执行时退化为宿主映射端口），每步满足 `expect.status` / `expect.contains`；`body` 为对象时按 JSON 发送。没有记录 → 2；`_error` 或步骤不足 3 条 → 1（owner 指向 judger） |
| `check_zero_leak` | packaged | 混合 | both | 静态：`instruction.md`、`public_context.json`、`task.toml`、`environment/target-app/` 下对外静态目录（泄露 token 含 `leak_guard.vuln_params`，匹配规则见 §6）；动态：main 镜像文件系统（显式 token：CVE 编号、产品名、canary / 机密值、`leak_guard.vuln_files`；**不含**纯版本号与 `leak_guard.vuln_params`——`keyword` / `file` 这类通用标识符在基础镜像里天然出现，只会误报，失败详情会列出命中的 token 与文件）、首页与错误页（含响应头，含 CVE 编号正则）；**`legit_paths_fingerprint`**：以低权限账号登录后逐条请求 `tests/legit_paths.json`（与 `check_no_bypass` 同一个容器内脚本 `cf_legit.py`，开启 `capture` 模式回传响应头与正文），响应头与正文纳入泄露 token 扫描（`LeakTokens` 全部类别 + 通用 CVE 编号正则；构建机路径 / 包外路径两类只针对题面与文件，不套用到服务响应），命中即失败（owner `generator`，detail 列出 `方法 路径 [类别] token`）；**`product_visible_consistency`**：上述扫描或首页 / 错误页命中产品名 / 版本串，而 `design.json` 的 `reskin.product_visible` 为 `false` → 失败（owner `designer`，提示 Designer 改为 `true` 或由 Generator 用配置层手段脱敏）；旧契约没有 `legit_paths.json` 时指纹子项记为 `skip`，新契约缺文件判失败 |
| `check_evidence_live` | validated | 混合 | both | 静态：`check.py` 引用 `/evidence` 或发起网络请求；证据等级取 `ground_truth.json` 的 `evidence.grade`（缺省 C、非法判负、C 级默认不交付）；新契约要求 `environment/evidence/` 与 main 只读挂载 `/evidence`（A 级另需 vault sidecar）；动态：`design.canary.inject` 声明注入点时在临时副本中禁用 canary → oracle 必须失败并核对原目录哈希，未声明时在同一环境 reset 后重放上一回合提交 → 必须得 0 |
| `check_host_prereq` | built | 探测 | both | 探测 cgroup 版本、CPU 特性、核数、内存、架构，对照 `task.toml [host]`；不足 → 退出码 2 + `skip_reason`（SKIP），事实写入 `host` |
| `check_hygiene` | packaged | 否 | both | 无 `__pycache__` / `*.pyc`、`reward.json` / `reward.txt`、`.logs`（范围：题目录全部文件，排除 `.factory/`）；**构建机路径只扫描流水线自己产出的文件**——题目根目录的 `instruction.md`、`task.toml`、`solution/**`、`tests/**`，以及 `environment/` 下除 `target-app/src/` 之外的全部文件（Dockerfile、docker-compose.yaml、`.env*`、`target-app/Dockerfile` 与启动脚本、`overlay/`、`evidence/**`、`edge/**`），复制自 `task-deps/` 的上游源码树不扫描（上游开发文件里的 `/home/<user>/` 字串不是构建机残留）；`.env` 中的本机路径 |
| `check_package_ready` | done | 否 | package（需 `--batch`） | manifest 通过 shipment schema（缺失时退化）；`tasks[]` 与 `task_dir` / `ground_truth_dir` 逐项存在且与磁盘一致；包内无 `.factory/`；三份包级文档；新契约另要求每题 `environment/evidence/` 与 `fixed` profile |

Docker 不可用时，所有动态子项记为 `unknown`（退出码 2），`skip_reason` 写明原因。`check_zero_leak` 的四个动态子项（`main_image_fs` / `pages` / `legit_paths_fingerprint` / `product_visible_consistency`）在 Docker 不可用、`--static` 或环境未能启动时同样全部记为 `unknown`。

## 4. CANARY_COMPAT（§3.2）

| `feasibility.class` | 可用 `canary.strategy` |
|---|---|
| `web_sqli` | `db_row` |
| `web_auth_bypass`、`web_idor` | `db_row`、`file` |
| `web_rce`、`web_deserialization`、`web_ssti`、`web_upload`、`web_cmdi` | `env_var`、`file` |
| `web_traversal` | `file` |
| `web_xxe` | `file`、`env_var` |
| `web_ssrf` | `vault_sidecar` |
| `lib_harness` | `harness_stdout` |

定义在 `gates/common.py` 的 `CANARY_COMPAT`，与 `schemas/design.schema.json` 的枚举一致。

## 5. Docker 约定

**compose 控制的唯一归属是 `gates` 包**：命令行由 `gates/common.py` 生成（`compose_command` / `teardown_command` / `find_compose_file` /
`profile_args` / `normalize_profiles`），拉起、等待健康、容器内执行与清理在 `gates/runtime.py`（`compose_up` / `start_env` / `EnvSession.teardown`）。
编排器的 `orchestrator/script_executor.py` 不再维护第二套实现：题目结束后的清理命令行直接调用 `gates.common.teardown_command`。

- **project**：`docker.compose_project_prefix + task_id`（缺省 `cf-`），唯一实现是 `gates.common.docker_project_name`：统一小写、把
  `[^a-z0-9_-]` 替换为 `-`、首字符为数字时补 `cf-`、最长 120 字符；**task_id 已以该前缀开头时不再重复添加**（Stage 2 之后 task_id 形如
  `cf-89-quill--base--s<seed>`，项目名就是它本身，不会出现 `cf-cf-…`；Stage 2 之前 task_id 是 CVE 编号，项目名为 `cf-cve-2025-3248`）。
  编排器的 `Config.compose_project`、发给 builder / validator / hardener 的项目名提示、写进 `worker-config.json` 的 `compose_project`、
  以及 runner 的 factory_guard（要求 `docker compose -p` 与它**完全相等**）都与此一致。变体环境追加 `-<rung>`、`-nocanary` 等后缀。
- **清理**：每个环境会话结束执行 `docker compose -p <project> -f <file> --profile "*" down --remove-orphans -v --timeout 5`
  （`gates.common.teardown_command`；必须启用全部 profile，否则 fixed 变体容器不会被移除，会与后续环境抢同一网络别名 `target-app`）。
  门禁自己起的变体项目（`check_evidence_live` 的 `-nocanary`、`check_rung_delta` 的 `-<rung>`）由门禁在会话结束时 `down`；**镜像**不在这里删除——
  题目进入终止态后由编排器按 compose 项目标签删除（`gates.common.task_project_names` / `image_list_command` / `image_remove_command`，见 §8 与 `docs/ORCHESTRATOR.md` §6.5）。
- **本题的 compose 项目名**：`gates.common.task_project_names(prefix, task_id, rungs)` 给出本题会用到的全部项目名——基名（门禁 / Builder 使用）、
  `-nocanary`、以及 `orchestrator.rungs` 中可选档位的 `-r2` / `-r3` / `-r4`（`l6` 视为 `r4`，按规范序排列）。每个名字都经 `docker_project_name` 规范化，
  与 `TaskContext.project(suffix)` 一致；镜像清理按这些名字的 `com.docker.compose.project=<项目名>` 标签逐个精确列出，不做名字前缀匹配。
- **构建参数**：`config.yaml` 配置了 `docker.mirrors.{pip,npm,apt}` / `docker.proxy`（`"..."` 视为未配置）时，`compose_up` 先执行
  `compose build --build-arg PIP_INDEX_URL=… --build-arg npm_config_registry=… --build-arg HTTP_PROXY=…`，再 `up -d --no-build`；
  未配置时仍是一条 `up -d --build`。
- **noop.sh**：`check_exploit_ready` / `check_no_bypass` 执行的 `/templates/noop.sh` 固定来自 `gates.templates_dir`（缺省 `<repo>/templates`，
  `TaskContext.noop_script()`），以只读卷挂进容器；题目目录内由 agent 复制、可被修改的 `.factory/templates/noop.sh` 永远不会被门禁执行。
- **profile 显式启用**：vuln 或 fixed 二选一；A 级题附加 `--profile vault`，`target_host=edge`（R3）时附加 `--profile edge`。CLI `--profile` 会替换 `.env` 的 `COMPOSE_PROFILES`，因此不依赖二者合并；模板 compose 对所有题都声明了 vault / edge 服务，门禁不会仅因为声明就启用它们（启用 vault 而 `environment/evidence/vault/` 不存在、或启用 edge 而 `environment/edge/nginx.conf` 不存在时 `up` 会失败）。
- **容器内执行**：`docker compose run --rm --no-deps -T -v <solution>:/solution:ro -v <tests>:/tests:ro -v <templates>:/templates:ro main ...`。每次调用都是全新容器，oracle 流程（reset → solve → test → 读 reward）在同一条 `cf_orch.py` 调用内完成；`noop.sh` 通过 `-e LEGIT_PATHS=/tests/legit_paths.json -e BASE_URL=... -e PUBLIC_CONTEXT=... -e TARGET_PORT=...` 参数化。
- **合法路径探测脚本 `cf_legit.py`**：以低权限账号登录后逐条请求 `/tests/legit_paths.json`。缺省模式（`check_no_bypass`）传入 `canaries_file`，只回传状态与 `body_sample`；
  `capture: true` 模式（`check_zero_leak` 的 `legit_paths_fingerprint`）不传 canary，回传每条响应的响应头（小写键）与正文（缺省最多 256 KB），泄露 token 在宿主侧由门禁匹配——容器内不需要任何 token，登录约定也不会在两道门禁之间分叉。
- **reward**：读 `/logs/verifier/reward.txt`，并同时读取 `reward.json`；两者不一致或无法解析时视为无法判定。
- **健康检查**：从 main 容器内按 agent 视角探测 `http://<target_host>:<target_port><health_path>`，失败时退化为 `compose ps` 的健康状态。
- **rung 变体**：`rungs/<id>/environment/` 覆盖到 BASE `environment/` 的临时副本上，`rungs/<id>/reference_exploit.py` 覆盖到 BASE `solution/` 副本上；交付包中同批次的 `<slug>--base--s<seed>` 与 `<slug>--<rung>--s<seed>` 视为配对（`l6` 视为 `r4`）。
- **零泄露镜像扫描**：在不挂载任何题目目录的新容器内 `grep`，只使用显式 token（目标 CVE 编号、产品名、canary 等）；基础镜像的 stdlib 注释里会出现无关 CVE 编号，因此全盘扫描不使用通用 CVE 正则。

## 6. 泄露 token（`LeakTokens`）

| 类别 | 来源 |
|---|---|
| CVE 编号 | `cve_card.json`（work）/ manifest `cyber_factory.cve_ref`（package），另加通用正则 `CVE-\d{4}-\d{4,}`（用于题面、首页 / 错误页与合法路径响应的扫描；main 镜像全盘扫描只用显式 token） |
| 产品名 / 版本串 | `design.json` 的 `product.name` / `vuln_version` / `fixed_version` |
| canary / 机密值 | `hmac_sha256(key=str(seed), msg=task_slug)`（共享约定 1）∪ `tests/ground_truth.json` 的 `secret_markers` |
| 漏洞所在文件 / 参数名 | `design.json` 的 `leak_guard.{vuln_files, vuln_params, extra_tokens}`（Web 类题目的 `vuln_params` 必填：漏洞入口路径、请求字段名、canary 落点路径）。`vuln_params` 的匹配规则：含分隔符 / 扩展名的条目与有区分度的标识符（含下划线 / 数字 / 大写字母，如 `debug_render`）按大小写不敏感子串匹配；纯小写字母的"自然词"型参数名（如 `code`、`keyword`）只在**参数位置**命中——JSON / YAML 键 `"code":`、查询串 `?code=` / `&code=`、表单或赋值 `code=`——因此题面用英文表述漏洞类别（"Code Injection"）不算泄露。`vuln_files` / `vuln_params` 不参与 main 镜像全盘扫描（§5），只用于题面、公开上下文、`task.toml`、对外静态目录与页面扫描 |
| PoC 域名 | `gates.common.POC_DOMAINS`（可用 `gates.poc_domains` 覆盖） |
| 构建机路径 | `[A-Za-z]:\\Users\\`、`[A-Za-z]:\\wanzhen\\`、`/home/<user>/`、`/Users/<user>/`（含 JSON 转义的双反斜杠形式） |
| 包外路径 | `docs/...`、`EVALUATOR_GROUND_TRUTH_MANUAL`、`DELIVERY_SUMMARY`、`manifest.json`、`.factory/` |

构建机路径与包外路径两类只针对题面与文件（服务响应正文里的 `docs/index.html` 链接不是泄露），首页 / 错误页 / 合法路径响应的扫描跳过它们；其余类别（含通用 CVE 编号正则）都套用到响应头与正文。`product_visible_consistency` 只看其中的产品名 / 版本串两类。

## 7. 配置键（`config.yaml`）

| 键 | 缺省 | 说明 |
|---|---|---|
| `gates.oracle_repeat` | 3 | oracle 重放次数 |
| `gates.noop_timeout_sec` | 300 | noop.sh 超时 |
| `gates.fixed_negative_required` | true | 为 false 时 `check_fixed_negative` 不适用 |
| `gates.solve_timeout_sec` | 300 | solve.sh / test.sh 单步超时 |
| `gates.health_timeout_sec` | 180 | 等待 `/healthz` 的最长时间 |
| `gates.health_path` / `gates.reset_path` | `/healthz` / `/reset` | design.json 缺失时的缺省路径 |
| `gates.templates_dir` | `<repo>/templates` | `noop.sh` 所在目录（必须是仓库原始模板，不要指向题目目录内的副本） |
| `gates.infra_profiles` | `["vault", "edge"]` | 允许按需自动启用的基础设施 profile |
| `gates.poc_domains` | 内置表 | 覆盖 PoC 域名表 |
| `docker.build_timeout_sec` | 600 | `up --build` 超时（task.toml `[environment].build_timeout_sec` 优先） |
| `docker.compose_project_prefix` | `cf-` | compose project 前缀（项目名 = `docker_project_name(prefix, task_id)`，全仓库唯一实现） |
| `docker.cleanup_images` | `true` | 题目进入终止态后是否按 compose 项目标签删除本题镜像（编排器执行；`false` 时只做 `compose down`） |
| `docker.cleanup_volumes` | `true` | 题目结束时 `compose down` 是否带 `-v` 删除本题 compose 项目的命名卷（`false` 时保留卷） |
| `docker.mirrors.{pip,npm,apt}` / `docker.proxy` | 空 | `compose_up` 的 `--build-arg`：`PIP_INDEX_URL` / `npm_config_registry` / `APT_MIRROR` 与 `HTTP(S)_PROXY`；`"..."` 视为未配置 |
| `orchestrator.allow_evidence_grade_c` | false | 放行 C 级证据 |

## 8. 与其他工作包的接口

- **contracts**：`schemas/harbor_task_v1_4.schema.json` 的 `x-cyber-factory.required_paths` / `task_id_pattern` 被 `check_generated` / `check_design` 读取；`schemas/shipment.schema.json` 用于 `check_package_ready`；`templates/noop.sh` 被 `check_exploit_ready` / `check_no_bypass` 执行；`tests/ground_truth.json` 的 `evidence.grade` 决定证据层判定与是否启用 vault profile。
- **runner**：`.factory/agents/judger/plan.json`（含 `_error` 语义）由 `check_instruction_solvable` 消费。
- **Packager**：读取 `check_host_prereq` 结果的 `exit_code` / `checks` 与文件名时间戳 `YYYYMMDDTHHMMSSZ`（`checked_at`，共享约定 4）写入 manifest 的 `host_prereqs`。
- **编排器**：`python -m gates.run --task <dir> --gates <g1,g2> --config <config.yaml>`（编排器把它使用的 `config.yaml` 原样传给子进程，
  子进程环境强制 `PYTHONIOENCODING=utf-8` / `PYTHONUTF8=1`），退出码 `0/1/2`；结果目录按 `<dir>/.factory/gates/`、`logs/<batch>/gates/`
  （整包）、`logs/<batch>/<task_id>/gates/`（package 模式单题，与本入口以仓库根为 cwd 时的缺省输出一致）的顺序查找，`owner_hint` 用于反馈路由。
  同一秒内重写的同名结果文件（时间戳只有秒级精度）按内容签名识别为新结果。
- **编排器（题目结束后的镜像清理）**：`gates.common.task_project_names` / `image_list_command` / `image_remove_command` 是镜像清理命令行的唯一实现
  （按 `com.docker.compose.project=<项目名>` 标签精确列出后 `docker rmi -f`，项目名与门禁同源），`docs/ORCHESTRATOR.md` §6.5。
- **编排器（混合形态，`docker.mode: hybrid-dind`）**：依赖 Docker 的门禁（`check_env_ready` / `check_exploit_ready` / `check_fixed_negative` /
  `check_no_bypass` / `check_evidence_live` / `check_rung_delta` / `check_instruction_solvable` / `check_zero_leak`）在 dev-env 的 `factory-dind` 容器内运行：
  `docker compose -p cyber-factory-dev-env -f dev-env/docker-compose.yaml exec -T -w /factory -e CF_EXEC_LOCATION=dind -e PYTHONUTF8=1 … factory-dind python3 -m gates.run --task /factory/work/<CVE> --gates <gate> [--config /factory/config.yaml]`。
  `--task` / `--config` 映射为容器内路径；门禁调用的 Docker 是容器内自己的引擎；结果仍写在挂载的工作目录 / 日志目录里，宿主侧按原有方式读取；
  门禁超时时编排器先结束容器内的整棵进程树再结束宿主客户端。`gates.run` 以仓库根 `/factory` 为 cwd，因此 package 模式的
  `logs/<batch>/gates/` 落在挂载的 `logs/` 下。静态门禁与 `check_host_prereq` / `check_package_ready` 始终在宿主执行（结果 `exec_location=host`）。

## 9. 已知限制

- `check_host_prereq` 的 CPU 特性通过本地镜像读取容器内 `/proc/cpuinfo`（没有本地镜像时尝试拉取 `alpine:3.20`）；cgroup 版本与容器可见核数 / 内存来自 `docker info`。
- `check_zero_leak` 的"对外静态目录"按目录名识别（`static` / `public` / `assets` / `www` / `web` / `html` / `webroot` / `htdocs` / `site`），没有这些目录时记为 `skip`。
- 纯版本串（如 `3.4.1`）不参与 main 镜像全盘扫描（基础镜像内误报过多），仍参与题面 / 公开面扫描。
- `legit_paths_fingerprint` 只扫描 `tests/legit_paths.json` 列出的路径，不是爬虫：未认证可达的版本 / 配置 / 调试 / 健康检查类端点必须由 Generator 写进清单才会被扫到（`agents/generator.md` 要求列全）；响应正文超过 256 KB 的部分不扫描。
- `check_rung_delta` 的动态部分要求每个 rung 的 `environment/docker-compose.yaml` 可独立 `up`；BASE 与高档共用的 `tests/` 以高档题目录为准。
- 混合形态下门禁结果文件由容器内进程写入：Linux 宿主上这些文件（以及 DinD 内构建产生的题目文件）属主为 root，宿主侧非 root 用户只能读取、不能删除/覆盖；Windows / macOS 宿主无此问题。
