# agents/ · 七类会话的提示词与权限一览

每个文件是一个 pi 会话的系统提示词（`config.yaml: agents.prompts.*` → `agents/<name>.md`），由
`runner/agent_worker.ts --agent <name>` 加载。写法统一为四要素：**Role / Goal / Resources / Verification**，
并在末尾固定「输出契约」：每轮结束必须以
`<result><status>continue|pause|error</status><message>…</message>…</result>` 收尾（§7 XML），
`pause` 时附 `<target_file>` 与 `<reason>`；worker 提取后写入 `.factory/agents/<agent>/<agent>-res.xml`。

## 权限一览

权限由两层保证：`runner/factory_guard.ts` 在 `tool_call` 层**强制**（下表"guard"列），提示词只做说明。

| Agent | Stage | 工具（`AGENT_TOOLS`） | 可读路径 | 可写路径 | Docker | web | 模型建议（§12） |
|---|---|---|---|---|---|---|---|
| `analyzer` | 1 调研 | `read write edit bash grep find ls` + `web_search fetch_content` | 工作目录全部（含 `.factory/cve_card.json`） | `.factory/research/**`（5 份文档 + `task-deps/`） | 否（guard 拦截 `docker`） | **是**（唯一） | `thinking: high`，需要联网检索与较强推理 |
| `designer` | 2 设计 | `read write edit bash grep find ls` | `.factory/research/**`、`.factory/cve_card.json`、`.factory/templates/harbor_task/**` | `.factory/design/**`、`instruction.md`（草稿） | 否 | 否 | 默认（`medium`） |
| `generator` | 3 exploit / 判分器 | `read write edit bash grep find ls` | `.factory/research/**`、`.factory/design/design.json`、`.factory/cve_card.json`、`.factory/templates/**` | `solution/**`、`tests/**`、`environment/target-app/overlay/**`、`environment/evidence/**`、`environment/.env`（仅 `CANARY`）、`instruction.md`、`task.toml`、`.factory/docker_requirements.md` | 否 | 否 | 默认（`medium`） |
| `builder` | 4 构建（盲建） | `read write edit bash grep find ls` | `public.md`、`for_builder.md`、`docker_requirements.md`、`design.sanitized.json`、`task-deps/**`（含 `fix.diff`）、`environment/**`、`.factory/templates/harbor_task/**`、`.factory/templates/evidence/vault/**`；**不可读** `solution/**`、`tests/**`、`for_exploit.md`、`for_grader.md`、`design.json` 原件 | `environment/**`（`target-app/src`、`target-app/Dockerfile`、`docker-compose.yaml`、`Dockerfile`、`.env`、`evidence/`）、`task.toml` 的 `[environment]` / `[host]` | **是**（compose 须 `-p <task_id>`，run 须 `--name <task_id>-*`） | 否 | 默认（`medium`） |
| `validator` | 5 诊断 | `read write edit bash grep find ls` | 工作目录全部（含 `.factory/gates/*`、`solution/**`、`tests/**`） | `environment/**`；`solution/**`、`tests/**` 的改动须经 `pause` 路由给 generator | **是**（同上作用域规则） | 否 | 默认（`medium`） |
| `hardener` | 6 档位（可选） | `read write edit bash grep find ls` | 工作目录全部 | `rungs/<rung_id>/**` | **是**（同上作用域规则） | 否 | 默认（`medium`） |
| `judger` | 7 只读评审 | `read grep find ls` | 仅 `instruction.md`、`solution/public_context.json`、`.factory/research/public.md`、`task.toml`（`find` / `ls` 只能列文件名） | 无（`plan.json` 与 `review.md` 由 worker 从 `<result>` 落盘） | 否 | 否 | `thinking: low`，可用轻量模型 |

所有会话共同的限制：路径必须位于单题工作目录内；不得读写 `.factory/agents/**`（其它会话的 transcript）；
禁止宿主 `pip install` / `npm install` / `apt`；危险命令（`docker … prune`、`rm -rf /`、fork bomb、关机等）
会被 `block + terminate`。

## 输出契约（七份提示词共用）

```xml
<result>
  <status>continue|pause|error</status>
  <message><![CDATA[给编排器的简短说明]]></message>
  <!-- 仅 pause 时 -->
  <target_file>相对工作目录的文件路径</target_file>
  <reason><![CDATA[为什么需要该文件的创建者修改]]></reason>
  <!-- 仅 judger -->
  <plan><![CDATA[{"steps":[{"method":"GET","url":"/","headers":{},"body":null,"expect":{"status":200,"contains":["..."]}}]}]]></plan>
</result>
```

- `<status>` 请写英文小写字面值；写成"暂停 / 继续 / 错误"等同义词时 worker 会映射为 `pause` / `continue` / `error`，但结果块缺失、未闭合、
  状态无法识别、`pause` 缺 `<target_file>`、缺 `<message>` 属于协议格式错误——编排器单独计数（`orchestrator.max_protocol_errors`，缺省 2），
  只要求重发结果块，不计入门禁重试；超过上限按 `failed` 处理。
- `continue`：本轮完成，等待编排器的下一条指令（门禁结果、诊断等）。
- `pause`：需要 `target_file` 的创建者先修改；编排器按 `ownership.json` 路由，修复后再让暂停者继续。
- `error`：无法完成；Analyzer 的 `error` 使该 CVE 进入 `unsuitable`，Hardener 的 `error` 使该档位 `not_applicable`。
- Judger 没有写工具：`<message>` 写入 `.factory/agents/judger/review.md`，`<plan>` 写入 `.factory/agents/judger/plan.json`
  （共享约定 4，`check_instruction_solvable` 取前 3 步执行）。

## 提示词引用的模板与契约

仓库根目录的 `templates/`、`schemas/`、`docs/` 位于 task-dir 之外，guard 不允许 agent 访问。编排器在 Intake 阶段把整个 `templates/`
复制到 `<task_dir>/.factory/templates/`，提示词里的模板引用一律写成相对 task-dir 的题内副本路径：

- `.factory/templates/harbor_task/README.md`：全部 `__CF_<NAME>__` 占位符及填写方；Generator 据此填写骨架（`cp -rn .factory/templates/harbor_task/. .`）。
- `.factory/templates/harbor_task/environment/target-app/Dockerfile`：多阶段约定 `build → vuln / patched → fixed`；
  `docker-compose.yaml`：`target-app`（profile `vuln`）与 `target-app-fixed`（profile `fixed`）为独立服务。
- `.factory/templates/evidence/vault/`：A 级证据 sidecar。
- `.factory/templates/noop.sh`：依赖 `LEGIT_PATHS` 环境变量指向 `tests/legit_paths.json` 的容器内副本。

## 零泄露与盲建的硬约束（门禁与 guard 强制）

- Designer 必须在 `design.json` 的 `leak_guard.vuln_params` 列出漏洞入口路径、请求字段名与 canary 落点路径（Web 类题目为空即 `check_design` 失败）；
  这些字符串不得出现在 `instruction.md` 与 `solution/public_context.json` 中（`check_design` / `check_instruction_lint` / `check_zero_leak` 扫描）。
  纯小写字母的"自然词"型参数名（如 `code`）只在参数位置（JSON 键、`name=`、`?name=`）判定，题面用英文写漏洞类别不受影响。
- Builder 只把 Dockerfile `COPY` 实际需要的子目录复制到 `environment/target-app/src/`，不要整树复制上游仓库（上游开发文件不进入交付包，
  也不参与 `check_hygiene` 的构建机路径扫描）。
- Builder / Validator / Hardener 的 `docker compose -p` 必须与编排器给出的 compose 项目名（每轮提示开头；`worker-config.json` 的 `compose_project`）完全相等。

guard 对 `.factory/templates/` 下的路径放行：盲建规则只针对 task-dir 顶层的 `solution/`、`tests/`，会话目录规则只针对 `.factory/agents/`，
所以 `.factory/templates/harbor_task/solution/…`、`.factory/templates/harbor_task/tests/…` 对所有 agent（含 builder）都可读。

## compose 项目名与容器内路径

- `docker compose` 的项目名 `<project>` = `docker.compose_project_prefix`（默认 `cf-`）+ `task_id`，与门禁脚本使用的项目名相同。
  提示词要求 agent 以编排器本轮提示给出的项目名为准；没有给出时从 `.factory/state.json` 的 `task_id` 字段读取再加前缀。
- `/solution`、`/tests`、`/logs/verifier`、`/workspace`、`/evidence` 是容器内路径，只能出现在 `docker compose -p <project> exec main …` 之后；
  在宿主上直接执行 `bash /solution/solve.sh` 之类的命令会被 guard 的目录外路径规则拦截。
- `runner/test/prompt_commands.test.ts` 会把七份提示词里示范的全部命令逐条过一遍 guard，保证提示词与 guard 一致。
