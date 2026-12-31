# runner/ · pi SDK worker、factory_guard 与 web 工具

运行时层（M1）：实现 ARCHITECTURE.md §9 的"一个进程 = 一个 pi 会话"worker、在代码层强制权限的 `factory_guard`，
以及仅 analyzer 可用的 `web_search` / `fetch_content`。编排器（Python）只通过 §9.2 的 JSON-lines 协议与 worker 交互。

```
runner/
├── agent_worker.ts      # CLI + 主循环（协议、transcript、<result> 提取、退出码）
├── session_factory.ts   # 真实 pi 会话工厂（createAgentSession 等 SDK 调用收口于此；凭据：config.api_key > CYBER_FACTORY_API_KEY > 已存储凭据）
├── session_types.ts     # WorkerSession 接口 / WorkerEvent / WorkerConfig（worker 与测试共用）
├── factory_guard.ts     # §9.3 六条规则：纯函数 checkToolCall + inline extension
├── bash_parse.ts        # bash 命令切分（&& | ; 换行、引号、$(...)、heredoc、内嵌代码）
├── bash_paths.ts        # bash 命令中的路径候选提取（参数 / 重定向 / tee / cd / 内嵌代码）
├── paths.ts             # 路径词法工具（isInside / resolveInTask / pathRuleMatches）
├── agents.ts            # AGENT_TOOLS / AGENT_EXCLUDE / AGENTS_WITH_DOCKER / JUDGER_VISIBLE_FILES
├── protocol.ts          # JSON-lines 分帧、入站解析、出站编码、用量汇总
├── result_xml.ts        # <result>…</result> 提取与 -res.xml 渲染
├── http_proxy.ts        # config.proxy → HTTP(S)_PROXY + undici EnvHttpProxyAgent
├── tools/
│   ├── web_search.ts    # DuckDuckGo HTML（可用 web_search_url 模板替换）
│   ├── fetch_content.ts # fetch + HTML→文本，1 MiB 上限，跟随重定向
│   ├── ddg_parse.ts     # DDG 结果解析（纯函数）
│   └── html_to_text.ts  # HTML→文本（纯函数）
├── scripts/smoke.ts     # 真实模型冒烟（不进 npm test）
└── test/*.test.ts       # node --test，假会话 / 注入 fetch，不触网
```

## 1. 协议（§9.2）

```
Python ──spawn──▶ node runner/agent_worker.ts --agent <name> --task-dir <dir> --config <config.json>
Python ──▶ {"type":"prompt","text":"..."}            # 可多次，同一会话；运行中到达的 prompt 会排队
Python ──▶ {"type":"abort"}                          # 中止当前轮次（session.abort()）
Python ──▶ {"type":"shutdown"}                       # 结束进程（退出码 0）
Worker ──▶ {"type":"ready","agent":"...","pid":123,"model":"provider/model","tools":[...]}
Worker ──▶ {"type":"event","kind":"tool_call","tool":"read","tool_call_id":"...","args":{...}}
Worker ──▶ {"type":"event","kind":"tool_result","tool":"read","tool_call_id":"...","text":"...","is_error":false}
Worker ──▶ {"type":"event","kind":"text_delta","delta":"..."}
Worker ──▶ {"type":"event","kind":"thinking","delta":"..."}
Worker ──▶ {"type":"event","kind":"usage","usage":{...},"turn_usage":{...},"usage_total":{...}}
Worker ──▶ {"type":"event","kind":"agent_settled","aborted":false}
Worker ──▶ {"type":"event","kind":"guard_block"|"guard_terminate","tool":"...","reason":"...","terminate":false}
Worker ──▶ {"type":"settled","status":"continue|pause|error|stalled","res_xml":"<path>","last_text":"...",
                     "usage":{...},"turn_usage":{...},"turn":1,"aborted":false,"status_source":"literal|synonym",
                     "target_file":"(pause 时)", "protocol_error":"(仅结果块格式错误且 status=error 时)",
                     "error":"no progress for N s（仅 status=stalled 时，此时 aborted=true）"}
```

- 一行一个 JSON（UTF-8，`\n` 结尾）；stdout **只有**协议消息，人类可读日志走 stderr。
- `settled` 在每轮 `session.prompt()` 结束后输出一次（无进展超时时提前于 `session.prompt()` 自然返回而输出 `status="stalled"`）；`prompt()` 抛异常时 `status = "error"`、`last_text` 为错误信息。
- `ready`：worker 启动并完成会话构造后立即发出一次 `ready`（在监听 stdin 之前）。编排器 `PiWorker.start()` 收到 `ready` 才返回；若进程在轮次中途被外部杀掉或管道断开（`ConnectionResetError` / `BrokenPipeError` / `stdout closed`），`PiWorker` 不会往旧管道重发，而是先完整 `shutdown()` 清理旧 reader / stderr 任务与 pending future，再 `start()` 新进程等到 `ready` 后发送本轮 prompt。
- `status_source`：`literal`（`<status>` 原文就是 `continue|pause|error`）或 `synonym`（由"暂停 / 继续 / 错误"等同义词映射而来，见"每轮结束时的落盘"）。
- `protocol_error`：回复结尾没有合规的 `<result>` 块（缺失 / 未闭合 / 状态无法识别 / pause 缺 `target_file` / 缺 `message`）时的说明；
  此时 `status` 为 `error`，但编排器把它与 agent 自己返回的 `error` 分开处理（`orchestrator.max_protocol_errors`，不计入门禁重试）。
- **无进展超时（`worker-config.json` 的 `stall_timeout_sec`，缺省 `300` 秒；`<= 0` 关闭）**：每轮 `prompt` 开始时起计时，
  收到模型的任何进展（`text_delta`、`thinking`、`tool_call`、`tool_result`、assistant `message` / `usage`）即刷新最近进展时间；
  **工具执行期间（存在尚未返回 `tool_result` 的工具调用）不启用无进展计时**，长命令由工具自身的 `timeout`（bash 缺省 900s）约束。
  超过 `stall_timeout_sec` 没有任何进展时，worker 调用 `session.abort()`（并在一个内部宽限内等待会话空闲，避免下一轮 prompt 被排进旧 run），
  输出 `status: "stalled"`、`aborted: true`、`error: "no progress for N s"` 的 `settled`（不带 `protocol_error`，`res_xml` 写 `<status>error</status>`）。
  编排器把它识别为可重试的基础设施错误：计入该 agent 的 `retries`（`max_retries` 上限），但不运行门禁、不记为门禁失败。
  会话总时长超时（`agents.timeouts.<agent>`，由 Python 侧 `PiWorker` 计时并发送 `abort`）保持不变，作为最终兜底。
- `usage` / `turn_usage` / `usage_total`：`{input, output, cacheRead, cacheWrite, total, cost}`。
- stdin 关闭（EOF）等价于 `shutdown`：等待进行中的轮次结束后以 0 退出。
- 退出码：`0` 正常；`2` 协议错误（非法 JSON、未知 `type`、`prompt` 缺少 `text`）；`3` 配置错误（参数、config、提示词文件、模型或凭据）。

### 每轮结束时的落盘

| 文件 | 内容 |
|---|---|
| `.factory/agents/<agent>/transcript.jsonl` | 每条 `user` / `assistant` / `toolResult` 消息一行（含 `toolCalls`、`usage`、`stopReason`、`turn`） |
| `.factory/agents/<agent>/<agent>-res.xml` | 从最后一条助手文本提取的 `<result>`，规范化后重写（§7 XML） |
| `.factory/agents/judger/plan.json`、`review.md` | 仅 judger：`<plan>` 与 `<message>` 的落盘（共享约定 4） |

状态词规范化（`runner/result_xml.ts` 的 `normalizeStatus`）：`<status>` 写成"暂停 / 继续 / 错误"及常见同义写法（等待、已完成、失败、`paused`、`failed`…，
大小写与首尾标点不敏感，允许 `status: 暂停` 这类前缀）时分别映射为 `pause` / `continue` / `error`，不视为协议错误——真实试跑中 Builder 把状态写成"暂停"曾被判 error 并消耗一次重试。

提取规则：取文本中**最后一个** `<result>…</result>`；`<status>` 无法识别、`pause` 缺少
`<target_file>`、块未闭合或缺失时，`status` 置为 `error`，`<message>` 以方括号说明原因并保留原文。

## 2. 启动示例

`config.json`（字段来自 §12 `models.*`，`prompts_dir` 相对路径按进程 cwd 解析，建议传绝对路径）：

```json
{
  "provider": "magpie",
  "model": "glm-5.4",
  "thinking": "medium",
  "prompts_dir": "/abs/path/to/cyber-factory/agents",
  "proxy": "",
  "web_search_url": "https://html.duckduckgo.com/html/?q={query}",
  "task_id": "cf-89-quill--base--s20260101",
  "compose_project": "cf-89-quill--base--s20260101",
  "allowed_outside_paths": []
}
```

- `provider` / `model` / `prompts_dir` 必填；`model` 写短名即可（找不到时会再试 `auto/<model>`）。
- `thinking`：`off | minimal | low | medium | high | xhigh | max`，缺省交给 SDK 默认值。
- `proxy`：写入 `HTTP_PROXY` / `HTTPS_PROXY` 并给全局 fetch 装上 undici `EnvHttpProxyAgent`（模型调用与 web 工具都走代理）。
- `web_search_url`：提供方模板，`{query}` 会被 URL 编码后替换。
- `task_id`：覆盖 docker 作用域校验使用的 id（默认取 `--task-dir` 的目录名）。编排器写入的是 `state.json` 当前的 task_id
  （Stage 2 之前为 CVE 编号，之后为 `cf-…--base--s<seed>`），与编排器发给 agent 的 compose 项目名同源。
- `compose_project`：编排器算好的 compose 项目名（`gates.common.docker_project_name(prefix, task_id)`，与每轮提示开头的
  `compose 项目名：`、门禁与清理所用 的项目名同源）。给出时 builder / validator / hardener 的 `docker compose -p` /
  `--project-name` / `COMPOSE_PROJECT_NAME=` 必须与它**完全相等**；未给出时（如 `scripts/smoke.ts`）退回"包含 task_id"的宽松校验。
- `allowed_outside_paths`：bash 路径规则 3 额外放行的目录（绝对路径），例如编排器挂给 agent 的仓库级模板目录。
- 凭据（§11：模型凭据不得写入工作目录）按以下优先级解析，config 文件里**不要**写 `api_key`：
  1. `config.api_key`（仍兼容，优先级最高）；
  2. 子进程环境变量 `CYBER_FACTORY_API_KEY`（推荐：编排器经 `env=` 传给 worker，`--config` 文件只含非机密字段）；
  3. pi 已存储的凭据（`~/.pi/agent/auth.json`、`models.json` 或 provider 自己的环境变量）。

  使用 1 或 2 时，密钥只交给 pi `ModelRuntime` 的内存凭据库（不落盘），worker 随即从进程环境中删除
  `CYBER_FACTORY_API_KEY`——agent 的 bash 工具会继承 worker 的环境变量，不删除的话模型一条 `env` 就能读到凭据。
  三者都没有时 worker 以退出码 3 结束，并在 stderr 提示设置 `CYBER_FACTORY_API_KEY`。

```bash
# 编排器视角（Python）
proc = await asyncio.create_subprocess_exec(
    "node", "runner/agent_worker.ts",
    "--agent", "builder", "--task-dir", task_dir, "--config", config_path,
    stdin=PIPE, stdout=PIPE, stderr=PIPE)
proc.stdin.write(b'{"type":"prompt","text":"..."}\n'); await proc.stdin.drain()
line = await proc.stdout.readline()          # ready / event / settled ...
```

Node ≥ 22.18 可直接运行 `.ts`（原生类型剥离）；更旧的 Node 用 `node --import tsx runner/agent_worker.ts …`
并在 `runner/` 下先 `npm install`。编排器侧由 `runner.command` 模板的 `{node_flags}` 占位符实现：`PiWorker.node_flags()` 探测
`node --version`，低于 22.18 时把 `{node_flags}` 展开为两个参数 `--import tsx`，否则去掉该参数（不会留下空参数）；
用户自定义模板没有 `{node_flags}` 时，编排器仍会在脚本路径前补上 `--import tsx`。会话构造要点：系统提示词 = `agents/<agent>.md` 全文；`DefaultResourceLoader`
关闭用户级扩展 / skills / 提示词模板 / 上下文文件 / 主题 / `APPEND_SYSTEM.md`；设置用 `SettingsManager.inMemory()`，
不读用户的 `settings.json`；只挂 `factory_guard` 一个 inline extension；`SessionManager.inMemory(taskDir)`。

## 3. factory_guard 规则表（§9.3）

入口 `checkToolCall(agent, taskDir, toolName, input, { taskId?, onBlock?, allowedOutsidePaths? }) -> { block, reason, terminate? }`，按顺序：

| # | 规则 | 适用 | 拦截条件 | 结果 |
|---|---|---|---|---|
| 0 | 工具白名单 | 全部 | judger 只允许 `read / grep / find / ls`；其它 agent 只允许 `AGENT_TOOLS[agent]` | block |
| 4 | 危险命令 | 全部 | `docker system/container/image/volume/network prune`、`docker rm/stop/kill $(docker ps …)`、`rm -rf /`、`rm -rf /*`、`rm -rf ~`、`mkfs.*`、`dd … of=/dev/`、`> /dev/sd*`、fork bomb、`while true … done`（上游移植）、`shutdown/reboot/halt/poweroff` | **block + terminate** |
| 6 | 宿主包管理器 | 全部 | 命令位置的 `pip/pip3 install`、`python -m pip install`、`npm install/i/add/ci`、`pnpm/yarn …`、`apt`、`apt-get`；`sudo` / 环境赋值 / `xargs` / `bash -c "…"` / `&&` `\|` `;` 拼接都会被识别 | block |
| 5 | Docker 作用域 | builder / validator / hardener | `docker compose` 的项目名与 `composeProject`（worker-config 的 `compose_project`）不相等——缺 `-p`、写成别的名字、少了或多了一层前缀都拦截；`-p "$P"` / `${P}` / `COMPOSE_PROJECT_NAME=x;` 按同一条命令里更早的 `P=x` / `export P=x` 赋值解析后再比对，查不到仍拦截；没有 `composeProject` 时只要求项目名包含 task_id（大小写不敏感）。`docker run` / `docker container run` 缺 `--name <task_id>-*` | block |
| 5' | 无 Docker 权限 | 其它 agent | 任何 `docker` / `docker-compose` 命令 | block |
| 1 | 工作目录边界 | 全部 | `read / write / edit / grep / find / ls` 的 `path` resolve 后不在 `task-dir` 内；或落在 `.factory/agents/**` | block |
| 2 | 盲建 | builder | 上述工具的 `path` 落在 `solution/**`、`tests/**`、`.factory/research/for_exploit.md`、`for_grader.md`、`.factory/design/design.json`（放行 `design.sanitized.json`） | block |
| 3 | 只读可见范围 | judger | `read` / `grep` 的 `path` 不是 `instruction.md`、`solution/public_context.json`、`.factory/research/public.md`、`task.toml` 之一；`grep` 未指定 `path` | block |
| 1' | bash：会话目录 | 全部 | bash 命令中任何位置的路径解析后位于 `<task-dir>/.factory/agents/`（相对、绝对或 `../` 回绕） | block |
| 2' | bash：盲建 | builder | bash 命令中的路径解析后位于 `solution/**`、`tests/**`、`.factory/research/for_exploit.md`、`for_grader.md`、`.factory/design/design.json`；放行 `design.sanitized.json`、`templates/**`、`task-deps/**/fix.diff` | block |
| 3' | bash：目录之外的绝对路径 | 全部 | 参数是 `task-dir` 之外的绝对路径（`/x`、`C:/x`、`~`、`$HOME`）或以 `../` 开头的逃逸，且命令不是 docker / git / node / npm 等；放行 `/tmp`、`/var/tmp`、系统临时目录、`/dev/null` 等设备、`/proc` 与 `/sys`（`*/environ` 除外）、node 可执行文件、runner 自身路径、`allowedOutsidePaths`；**列出型命令**（`df`、`du`、`ls`、`ll`、`tree`、`stat`、`file`、`lsblk`、`findmnt`）的绝对路径参数不套用本条（只列目录 / 看占用，不读写文件；`..` 逃逸、重定向目标与会话目录规则照常）；`for <var> in <词表>` 的词表在同一条命令里出现 `http://` / `https://` 时视为 URL 路径、不套用本条，没有 URL 时仍按普通参数检查 | block |

放行说明：`task-deps/` 内的 `fix.diff` 对 builder **可见**（`fixed` profile 的 `patched` 阶段需要它，
见 `templates/harbor_task/`）；编排器在 Intake 阶段把仓库的 `templates/` 复制到 `<task-dir>/.factory/templates/`，
该目录下的骨架路径（含 `harbor_task/solution/…`、`harbor_task/tests/…`）对所有 agent 可读——盲建规则只针对 task-dir
顶层的 `solution/`、`tests/`，会话目录规则只针对 `.factory/agents/`；仓库根目录的 `templates/`、`schemas/`、`docs/`
位于 task-dir 之外，agent 不能直接访问；`docker run … pip install`、`docker compose exec … npm install`、`cat > Dockerfile <<EOF … RUN pip install` 等
容器内 / Dockerfile 内的安装不被规则 6 拦截；路径解析是纯词法的，不解析符号链接。

### bash 路径规则（1' / 2' / 3'）如何工作

文件工具的路径受 SDK 参数约束，bash 命令却是自由文本，所以 guard 用 `bash_parse.ts` 把命令切成片段与词，
再用 `bash_paths.ts` 提取"路径候选"，逐个套用规则 1 / 2 / 3（`factory_guard.ts` 的 `bashPathReason()`）：

| 检查对象 | 说明 |
|---|---|
| 普通参数 | `cat`、`head`、`cp`、`tar`、`find -path`、`docker cp` 的宿主路径等；`--opt=/abs` 与 `key=/abs` 取值 |
| 文本处理命令的模式位置 | `grep` / `egrep` / `fgrep` / `rg` / `ag` / `sed` / `awk` / `gawk`：**第一个非选项参数是模式 / 脚本 / 程序文本，不当路径**（续跑批次 Builder 的 `grep -rn '/home/' …`、`'/bower_components/'`、`'/tests/'` 曾被当成绝对路径拦截）；带值选项按 GNU 风格解析（`-rn` 簇、`-ePAT` / `--regexp=PAT` 紧附、`-e PAT` 分开、`--` 结束选项），只有 `file` 类型的值（`--exclude-from=FILE`、`ag -p PATH`）与 `pattern-file` 类型（grep / sed / awk 的 `-f`：既按路径检查，又意味着模式已给出）按路径登记；**文件名位置的参数照旧检查**（`grep -rn pattern /etc/passwd`、`sed -n 1p /etc/passwd`、`awk '{print}' /etc/passwd`、`rg --files /etc` 仍被拦）；重定向目标与 `cd` 照旧 |
| 重定向目标 | `>`、`>>`、`<`、`2>`、`&>`（含 `>file` 粘连写法）；`2>&1` 这类文件描述符复制不算路径 |
| `tee` / `sponge` 的目标 | 规则 1' / 2' / 3' 同样适用 |
| `cd` / `pushd` | 目标本身受检，并作为后续相对路径的基准（`cd .factory/design && cat design.json` 能被识别） |
| 冒号前部分 | `docker run -v $PWD/solution:/x`、`tests:ro` 这类写法取宿主路径 |
| 内嵌代码 | `bash -c` / `eval` 按命令行递归；`python -c`、`perl -e`、`node -e` 等只扫描其中的路径片段，且只套用规则 1' / 2'；其中 `open('/x')`、`readFileSync('/x')`、`require('/x')`、`Path('/x')` 的参数另套用规则 3' |
| 拼接 | `&&`、`\|`、`;`、`\|\|`、`$(...)`、反引号拆出的每个片段都会检查；docker 片段内的 `sh -c "…"` 继承 docker 的规则 3' 豁免 |
| 变量 | 只识别 `$PWD`、`${PWD}`、`$HOME`、`${HOME}` 与 `$(pwd)` 占位符；含其它 `$VAR` 的词一律跳过 |

规则 3' 的豁免命令：`docker`、`docker-compose`、`git`、`node`、`npm`、`npx`、`yarn`、`pnpm`、`bun`、`deno`、`corepack`、
`which`、`whereis`、`where`、`command`、`type`。`echo`、`printf`、`export` 等纯文本命令的参数不当路径检查（重定向目标仍检查）。
形似正则或表达式的词（含 `^`、`\|`、`{}`、`<>`、引号、`$`）不当作路径——规则 3' 以"拿不准时放行"为原则。

### 已知局限（bash 路径规则是尽力而为的启发式）

以下写法**不会**被拦截，编排器不应把 guard 当作沙箱边界：

- 变量拼接的路径：`p=solution; cat $p/check.py`、`d=.factory/agents; cat "$d/judger/plan.json"`、`cat $(echo .factory)/agents/x`；
- 未提及受保护路径的递归遍历：`grep -r keyword .`、`find . -type f | xargs cat`、`cat .factory/*/*`、`tar czf /tmp/a.tgz .`；
- 先用 `write` 工具或 heredoc 把脚本写进工作目录再执行（`python3 scripts/build_helper.py`），命令行本身没有可疑路径；
- 在工作目录内创建指向外部的符号链接后再读取（路径解析不跟随符号链接）；
- 内嵌代码里不经 `open()` 的读取（如 `os.path.join` 拼接、`subprocess` 调用 `cat`、`pathlib.Path(base) / name`）不受规则 3' 约束；
- heredoc 正文（被视为写入文件的数据，不检查）；
- docker / git / node / npm 命令的参数不受规则 3' 限制（它们本来就要访问系统路径）。

## 4. 用假会话跑测试

除了 runner 自身的单元测试，`test/prompt_commands.test.ts` 还会把 `agents/*.md` 里示范的全部命令（行内代码与 shell 代码块）
逐条过一遍 guard：除提示词中明确作为禁例的命令外都必须放行，禁例都必须被拦截。修改提示词里的命令写法或 guard 规则任一方时，
另一方的不一致都会在这里暴露。

```bash
cd runner
npm install            # 默认 registry；不可达时 npm_config_registry=https://registry.npmmirror.com npm install
npm run typecheck      # tsc -p . --noEmit
npm test               # node --import tsx --test test/*.test.ts
npm run build          # tsc -p . → dist/（可省略，Node ≥ 22.18 直接运行 .ts）
```

测试不加载真实模型、不访问网络：`test/fake_session.ts` 实现 `WorkerSession` 接口按脚本回放事件，
`test/agent_worker.test.ts` 用它驱动 `runWorker()` 跑多轮 prompt 并断言 transcript / `-res.xml`；
`test/web_tools.test.ts` 通过注入 `fetchImpl` 伪造响应。

## 5. 真实模型冒烟（不进 `npm test`）

```bash
# 准备一个最小 task-dir：instruction.md、task.toml、solution/public_context.json、.factory/research/public.md
node runner/scripts/smoke.ts --agent judger --task-dir <dir> --config <cfg.json> [--prompt "..."] [--tool-check]
```

脚本像编排器一样 spawn worker，发一轮 prompt，打印全部 stdout 行；`--tool-check` 再让模型尝试一个应被 guard
拦截的 `read tests/ground_truth.json`，用于确认 guard 生效。凭据优先取环境变量 `CYBER_FACTORY_API_KEY`，其次 pi 已存储的凭据。

## 6. 集成注意事项

- `prompts_dir` 请传绝对路径（或以仓库根为 cwd 启动 worker）；提示词文件名固定为 `agents/<agent>.md`。
- 提示词里的模板引用一律指向题内副本 `.factory/templates/harbor_task/…` 与 `.factory/templates/noop.sh`（Intake 阶段复制）。
- compose 项目名 `<project>` = `gates.common.docker_project_name(docker.compose_project_prefix, task_id)`（全仓库唯一实现：
  小写化、`[^a-z0-9_-]` 替换为 `-`、首字符为数字时补 `cf-`、≤ 120 字符、task_id 已以该前缀开头时不再重复添加；Stage 2 之前 task_id 为
  CVE 编号，如 `cf-cve-2025-3248`，之后形如 `cf-89-quill--base--s<seed>`）。编排器提示、`worker-config.json` 的 `compose_project`、
  门禁（`TaskContext.project`）与编排器清理四处一致；提示词要求 agent 以编排器本轮提示给出的项目名为准，没有给出时读
  `.factory/state.json` 的 `task_id` 再经同一函数计算。guard 对 builder / validator / hardener 要求 `docker compose -p` 与
  `compose_project` **完全相等**（`-p "$P"` 按同一条命令里的赋值解析），写成别的名字会直接拦截，而不是与门禁各起一套容器。
- `/solution`、`/tests`、`/logs/verifier`、`/workspace` 是容器内路径，提示词一律写成 `docker compose -p <project> exec main …` 的形式；
  在宿主上直接执行会被目录外路径规则拦截。
- `settled.res_xml` / `transcript.jsonl` 的路径是绝对路径；`.factory/agents/<agent>/` 由 worker 自行创建。
- pause 路由：`settled.status == "pause"` 时 `settled.target_file` 与 `-res.xml` 的 `<target_file>` 一致，可直接用于 `ownership.json` 查表。
- Judger 没有写工具，`plan.json` / `review.md` 由 worker 从 `<plan>` / `<message>` 落盘；`<plan>` 缺失 / 不是合法 JSON / 不是对象 / 缺 `steps` 时写入 `{"steps":[],"_error":…}`。落盘前另按 `<plan>` 契约校验（`validateJudgerPlanSteps`，与 `gates/plan_contract.py`、FakeWorker 一致；`docs/GATES.md` §10.3）：`steps` 恰好 3 步、`method` 合法、`url` 以 `/` 或 `http(s)://` 开头、`headers` 字符串到字符串、`body` 为 null / 字符串 / 对象、`expect.status` 整数或非空整数数组、`contains` / `contains_ci` 非空时必须带 `expect.source` 且每条逐字出现在题目目录的 `instruction.md` / `solution/public_context.json`（`contains` 区分大小写）、`<...>` 占位符拒绝、`{{name}}` 必须由更早步骤的 `extract` 声明、`extract` 正则可编译；不合规时写 `steps=[]`、`_error`（第一条）与 `_errors`（全部），编排器据 `_error` 重跑 Judger。公开文件缺失时只做结构校验。
- 危险命令触发 `guard_terminate` 事件后，pi 会在当前工具批次结束后停止本轮，worker 仍输出 `settled`；是否 kill 进程由编排器决定。
- `web_search` 默认走 DuckDuckGo HTML 端点；宿主无法直连时请配置 `proxy` 或用 `web_search_url` 换提供方。
- **混合形态（`docker.mode: hybrid-dind`，§11）下 builder / validator / hardener 的 worker 在 dev-env 的 `factory-dind` 容器内运行**
  （`orchestrator/dind.py` 封装，详见 `dev-env/README.md`）。对 runner 的影响：
  - 启动命令为 `docker compose -p cyber-factory-dev-env -f dev-env/docker-compose.yaml exec -T -w /factory … factory-dind sh -c 'echo $$ > <pid>; exec "$@"' cf-dind-exec node /opt/runner/agent_worker.ts --agent <a> --task-dir /factory/work/<CVE> --config /factory/work/<CVE>/.factory/agents/<a>/worker-config.dind.json`：
    仓库只读挂载到 `/factory`，runner 源码由编排器同步到 `/opt/runner`（依赖卷挂在其 `node_modules` 下），容器内 Node ≥ 22.18，不需要 `--import tsx`；
  - `--config` 是编排器另写的容器路径副本 `worker-config.dind.json`（`prompts_dir` / `allowed_outside_paths` 映射为 `/factory/agents`、`/factory/templates`；`proxy` 中的 `127.0.0.1` / `localhost` 改写为 `host.docker.internal`），不含 `api_key`；
  - provider 注册表：编排器把宿主 `models.json` 去掉全部 `apiKey`、改写本地回环地址后写到容器的 `/opt/cf-pi/models.json`，并以 `PI_CODING_AGENT_DIR=/opt/cf-pi` 传给 worker；凭据按 `models.api_key` > `CYBER_FACTORY_API_KEY` > 宿主 `models.json` 中该 provider 的 `apiKey` 解析，经 `exec -e CYBER_FACTORY_API_KEY`（不带值）从编排器子进程的环境透传——worker 内部的解析顺序与宿主形态相同（见 §2），`settled` 日志会显示 `credentials: env`；
  - JSON-lines 协议经 `exec -T` 的 stdin / stdout 原样透传，worker 的 stderr 回到宿主 stderr；`settled.res_xml` 是容器内绝对路径，编排器映射回宿主路径；
  - 超时：编排器发送 `abort`，等待 `abort_grace_sec` 后仍无 `settled` 则在容器内按进程组结束 worker 及其子进程（`kill -TERM -- -<pid>`，1 秒后 `KILL`），再结束宿主侧的 `docker compose exec` 客户端；
  - `CF_EXEC_LOCATION=dind`、`CF_DEV_ENV=1` 会出现在 worker 进程环境中（非机密），可用于判断当前运行位置。
