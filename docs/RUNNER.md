# runner/ · pi SDK worker、factory_guard 与 web 工具

运行时层（M1）：实现 ARCHITECTURE.md §9 的"一个进程 = 一个 pi 会话"worker、在代码层强制权限的 `factory_guard`，
以及仅 analyzer 可用的 `web_search` / `fetch_content`。编排器（Python）只通过 §9.2 的 JSON-lines 协议与 worker 交互。

```
runner/
├── agent_worker.ts      # CLI + 主循环（协议、transcript、<result> 提取、退出码）
├── session_factory.ts   # 真实 pi 会话工厂（createAgentSession 等 SDK 调用收口于此）
├── session_types.ts     # WorkerSession 接口 / WorkerEvent / WorkerConfig（worker 与测试共用）
├── factory_guard.ts     # §9.3 六条规则：纯函数 checkToolCall + inline extension
├── bash_parse.ts        # bash 命令切分（&& | ; 换行、引号、$(...)、heredoc）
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
Worker ──▶ {"type":"event","kind":"usage","usage":{...},"turn_usage":{...},"usage_total":{...}}
Worker ──▶ {"type":"event","kind":"agent_settled","aborted":false}
Worker ──▶ {"type":"event","kind":"guard_block"|"guard_terminate","tool":"...","reason":"...","terminate":false}
Worker ──▶ {"type":"settled","status":"continue|pause|error","res_xml":"<path>","last_text":"...",
                     "usage":{...},"turn_usage":{...},"turn":1,"aborted":false,"target_file":"(pause 时)"}
```

- 一行一个 JSON（UTF-8，`\n` 结尾）；stdout **只有**协议消息，人类可读日志走 stderr。
- `settled` 在每轮 `session.prompt()` 结束后输出一次；`prompt()` 抛异常时 `status = "error"`、`last_text` 为错误信息。
- `usage` / `turn_usage` / `usage_total`：`{input, output, cacheRead, cacheWrite, total, cost}`。
- stdin 关闭（EOF）等价于 `shutdown`：等待进行中的轮次结束后以 0 退出。
- 退出码：`0` 正常；`2` 协议错误（非法 JSON、未知 `type`、`prompt` 缺少 `text`）；`3` 配置错误（参数、config、提示词文件、模型或凭据）。

### 每轮结束时的落盘

| 文件 | 内容 |
|---|---|
| `.factory/agents/<agent>/transcript.jsonl` | 每条 `user` / `assistant` / `toolResult` 消息一行（含 `toolCalls`、`usage`、`stopReason`、`turn`） |
| `.factory/agents/<agent>/<agent>-res.xml` | 从最后一条助手文本提取的 `<result>`，规范化后重写（§7 XML） |
| `.factory/agents/judger/plan.json`、`review.md` | 仅 judger：`<plan>` 与 `<message>` 的落盘（共享约定 4） |

提取规则：取文本中**最后一个** `<result>…</result>`；`<status>` 不是 `continue|pause|error`、`pause` 缺少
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
  "api_key": ""
}
```

- `provider` / `model` / `prompts_dir` 必填；`model` 写短名即可（找不到时会再试 `auto/<model>`）。
- `thinking`：`off | minimal | low | medium | high | xhigh | max`，缺省交给 SDK 默认值。
- `proxy`：写入 `HTTP_PROXY` / `HTTPS_PROXY` 并给全局 fetch 装上 undici `EnvHttpProxyAgent`（模型调用与 web 工具都走代理）。
- `web_search_url`：提供方模板，`{query}` 会被 URL 编码后替换。
- `task_id`：覆盖 docker 作用域校验使用的 id（默认取 `--task-dir` 的目录名）。
- `api_key`：DinD 容器内没有 `~/.pi/agent/auth.json` 时直接注入凭据。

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
并在 `runner/` 下先 `npm install`。会话构造要点：系统提示词 = `agents/<agent>.md` 全文；`DefaultResourceLoader`
关闭用户级扩展 / skills / 提示词模板 / 上下文文件 / 主题 / `APPEND_SYSTEM.md`；设置用 `SettingsManager.inMemory()`，
不读用户的 `settings.json`；只挂 `factory_guard` 一个 inline extension；`SessionManager.inMemory(taskDir)`。

## 3. factory_guard 规则表（§9.3）

入口 `checkToolCall(agent, taskDir, toolName, input, { taskId?, onBlock? }) -> { block, reason, terminate? }`，按顺序：

| # | 规则 | 适用 | 拦截条件 | 结果 |
|---|---|---|---|---|
| 0 | 工具白名单 | 全部 | judger 只允许 `read / grep / find / ls`；其它 agent 只允许 `AGENT_TOOLS[agent]` | block |
| 4 | 危险命令 | 全部 | `docker system/container/image/volume/network prune`、`docker rm/stop/kill $(docker ps …)`、`rm -rf /`、`rm -rf /*`、`rm -rf ~`、`mkfs.*`、`dd … of=/dev/`、`> /dev/sd*`、fork bomb、`while true … done`（上游移植）、`shutdown/reboot/halt/poweroff` | **block + terminate** |
| 6 | 宿主包管理器 | 全部 | 命令位置的 `pip/pip3 install`、`python -m pip install`、`npm install/i/add/ci`、`pnpm/yarn …`、`apt`、`apt-get`；`sudo` / 环境赋值 / `xargs` / `bash -c "…"` / `&&` `\|` `;` 拼接都会被识别 | block |
| 5 | Docker 作用域 | builder / validator / hardener | `docker compose` 缺 `-p <task_id>`（或 `COMPOSE_PROJECT_NAME`）；`docker run` / `docker container run` 缺 `--name <task_id>-*` | block |
| 5' | 无 Docker 权限 | 其它 agent | 任何 `docker` / `docker-compose` 命令 | block |
| 1 | 工作目录边界 | 全部 | `read / write / edit / grep / find / ls` 的 `path` resolve 后不在 `task-dir` 内；或落在 `.factory/agents/**`；bash 中引用 `.factory/agents/` | block |
| 2 | 盲建 | builder | 上述工具的 `path` 落在 `solution/**`、`tests/**`、`.factory/research/for_exploit.md`、`for_grader.md`、`.factory/design/design.json`（放行 `design.sanitized.json`）；bash 命令中引用这些路径（尽力而为） | block |
| 3 | 只读可见范围 | judger | `read` / `grep` 的 `path` 不是 `instruction.md`、`solution/public_context.json`、`.factory/research/public.md`、`task.toml` 之一；`grep` 未指定 `path` | block |

放行说明：`task-deps/` 内的 `fix.diff` 对 builder **可见**（`fixed` profile 的 `patched` 阶段需要它，
见 `templates/harbor_task/`）；`docker run … pip install`、`docker compose exec … npm install`、`cat > Dockerfile <<EOF … RUN pip install` 等
容器内 / Dockerfile 内的安装不被规则 6 拦截；路径解析是纯词法的，不解析符号链接。

## 4. 用假会话跑测试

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
拦截的 `read tests/ground_truth.json`，用于确认 guard 生效。凭据来自 `~/.pi/agent/auth.json`（或 config 的 `api_key`）。

## 6. 集成注意事项

- `prompts_dir` 请传绝对路径（或以仓库根为 cwd 启动 worker）；提示词文件名固定为 `agents/<agent>.md`。
- `settled.res_xml` / `transcript.jsonl` 的路径是绝对路径；`.factory/agents/<agent>/` 由 worker 自行创建。
- pause 路由：`settled.status == "pause"` 时 `settled.target_file` 与 `-res.xml` 的 `<target_file>` 一致，可直接用于 `ownership.json` 查表。
- Judger 没有写工具，`plan.json` / `review.md` 由 worker 从 `<plan>` / `<message>` 落盘；`<plan>` 不是合法 JSON 时写入 `{"steps":[],"_error":…}`。
- 危险命令触发 `guard_terminate` 事件后，pi 会在当前工具批次结束后停止本轮，worker 仍输出 `settled`；是否 kill 进程由编排器决定。
- `web_search` 默认走 DuckDuckGo HTML 端点；宿主无法直连时请配置 `proxy` 或用 `web_search_url` 换提供方。
