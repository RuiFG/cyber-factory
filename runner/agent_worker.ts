#!/usr/bin/env node
/**
 * agent_worker：一个进程 = 一个 pi 会话（ARCHITECTURE.md §9.1 / §9.2）。
 *
 * 启动：node runner/agent_worker.ts --agent <name> --task-dir <dir> --config <config.json>
 *
 * stdin  JSON-lines：{"type":"prompt","text":"..."}（可多次，同一会话）| {"type":"abort"} | {"type":"shutdown"}
 * stdout JSON-lines：{"type":"ready",...}
 *                    {"type":"event","kind":"tool_call"|"tool_result"|"text_delta"|"agent_settled"|"usage"|"guard_block"|"guard_terminate",...}
 *                    {"type":"settled","status":"continue|pause|error","res_xml":"<path>","last_text":"...","usage":{...},
 *                     "status_source":"literal|synonym","protocol_error":"<结果块格式错误说明，仅 status=error 且为格式错误时>",...}
 *                    {"type":"log","level":...,"message":...}（日志走 stderr，stdout 只有协议）
 * stderr：人类可读日志。
 *
 * 退出码：0 正常（shutdown 或 stdin EOF）；2 协议错误；3 配置错误。
 *
 * 依赖注入：runWorker() 接收 createSession 工厂，测试用假会话驱动；main() 才加载真实 SDK。
 */

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { isAgentName, type AgentName } from "./agents.ts";
import { EMPTY_USAGE, encodeLine, LineFramer, parseInbound, addUsage, type OutboundMessage, type SettledStatus, type UsageSummary } from "./protocol.ts";
import { extractResult, renderResultXml } from "./result_xml.ts";
import { ConfigError, type SessionContext, type WorkerConfig, type WorkerEvent, type WorkerSession } from "./session_types.ts";

export const EXIT_OK = 0;
export const EXIT_PROTOCOL = 2;
export const EXIT_CONFIG = 3;

export interface WorkerOptions {
  agent: AgentName;
  taskDir: string;
  config: WorkerConfig;
}

export interface WorkerDeps {
  stdin: AsyncIterable<Uint8Array | string>;
  stdout: { write(chunk: string): unknown };
  stderr: { write(chunk: string): unknown };
  createSession: (ctx: SessionContext) => Promise<WorkerSession>;
  now?: () => number;
}

export interface WorkerPaths {
  agentDir: string;
  transcript: string;
  resXml: string;
}

export function workerPaths(taskDir: string, agent: AgentName): WorkerPaths {
  const agentDir = path.join(path.resolve(taskDir), ".factory", "agents", agent);
  return {
    agentDir,
    transcript: path.join(agentDir, "transcript.jsonl"),
    resXml: path.join(agentDir, `${agent}-res.xml`),
  };
}

/** 读取 agents/<agent>.md 作为系统提示词。 */
export function loadSystemPrompt(config: WorkerConfig, agent: AgentName): string {
  if (!config.prompts_dir?.trim()) throw new ConfigError('config 缺少 "prompts_dir"');
  const file = path.resolve(process.cwd(), config.prompts_dir, `${agent}.md`);
  let text: string;
  try {
    text = fs.readFileSync(file, "utf8");
  } catch (err) {
    throw new ConfigError(`无法读取提示词文件 ${file}：${err instanceof Error ? err.message : String(err)}`);
  }
  if (!text.trim()) throw new ConfigError(`提示词文件为空：${file}`);
  return text.replace(/\r\n/g, "\n");
}

/** 解析 --config JSON。 */
export function loadConfig(file: string): WorkerConfig {
  let raw: string;
  try {
    raw = fs.readFileSync(file, "utf8");
  } catch (err) {
    throw new ConfigError(`无法读取 config ${file}：${err instanceof Error ? err.message : String(err)}`);
  }
  let value: unknown;
  try {
    value = JSON.parse(raw);
  } catch (err) {
    throw new ConfigError(`config ${file} 不是合法 JSON：${err instanceof Error ? err.message : String(err)}`);
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new ConfigError(`config ${file} 必须是 JSON 对象`);
  }
  const obj = value as Record<string, unknown>;
  const config: WorkerConfig = {
    provider: String(obj.provider ?? ""),
    model: String(obj.model ?? ""),
    prompts_dir: String(obj.prompts_dir ?? ""),
  };
  if (typeof obj.thinking === "string") config.thinking = obj.thinking;
  if (typeof obj.proxy === "string" && obj.proxy.trim()) config.proxy = obj.proxy.trim();
  if (typeof obj.web_search_url === "string" && obj.web_search_url.trim()) config.web_search_url = obj.web_search_url.trim();
  if (typeof obj.task_id === "string" && obj.task_id.trim()) config.task_id = obj.task_id.trim();
  if (typeof obj.compose_project === "string" && obj.compose_project.trim()) config.compose_project = obj.compose_project.trim();
  if (typeof obj.api_key === "string" && obj.api_key) config.api_key = obj.api_key;
  if (Array.isArray(obj.allowed_outside_paths)) {
    config.allowed_outside_paths = obj.allowed_outside_paths.filter((v): v is string => typeof v === "string" && v.trim().length > 0);
  }
  if (typeof obj.bash_default_timeout_sec === "number" && Number.isFinite(obj.bash_default_timeout_sec) && obj.bash_default_timeout_sec > 0) {
    config.bash_default_timeout_sec = obj.bash_default_timeout_sec;
  }
  return config;
}

/** 简单 CLI 参数解析。 */
export function parseCliArgs(argv: readonly string[]): { agent?: string; taskDir?: string; config?: string; help?: boolean } {
  const out: { agent?: string; taskDir?: string; config?: string; help?: boolean } = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const take = (): string => {
      const v = argv[++i];
      if (v === undefined) throw new ConfigError(`参数 ${a} 缺少取值`);
      return v;
    };
    if (a === "--agent") out.agent = take();
    else if (a === "--task-dir") out.taskDir = take();
    else if (a === "--config") out.config = take();
    else if (a === "-h" || a === "--help") out.help = true;
    else throw new ConfigError(`未知参数：${a}`);
  }
  return out;
}

export const USAGE = `用法：node runner/agent_worker.ts --agent <analyzer|designer|generator|builder|validator|hardener|judger> --task-dir <dir> --config <config.json>
config 字段：provider, model, thinking?, prompts_dir, proxy?, web_search_url?, task_id?, compose_project?, api_key?, allowed_outside_paths?, bash_default_timeout_sec?
凭据：config.api_key 优先；缺省时读取环境变量 CYBER_FACTORY_API_KEY
退出码：0 正常 / 2 协议错误 / 3 配置错误`;

function usageText(): string {
  return USAGE;
}

interface TurnState {
  turn: number;
  lastText: string;
  turnUsage: UsageSummary;
  aborted: boolean;
  guardTerminate: boolean;
}

/** 运行 worker 主循环；返回退出码。 */
export async function runWorker(options: WorkerOptions, deps: WorkerDeps): Promise<number> {
  const now = deps.now ?? (() => Date.now());
  const log = (level: "info" | "warn" | "error", message: string): void => {
    deps.stderr.write(`[${new Date(now()).toISOString()}] [${options.agent}] ${level} ${message}\n`);
  };
  const out = (message: OutboundMessage): void => {
    deps.stdout.write(encodeLine(message));
  };

  const paths = workerPaths(options.taskDir, options.agent);
  fs.mkdirSync(paths.agentDir, { recursive: true });

  const appendTranscript = (entry: Record<string, unknown>): void => {
    fs.appendFileSync(paths.transcript, `${JSON.stringify(entry)}\n`, "utf8");
  };

  let systemPrompt: string;
  let session: WorkerSession;
  try {
    systemPrompt = loadSystemPrompt(options.config, options.agent);
    session = await deps.createSession({ agent: options.agent, taskDir: path.resolve(options.taskDir), systemPrompt, config: options.config, log });
  } catch (err) {
    log("error", err instanceof Error ? err.message : String(err));
    return EXIT_CONFIG;
  }

  const state: TurnState = { turn: 0, lastText: "", turnUsage: EMPTY_USAGE, aborted: false, guardTerminate: false };
  // worker 侧累计用量（message_end 时该条消息可能尚未进入 SessionManager，故不依赖 session.cumulativeUsage()）
  let usageTotal = EMPTY_USAGE;
  const unsubscribe = session.subscribe((ev: WorkerEvent) => {
    switch (ev.type) {
      case "text_delta":
        out({ type: "event", kind: "text_delta", delta: ev.delta });
        return;
      case "tool_call":
        out({ type: "event", kind: "tool_call", tool: ev.toolName, tool_call_id: ev.toolCallId, args: ev.args });
        return;
      case "tool_result":
        out({ type: "event", kind: "tool_result", tool: ev.toolName, tool_call_id: ev.toolCallId, text: ev.text, is_error: ev.isError });
        return;
      case "message":
        appendTranscript({ ...ev.entry, agent: options.agent, turn: state.turn });
        if (ev.entry.role === "assistant") {
          if (ev.entry.text) state.lastText = ev.entry.text;
          if (ev.entry.usage) {
            state.turnUsage = addUsage(state.turnUsage, ev.entry.usage);
            usageTotal = addUsage(usageTotal, ev.entry.usage);
            out({ type: "event", kind: "usage", usage: ev.entry.usage, turn_usage: state.turnUsage, usage_total: usageTotal });
          }
        }
        return;
      case "agent_settled":
        state.aborted = ev.aborted;
        out({ type: "event", kind: "agent_settled", aborted: ev.aborted });
        return;
      case "guard_block":
        out({
          type: "event",
          kind: ev.info.terminate ? "guard_terminate" : "guard_block",
          tool: ev.info.toolName,
          tool_call_id: ev.info.toolCallId,
          reason: ev.info.reason,
          terminate: ev.info.terminate,
        });
        if (ev.info.terminate) state.guardTerminate = true;
        return;
    }
  });

  out({
    type: "ready",
    agent: options.agent,
    pid: process.pid,
    model: `${options.config.provider}/${options.config.model}`,
    tools: session.activeTools(),
  });

  // 用对象属性保存进行中的轮次，避免 TS 控制流分析把闭包里的赋值忽略掉
  const run: { active: Promise<void> | null } = { active: null };
  const queue: string[] = [];
  let shuttingDown = false;
  let finished = false;

  const runTurn = async (text: string): Promise<void> => {
    state.turn += 1;
    const turn = state.turn;
    state.lastText = "";
    state.turnUsage = EMPTY_USAGE;
    state.aborted = false;
    state.guardTerminate = false;
    appendTranscript({ ts: now(), role: "user", text, agent: options.agent, turn });
    log("info", `turn ${turn} start (${text.length} chars)`);
    let failure: string | undefined;
    try {
      await session.prompt(text);
    } catch (err) {
      failure = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
      log("error", `turn ${turn} prompt failed: ${failure}`);
    }
    const parsed = failure
      ? { status: "error" as SettledStatus, message: `prompt 执行失败：${failure}`, found: false, raw: "" }
      : extractResult(state.lastText);
    const lastText = failure ?? state.lastText;
    fs.writeFileSync(paths.resXml, renderResultXml(parsed), "utf8");
    if (options.agent === "judger") writeJudgerArtifacts(paths.agentDir, parsed.message, parsed.plan);
    const statusNote = parsed.statusNormalized ? ` (status ${JSON.stringify(parsed.statusRaw ?? "")} → ${parsed.status})` : "";
    log(
      "info",
      `turn ${turn} settled: ${parsed.status}${statusNote}${parsed.targetFile ? ` → ${parsed.targetFile}` : ""}` +
        (parsed.protocolError ? ` [protocol error: ${parsed.protocolError}]` : ""),
    );
    out({
      type: "settled",
      status: parsed.status,
      res_xml: paths.resXml,
      last_text: lastText,
      usage: session.cumulativeUsage(),
      turn_usage: state.turnUsage,
      turn,
      aborted: state.aborted,
      status_source: parsed.statusNormalized ? "synonym" : "literal",
      ...(parsed.targetFile ? { target_file: parsed.targetFile } : {}),
      ...(parsed.protocolError ? { protocol_error: parsed.protocolError } : {}),
    });
  };

  const pump = (): void => {
    if (run.active || queue.length === 0 || shuttingDown) return;
    const next = queue.shift()!;
    run.active = runTurn(next).finally(() => {
      run.active = null;
      pump();
    });
  };

  const finish = async (): Promise<void> => {
    if (finished) return;
    finished = true;
    shuttingDown = true;
    queue.length = 0;
    if (run.active) {
      await session.abort().catch(() => {});
      await run.active.catch(() => {});
    }
    unsubscribe();
    await session.dispose().catch(() => {});
  };

  const framer = new LineFramer();
  const decoder = new TextDecoder();
  let exitCode = EXIT_OK;
  try {
    for await (const chunk of deps.stdin) {
      const piece = typeof chunk === "string" ? chunk : decoder.decode(chunk, { stream: true });
      for (const line of framer.push(piece)) {
        if (!line.trim()) continue;
        const parsed = parseInbound(line);
        if (!parsed.ok) {
          log("error", `protocol error: ${parsed.error}`);
          exitCode = EXIT_PROTOCOL;
          await finish();
          return exitCode;
        }
        const msg = parsed.message;
        if (msg.type === "prompt") {
          if (shuttingDown) continue;
          queue.push(msg.text);
          pump();
        } else if (msg.type === "abort") {
          log("info", "abort requested");
          await session.abort().catch((err) => log("warn", `abort failed: ${String(err)}`));
        } else {
          log("info", "shutdown requested");
          await finish();
          return exitCode;
        }
      }
    }
    const rest = framer.flush();
    if (rest && rest.trim()) {
      const parsed = parseInbound(rest);
      if (!parsed.ok) {
        log("error", `protocol error: ${parsed.error}`);
        exitCode = EXIT_PROTOCOL;
      } else if (parsed.message.type === "prompt") {
        queue.push(parsed.message.text);
        pump();
        if (run.active) await run.active.catch(() => {});
      } else if (parsed.message.type === "abort" && run.active) {
        await session.abort().catch(() => {});
        await run.active.catch(() => {});
      }
    }
    // stdin EOF：等待进行中的轮次结束后正常退出
    if (run.active) await run.active.catch(() => {});
    await finish();
    return exitCode;
  } finally {
    // 确保 finish 在异常路径上也被调用
    await finish().catch(() => {});
  }
}

/** judger 没有写工具：plan.json 与 review.md 由 worker 从 <result> 中落盘。 */
export function writeJudgerArtifacts(agentDir: string, message: string, plan: string | undefined): { plan: string; review: string } {
  const planPath = path.join(agentDir, "plan.json");
  const reviewPath = path.join(agentDir, "review.md");
  fs.writeFileSync(reviewPath, `${message.trim()}\n`, "utf8");
  let doc: unknown;
  if (plan === undefined || !plan.trim()) {
    doc = { steps: [], _error: "<result> 缺少 <plan>" };
  } else {
    try {
      doc = JSON.parse(plan);
    } catch {
      doc = { steps: [], _error: "<plan> 不是合法 JSON", _raw: plan };
    }
  }
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    doc = { steps: [], _error: "<plan> 必须是 JSON 对象" };
  } else if (!Array.isArray((doc as { steps?: unknown }).steps)) {
    doc = { ...doc, steps: [], _error: "<plan> 缺少 steps 数组" };
  }
  fs.writeFileSync(planPath, `${JSON.stringify(doc, null, 2)}\n`, "utf8");
  return { plan: planPath, review: reviewPath };
}

async function main(): Promise<void> {
  let args: ReturnType<typeof parseCliArgs>;
  try {
    args = parseCliArgs(process.argv.slice(2));
    if (args.help) {
      process.stdout.write(`${usageText()}\n`);
      return;
    }
    if (!args.agent || !args.taskDir || !args.config) throw new ConfigError(`参数不完整\n${usageText()}`);
    if (!isAgentName(args.agent)) {
      throw new ConfigError(`未知 agent "${args.agent}"，应为 analyzer|designer|generator|builder|validator|hardener|judger`);
    }
    if (!fs.existsSync(args.taskDir) || !fs.statSync(args.taskDir).isDirectory()) {
      throw new ConfigError(`task-dir 不存在或不是目录：${args.taskDir}`);
    }
  } catch (err) {
    process.stderr.write(`config error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = EXIT_CONFIG;
    return;
  }

  let config: WorkerConfig;
  try {
    config = loadConfig(args.config);
  } catch (err) {
    process.stderr.write(`config error: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exitCode = EXIT_CONFIG;
    return;
  }

  const { setupHttpProxy } = await import("./http_proxy.ts");
  const proxy = setupHttpProxy(config.proxy);
  if (proxy.enabled) process.stderr.write(`proxy: ${proxy.proxy} (${proxy.source})\n`);

  const { createPiSession } = await import("./session_factory.ts");
  const code = await runWorker(
    { agent: args.agent, taskDir: args.taskDir, config },
    {
      stdin: process.stdin as unknown as AsyncIterable<Uint8Array | string>,
      stdout: process.stdout,
      stderr: process.stderr,
      createSession: (ctx) => createPiSession(ctx),
    },
  );
  // Windows 上 stdout 管道是异步的，退出前等待写缓冲排空
  if (process.stdout.writableLength > 0) {
    await new Promise<void>((resolve) => process.stdout.once("drain", resolve));
  }
  process.exitCode = code;
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;

if (isMain) {
  main().catch((err) => {
    process.stderr.write(`fatal: ${err instanceof Error ? (err.stack ?? err.message) : String(err)}\n`);
    process.exitCode = EXIT_CONFIG;
  });
}
