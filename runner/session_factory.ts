/**
 * 真实 pi 会话工厂：把 createAgentSession / DefaultResourceLoader / ModelRuntime 等 SDK 调用收口在这里。
 *
 * agent_worker.ts 通过依赖注入使用 WorkerSession 接口，测试时用假会话替换，不会加载本模块。
 * 会话纯净：不加载用户级扩展 / skills / 提示词模板 / 上下文文件 / 主题 / APPEND_SYSTEM.md；
 * 系统提示词 = agents/<agent>.md 全文；只挂 factory_guard 一个 inline extension。
 */

import path from "node:path";
import type { ThinkingLevel } from "@earendil-works/pi-agent-core";
import {
  createAgentSession,
  DefaultResourceLoader,
  getAgentDir,
  ModelRuntime,
  SessionManager,
  SettingsManager,
  type AgentSessionEvent,
} from "@earendil-works/pi-coding-agent";
import { AGENT_EXCLUDE, AGENT_TOOLS } from "./agents.ts";
import { factoryGuardExtension, type GuardBlockInfo } from "./factory_guard.ts";
import { addUsage, EMPTY_USAGE, type UsageSummary } from "./protocol.ts";
import {
  ConfigError,
  type SessionContext,
  type TranscriptEntry,
  type WorkerEvent,
  type WorkerSession,
} from "./session_types.ts";
import { createFetchContentTool } from "./tools/fetch_content.ts";
import { createWebSearchTool } from "./tools/web_search.ts";

const THINKING_LEVELS: readonly string[] = ["off", "minimal", "low", "medium", "high", "xhigh", "max"];

export interface PiSessionDeps {
  /** 覆盖 pi 的 agent 目录（默认 ~/.pi/agent，用于读取 auth.json / models.json）。 */
  agentDir?: string;
}

interface PiUsage {
  input?: number;
  output?: number;
  cacheRead?: number;
  cacheWrite?: number;
  totalTokens?: number;
  total?: number;
  cost?: { total?: number };
}

function toUsage(u: PiUsage | undefined): UsageSummary {
  if (!u) return EMPTY_USAGE;
  return addUsage(EMPTY_USAGE, {
    input: u.input,
    output: u.output,
    cacheRead: u.cacheRead,
    cacheWrite: u.cacheWrite,
    total: u.totalTokens ?? u.total,
    cost: u.cost?.total,
  });
}

function textOf(content: unknown): string {
  if (typeof content === "string") return content;
  if (Array.isArray(content)) {
    return content
      .map((c) => (c && typeof c === "object" && (c as { type?: string }).type === "text" ? String((c as { text?: string }).text ?? "") : ""))
      .join("");
  }
  return "";
}

/** 把 pi 的 AgentMessage 转为 transcript 行。 */
export function toTranscriptEntry(message: { role: string } & Record<string, unknown>): TranscriptEntry | null {
  const ts = typeof message.timestamp === "number" ? message.timestamp : Date.now();
  switch (message.role) {
    case "user":
      return { ts, role: "user", text: textOf(message.content) };
    case "assistant": {
      const content = Array.isArray(message.content) ? (message.content as Array<Record<string, unknown>>) : [];
      const text = content.filter((c) => c.type === "text").map((c) => String(c.text ?? "")).join("");
      const thinking = content.filter((c) => c.type === "thinking").map((c) => String(c.thinking ?? "")).join("");
      const toolCalls = content
        .filter((c) => c.type === "toolCall")
        .map((c) => ({ id: String(c.id ?? ""), name: String(c.name ?? ""), arguments: c.arguments }));
      const usage = message.usage as PiUsage | undefined;
      const entry: TranscriptEntry = { ts, role: "assistant", text };
      if (thinking) entry.thinking = thinking;
      if (toolCalls.length) entry.toolCalls = toolCalls;
      if (usage) entry.usage = toUsage(usage);
      if (typeof message.stopReason === "string") entry.stopReason = message.stopReason;
      if (typeof message.model === "string") entry.model = message.model;
      return entry;
    }
    case "toolResult": {
      const content = Array.isArray(message.content) ? (message.content as Array<Record<string, unknown>>) : [];
      const text = content.filter((c) => c.type === "text").map((c) => String(c.text ?? "")).join("\n");
      return {
        ts,
        role: "toolResult",
        toolCallId: String(message.toolCallId ?? ""),
        toolName: String(message.toolName ?? ""),
        content: text,
        isError: message.isError === true,
      };
    }
    default:
      return null;
  }
}

/** 校验 config 中与模型相关的字段（配置错误 → ConfigError → 退出码 3）。 */
export function validateModelConfig(config: SessionContext["config"]): void {
  if (!config.provider?.trim()) throw new ConfigError('config 缺少 "provider"');
  if (!config.model?.trim()) throw new ConfigError('config 缺少 "model"');
  if (config.thinking !== undefined && !THINKING_LEVELS.includes(config.thinking)) {
    throw new ConfigError(`config.thinking 非法：${config.thinking}（应为 ${THINKING_LEVELS.join(" | ")}）`);
  }
}

/** 创建真实的 pi 会话。 */
export async function createPiSession(ctx: SessionContext, deps: PiSessionDeps = {}): Promise<WorkerSession> {
  const { agent, config, log } = ctx;
  validateModelConfig(config);
  const cwd = path.resolve(ctx.taskDir);
  const agentDir = deps.agentDir ?? getAgentDir();
  const listeners = new Set<(event: WorkerEvent) => void>();
  const dispatch = (event: WorkerEvent): void => {
    for (const l of listeners) l(event);
  };

  let modelRuntime: ModelRuntime | undefined;
  try {
    modelRuntime = await ModelRuntime.create({
      authPath: path.join(agentDir, "auth.json"),
      modelsPath: path.join(agentDir, "models.json"),
    });
    if (config.api_key) await modelRuntime.setRuntimeApiKey(config.provider, config.api_key);
    // config.yaml §12 写的是短名（如 glm-5.4）；pi 的 models.json 可能把它登记为 auto/glm-5.4，两种写法都接受
    const model =
      modelRuntime.getModel(config.provider, config.model) ?? modelRuntime.getModel(config.provider, `auto/${config.model}`);
    if (!model) {
      const providers = modelRuntime.getProviders().map((p) => p.id).join(", ");
      const candidates = modelRuntime
        .getModels(config.provider)
        .map((m) => m.id)
        .join(", ");
      throw new ConfigError(
        `找不到模型 ${config.provider}/${config.model}（${path.join(agentDir, "models.json")} 与内置目录中均无；` +
          `该 provider 可用模型：${candidates || "无"}；可用 provider：${providers || "无"}）`,
      );
    }
    if (!modelRuntime.hasConfiguredAuth(config.provider)) {
      throw new ConfigError(
        `provider "${config.provider}" 未配置凭据：请在 ${path.join(agentDir, "auth.json")} 登录，或设置对应环境变量，或在 config 中提供 api_key`,
      );
    }

    const guard = factoryGuardExtension(agent, cwd, {
      taskId: config.task_id,
      onBlock: (info: GuardBlockInfo) => {
        log?.("warn", `[factory_guard] blocked ${info.toolName}: ${info.reason}${info.terminate ? " (terminate)" : ""}`);
        dispatch({ type: "guard_block", info });
      },
    });

    const settingsManager = SettingsManager.inMemory();
    const resourceLoader = new DefaultResourceLoader({
      cwd,
      agentDir,
      settingsManager,
      systemPromptOverride: () => ctx.systemPrompt,
      appendSystemPromptOverride: () => [],
      extensionFactories: [guard],
      noExtensions: true,
      noSkills: true,
      noPromptTemplates: true,
      noThemes: true,
      noContextFiles: true,
    });
    await resourceLoader.reload();

    const customTools =
      agent === "analyzer" ? [createWebSearchTool({ searchUrl: config.web_search_url }), createFetchContentTool()] : [];

    const { session, extensionsResult } = await createAgentSession({
      cwd,
      model,
      thinkingLevel: config.thinking as ThinkingLevel | undefined,
      resourceLoader,
      sessionManager: SessionManager.inMemory(cwd),
      settingsManager,
      tools: [...AGENT_TOOLS[agent]],
      excludeTools: [...AGENT_EXCLUDE[agent]],
      customTools,
    });
    const guardErrors = extensionsResult.errors.filter((e) => e.path.startsWith("<inline:"));
    if (guardErrors.length > 0) {
      session.dispose();
      throw new ConfigError(`factory_guard 加载失败：${guardErrors.map((e) => e.error).join("; ")}`);
    }
    await session.bindExtensions({
      mode: "rpc",
      onError: (error) => log?.("error", `[extension] ${error.extensionPath} ${error.event}: ${error.error}`),
    });

    session.subscribe((ev: AgentSessionEvent) => {
      switch (ev.type) {
        case "message_update":
          if (ev.assistantMessageEvent.type === "text_delta") {
            dispatch({ type: "text_delta", delta: ev.assistantMessageEvent.delta });
          }
          return;
        case "message_end": {
          const entry = toTranscriptEntry(ev.message as { role: string } & Record<string, unknown>);
          if (entry) dispatch({ type: "message", entry });
          return;
        }
        case "tool_execution_start":
          dispatch({
            type: "tool_call",
            toolCallId: ev.toolCallId,
            toolName: ev.toolName,
            args: (ev.args ?? {}) as Record<string, unknown>,
          });
          return;
        case "tool_execution_end": {
          const result = ev.result as { content?: unknown } | undefined;
          dispatch({
            type: "tool_result",
            toolCallId: ev.toolCallId,
            toolName: ev.toolName,
            text: textOf(result?.content),
            isError: ev.isError,
          });
          return;
        }
        case "agent_settled":
          dispatch({ type: "agent_settled", aborted: ev.aborted });
          return;
        default:
          return;
      }
    });

    const runtime = modelRuntime;
    return {
      prompt: (text) => session.prompt(text, { expandPromptTemplates: false }),
      abort: () => session.abort(),
      subscribe(listener) {
        listeners.add(listener);
        return () => {
          listeners.delete(listener);
        };
      },
      cumulativeUsage() {
        const stats = session.getSessionStats();
        return addUsage(EMPTY_USAGE, { ...stats.tokens, cost: stats.cost });
      },
      activeTools: () => session.getActiveToolNames(),
      async dispose() {
        session.dispose();
        await runtime.dispose().catch(() => {});
      },
    };
  } catch (err) {
    await modelRuntime?.dispose().catch(() => {});
    if (err instanceof ConfigError) throw err;
    const message = err instanceof Error ? err.message : String(err);
    throw new ConfigError(`创建 pi 会话失败：${message}`);
  }
}
