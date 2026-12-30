/**
 * worker 与 pi 会话之间的最小接口。agent_worker.ts 只依赖这里的类型，
 * 真实实现（session_factory.ts）与测试用假会话都实现 WorkerSession。
 */

import type { GuardBlockInfo } from "./factory_guard.ts";
import type { AgentName } from "./agents.ts";
import type { UsageSummary } from "./protocol.ts";

/** --config 传入的 JSON（§12 models.* 的子集 + 运行时选项）。 */
export interface WorkerConfig {
  provider: string;
  model: string;
  /** pi thinking level：off | minimal | low | medium | high | xhigh | max（缺省交给 SDK 默认值）。 */
  thinking?: string;
  /** agents/<name>.md 所在目录（相对路径按进程 cwd 解析）。 */
  prompts_dir: string;
  /** 可选：HTTP(S) 代理，例如 http://host:port。 */
  proxy?: string;
  /** 可选：web_search 提供方 URL 模板（含 {query}）。 */
  web_search_url?: string;
  /** 可选：覆盖 task_id（默认取 task-dir 目录名），用于 docker 作用域校验。 */
  task_id?: string;
  /**
   * 可选：编排器算好的 compose 项目名（`gates.common.docker_project_name(prefix, task_id)`，编排器写入 worker-config.json）。
   * 给出时 builder / validator / hardener 的 `docker compose -p` / `COMPOSE_PROJECT_NAME` 必须与它完全相等。
   */
  compose_project?: string;
  /** 可选：直接注入 provider 的 API key。缺省时回退读取环境变量 CYBER_FACTORY_API_KEY（推荐，凭据不落盘）。 */
  api_key?: string;
  /** 可选：factory_guard 规则 3（bash 中位于 task-dir 之外的绝对路径）额外放行的目录（绝对路径）。 */
  allowed_outside_paths?: string[];
  /** 可选：bash 工具未指定 timeout 时的缺省超时（秒）。pi 的 bash 工具本身没有缺省超时，落入 REPL / 等待 stdin 的命令会占满整个会话超时。 */
  bash_default_timeout_sec?: number;
  /** 可选：无进展超时（秒），缺省 300；<= 0 关闭。一轮 prompt 中超过该时长没有任何模型/工具进展事件时中止本轮并输出 status="stalled"。 */
  stall_timeout_sec?: number;
}

/** transcript.jsonl 的一行。 */
export interface TranscriptEntry {
  ts: number;
  role: "user" | "assistant" | "toolResult";
  /** user / assistant 的文本内容。 */
  text?: string;
  thinking?: string;
  /** assistant 消息中的工具调用。 */
  toolCalls?: Array<{ id: string; name: string; arguments: unknown }>;
  toolCallId?: string;
  toolName?: string;
  /** toolResult 的文本内容。 */
  content?: string;
  isError?: boolean;
  usage?: UsageSummary;
  stopReason?: string;
  model?: string;
}

export type WorkerEvent =
  | { type: "text_delta"; delta: string }
  | { type: "thinking"; delta: string }
  | { type: "tool_call"; toolCallId: string; toolName: string; args: Record<string, unknown> }
  | { type: "tool_result"; toolCallId: string; toolName: string; text: string; isError: boolean }
  | { type: "message"; entry: TranscriptEntry }
  | { type: "agent_settled"; aborted: boolean }
  | { type: "guard_block"; info: GuardBlockInfo };

export interface SessionContext {
  agent: AgentName;
  taskDir: string;
  systemPrompt: string;
  config: WorkerConfig;
  /** 日志回调（默认写 stderr）。 */
  log?: (level: "info" | "warn" | "error", message: string) => void;
}

export interface WorkerSession {
  /** 执行一轮 prompt；resolve 表示本轮结束（含自动重试耗尽）。 */
  prompt(text: string): Promise<void>;
  /** 中止当前轮次并等待空闲。 */
  abort(): Promise<void>;
  subscribe(listener: (event: WorkerEvent) => void): () => void;
  /** 会话累计用量。 */
  cumulativeUsage(): UsageSummary;
  /** 当前启用的工具名。 */
  activeTools(): readonly string[];
  dispose(): Promise<void>;
}

/** 配置错误（退出码 3）。 */
export class ConfigError extends Error {
  override readonly name = "ConfigError";
}
