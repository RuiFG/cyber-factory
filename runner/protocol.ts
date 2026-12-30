/**
 * §9.2 JSON-lines 协议：入站消息解析、出站消息编码、行分帧（含半包处理）。
 *
 * Python ──▶ {"type":"prompt","text":"..."} | {"type":"abort"} | {"type":"shutdown"}
 * Worker ──▶ {"type":"event","kind":...} | {"type":"settled",...} | {"type":"ready",...} | {"type":"log",...}
 */

export type SettledStatus = "continue" | "pause" | "error" | "stalled";

export interface PromptMessage {
  type: "prompt";
  text: string;
}

export interface AbortMessage {
  type: "abort";
}

export interface ShutdownMessage {
  type: "shutdown";
}

export type InboundMessage = PromptMessage | AbortMessage | ShutdownMessage;

export type InboundParseResult =
  | { ok: true; message: InboundMessage }
  | { ok: false; error: string };

/** token 用量摘要（与 pi SessionStats.tokens 对齐，外加 cost）。 */
export interface UsageSummary {
  input: number;
  output: number;
  cacheRead: number;
  cacheWrite: number;
  total: number;
  cost: number;
}

export const EMPTY_USAGE: UsageSummary = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0, cost: 0 };

export function addUsage(a: UsageSummary, b: Partial<UsageSummary> = {}): UsageSummary {
  return {
    input: a.input + (b.input ?? 0),
    output: a.output + (b.output ?? 0),
    cacheRead: a.cacheRead + (b.cacheRead ?? 0),
    cacheWrite: a.cacheWrite + (b.cacheWrite ?? 0),
    total: a.total + (b.total ?? 0),
    cost: a.cost + (b.cost ?? 0),
  };
}

export interface SettledMessage {
  type: "settled";
  status: SettledStatus;
  /** <agent>-res.xml 的绝对路径。 */
  res_xml: string;
  /** 最后一条助手文本（提取失败时即原文）。 */
  last_text: string;
  /** 会话累计用量。 */
  usage: UsageSummary;
  /** 本轮用量。 */
  turn_usage: UsageSummary;
  /** 第几轮 prompt（从 1 开始）。 */
  turn: number;
  /** 本轮是否因 abort 而结束。 */
  aborted: boolean;
  /** 非正常结束原因（例如 status="stalled" 时的 "no progress for N s"）。 */
  error?: string;
  /** pause 时的目标文件（便于编排器不解析 XML 也能路由）。 */
  target_file?: string;
  /** 结果块的协议格式错误说明（缺失 / 未闭合 / 状态无法识别 / pause 缺 target_file / 缺 message）；status 同时为 error。 */
  protocol_error?: string;
  /** status 为 literal（原文即 continue|pause|error）或 synonym（由"暂停 / 继续 / 错误"等同义词映射而来）。 */
  status_source?: "literal" | "synonym";
}

export type EventKind = "tool_call" | "tool_result" | "text_delta" | "thinking" | "agent_settled" | "usage" | "guard_block" | "guard_terminate";

export interface OutboundEvent {
  type: "event";
  kind: EventKind;
  [field: string]: unknown;
}

export interface ReadyMessage {
  type: "ready";
  agent: string;
  pid: number;
  model?: string;
  tools: readonly string[];
}

export interface LogMessage {
  type: "log";
  level: "info" | "warn" | "error";
  message: string;
}

export type OutboundMessage = OutboundEvent | SettledMessage | ReadyMessage | LogMessage;

/** 解析一行入站 JSON。 */
export function parseInbound(line: string): InboundParseResult {
  const text = line.trim();
  if (!text) return { ok: false, error: "空行不是合法的 JSON-lines 消息" };
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch (err) {
    return { ok: false, error: `JSON 解析失败：${err instanceof Error ? err.message : String(err)}` };
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return { ok: false, error: "消息必须是 JSON 对象" };
  }
  const obj = value as Record<string, unknown>;
  switch (obj.type) {
    case "prompt":
      if (typeof obj.text !== "string" || obj.text.length === 0) {
        return { ok: false, error: 'prompt 消息缺少非空字符串字段 "text"' };
      }
      return { ok: true, message: { type: "prompt", text: obj.text } };
    case "abort":
      return { ok: true, message: { type: "abort" } };
    case "shutdown":
      return { ok: true, message: { type: "shutdown" } };
    default:
      return { ok: false, error: `未知的消息类型：${JSON.stringify(obj.type) ?? "missing"}` };
  }
}

/** 编码为一行 JSON（含结尾换行）。 */
export function encodeLine(message: OutboundMessage): string {
  return `${JSON.stringify(message)}\n`;
}

/**
 * 行分帧器：stdin 的 chunk 可能被切成任意位置（半包），按 "\\n" 切分并保留未完成的尾部。
 * 同时容忍 CRLF。
 */
export class LineFramer {
  private buffer = "";

  push(chunk: string): string[] {
    this.buffer += chunk;
    const lines: string[] = [];
    let idx = this.buffer.indexOf("\n");
    while (idx !== -1) {
      let line = this.buffer.slice(0, idx);
      if (line.endsWith("\r")) line = line.slice(0, -1);
      lines.push(line);
      this.buffer = this.buffer.slice(idx + 1);
      idx = this.buffer.indexOf("\n");
    }
    return lines;
  }

  /** 流结束时取出残留的最后一段（无换行结尾的半行）。 */
  flush(): string | null {
    const rest = this.buffer;
    this.buffer = "";
    if (rest.length === 0) return null;
    return rest.endsWith("\r") ? rest.slice(0, -1) : rest;
  }

  get pending(): string {
    return this.buffer;
  }
}
