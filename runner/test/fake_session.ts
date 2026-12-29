/**
 * 测试用假会话：按脚本回放事件，不加载 pi SDK，不访问网络。
 */

import type { WorkerEvent, WorkerSession } from "../session_types.ts";
import { EMPTY_USAGE, type UsageSummary } from "../protocol.ts";

export type TurnScript = (text: string, turn: number) => Iterable<WorkerEvent> | Promise<Iterable<WorkerEvent>>;

export class FakeSession implements WorkerSession {
  readonly listeners = new Set<(event: WorkerEvent) => void>();
  readonly prompts: string[] = [];
  usage: UsageSummary = EMPTY_USAGE;
  tools: readonly string[] = ["read", "grep", "find", "ls"];
  disposed = 0;
  aborts = 0;
  /** abort() 是否真的结束当前轮次（默认 true）。 */
  abortFinishesTurn = true;
  private turn = 0;
  private releaseAbort: (() => void) | null = null;

  constructor(private readonly script: TurnScript) {}

  async prompt(text: string): Promise<void> {
    this.prompts.push(text);
    this.turn += 1;
    const events = await this.script(text, this.turn);
    for (const ev of events) {
      if (ev.type === "guard_block") continue;
      if (ev.type === "agent_settled" && this.abortFinishesTurn === false) continue;
      this.emit(ev);
      if (ev.type === "message" && ev.entry.role === "assistant" && ev.entry.usage) {
        this.usage = {
          input: this.usage.input + ev.entry.usage.input,
          output: this.usage.output + ev.entry.usage.output,
          cacheRead: this.usage.cacheRead + ev.entry.usage.cacheRead,
          cacheWrite: this.usage.cacheWrite + ev.entry.usage.cacheWrite,
          total: this.usage.total + ev.entry.usage.total,
          cost: this.usage.cost + ev.entry.usage.cost,
        };
      }
    }
  }

  /** 挂起当前轮次，直到 abort() 被调用（用于测试 abort）。 */
  async blockUntilAbort(): Promise<void> {
    await new Promise<void>((resolve) => {
      this.releaseAbort = resolve;
    });
  }

  emit(event: WorkerEvent): void {
    for (const l of this.listeners) l(event);
  }

  async abort(): Promise<void> {
    this.aborts += 1;
    this.releaseAbort?.();
    this.releaseAbort = null;
    this.emit({ type: "agent_settled", aborted: true });
  }

  subscribe(listener: (event: WorkerEvent) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  cumulativeUsage(): UsageSummary {
    return this.usage;
  }

  activeTools(): readonly string[] {
    return this.tools;
  }

  async dispose(): Promise<void> {
    this.disposed += 1;
  }
}

/** 构造一条助手消息事件。 */
export function assistantText(text: string, usage: Partial<UsageSummary> = {}): WorkerEvent {
  return {
    type: "message",
    entry: {
      ts: 0,
      role: "assistant",
      text,
      stopReason: "stop",
      usage: { ...EMPTY_USAGE, ...usage },
    },
  };
}

/** 构造一次工具调用 + 结果事件序列。 */
export function toolExchange(id: string, name: string, args: Record<string, unknown>, resultText: string): WorkerEvent[] {
  return [
    { type: "tool_call", toolCallId: id, toolName: name, args },
    {
      type: "message",
      entry: {
        ts: 0,
        role: "assistant",
        text: "",
        toolCalls: [{ id, name, arguments: args }],
        stopReason: "toolUse",
        usage: { ...EMPTY_USAGE, input: 10, output: 5, total: 15 },
      },
    },
    { type: "tool_result", toolCallId: id, toolName: name, text: resultText, isError: false },
    { type: "message", entry: { ts: 0, role: "toolResult", toolCallId: id, toolName: name, content: resultText, isError: false } },
  ];
}
