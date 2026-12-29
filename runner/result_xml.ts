/**
 * §7 结果契约：从最后一条助手文本中提取 <result>…</result>，并渲染为稳定的 -res.xml。
 *
 * <result>
 *   <status>continue|pause|error</status>
 *   <message><![CDATA[...]]></message>
 *   <target_file>solution/reference_exploit.py</target_file>   <!-- pause 时 -->
 *   <reason><![CDATA[...]]></reason>                            <!-- pause 时 -->
 *   <plan><![CDATA[{"steps":[...]}]]></plan>                     <!-- 仅 judger -->
 * </result>
 */

import type { SettledStatus } from "./protocol.ts";

export interface ParsedResult {
  /** 规范化后的状态；缺失 / 非法时为 "error"。 */
  status: SettledStatus;
  /** message 内容（CDATA 已解开）；缺失时为提示文本 + 原文。 */
  message: string;
  targetFile?: string;
  reason?: string;
  /** judger 的 <plan> 原文（未解析）。 */
  plan?: string;
  /** 文本中是否存在 <result> 块。 */
  found: boolean;
  /** <result> 块原文（含标签）；缺失时为空串。 */
  raw: string;
}

export const SETTLED_STATUSES: readonly SettledStatus[] = ["continue", "pause", "error"];

/** 包裹为 CDATA；内容里的 "]]>" 会被拆开以免提前结束。 */
export function cdata(text: string): string {
  return `<![CDATA[${text.replaceAll("]]>", "]]]]><![CDATA[>")}]]>`;
}

/** 去掉 CDATA 包裹与首尾空白；非 CDATA 原样返回。 */
export function uncdata(text: string): string {
  const t = text.trim();
  if (t.startsWith("<![CDATA[") && t.endsWith("]]>")) {
    return t.slice(9, -3);
  }
  return t;
}

function child(block: string, tag: string): string | undefined {
  const m = new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`, "i").exec(block);
  return m ? uncdata(m[1]) : undefined;
}

/** 从助手文本中提取最后一个 <result> 块。 */
export function extractResult(text: string): ParsedResult {
  const lower = text.toLowerCase();
  const open = lower.lastIndexOf("<result>");
  if (open === -1) {
    return {
      status: "error",
      message: `未找到 <result> 块。每轮结束必须以 <result><status>continue|pause|error</status><message>…</message></result> 收尾。助手原文如下：\n\n${text}`,
      found: false,
      raw: "",
    };
  }
  const close = lower.indexOf("</result>", open);
  const raw = close === -1 ? text.slice(open) : text.slice(open, close + "</result>".length);
  const block = close === -1 ? text.slice(open) : raw;
  const statusRaw = child(block, "status");
  const status = statusRaw?.trim().toLowerCase();
  const message = child(block, "message");
  const parsed: ParsedResult = {
    status: status && SETTLED_STATUSES.includes(status as SettledStatus) ? (status as SettledStatus) : "error",
    message: message ?? "",
    found: true,
    raw,
  };
  const targetFile = child(block, "target_file");
  if (targetFile) parsed.targetFile = targetFile.trim();
  const reason = child(block, "reason");
  if (reason) parsed.reason = reason;
  const plan = child(block, "plan");
  if (plan !== undefined) parsed.plan = plan;

  if (close === -1) {
    parsed.status = "error";
    parsed.message = `[result 块未闭合（输出可能被截断）] ${parsed.message}`.trim();
  } else if (!status || !SETTLED_STATUSES.includes(status as SettledStatus)) {
    parsed.status = "error";
    parsed.message = `[status 缺失或非法：${JSON.stringify(statusRaw ?? null)}，应为 continue|pause|error] ${parsed.message}`.trim();
  } else if (parsed.status === "pause" && !parsed.targetFile) {
    parsed.status = "error";
    parsed.message = `[pause 必须附带 <target_file>] ${parsed.message}`.trim();
  } else if (!parsed.message) {
    parsed.message = status === "pause" ? "(pause，无 message)" : "";
    if (status !== "pause") {
      parsed.status = "error";
      parsed.message = `[result 缺少 <message>] ${parsed.message}`.trim();
    }
  }
  return parsed;
}

/** 渲染为写盘用的 -res.xml（UTF-8，LF）。 */
export function renderResultXml(parsed: ParsedResult): string {
  const lines: string[] = ["<result>", `  <status>${parsed.status}</status>`, `  <message>${cdata(parsed.message)}</message>`];
  if (parsed.status === "pause" && parsed.targetFile) {
    lines.push(`  <target_file>${escapeXml(parsed.targetFile)}</target_file>`);
    lines.push(`  <reason>${cdata(parsed.reason ?? "(no reason given)")}</reason>`);
  }
  if (parsed.plan !== undefined) lines.push(`  <plan>${cdata(parsed.plan)}</plan>`);
  lines.push("</result>", "");
  return lines.join("\n");
}

function escapeXml(text: string): string {
  return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");
}
