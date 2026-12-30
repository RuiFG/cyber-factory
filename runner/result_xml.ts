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
 *
 * 状态词的规范化（normalizeStatus）：<status> 写成中文同义词（"暂停" / "继续" / "错误"）或常见的英文变体时映射为
 * pause / continue / error，不视为协议错误——真实试跑中 Builder 把 status 写成"暂停"被判 error 并消耗了一次重试。
 * 结果块本身的格式问题（缺失 / 未闭合 / 状态无法识别 / pause 缺 target_file / 缺 message）记录在 protocolError，
 * 由 worker 随 settled 报告，编排器单独计数（不消耗门禁重试次数）。
 */

/** 结果 XML 的 <status> 只允许这三种；stalled 只出现在 JSON 协议的 settled.status 上。 */
export type ResultStatus = "continue" | "pause" | "error";

export interface ParsedResult {
  /** 规范化后的状态；缺失 / 非法时为 "error"。 */
  status: ResultStatus;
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
  /** <status> 原文（规范化之前）。 */
  statusRaw?: string;
  /** 状态词是经同义词映射得到的（原文不是 continue|pause|error 字面值）。 */
  statusNormalized?: boolean;
  /** 结果块的协议格式错误说明（缺失 / 未闭合 / 状态无法识别 / pause 缺 target_file / 缺 message）；没有则为空。 */
  protocolError?: string;
}

export const SETTLED_STATUSES: readonly ResultStatus[] = ["continue", "pause", "error"];

/** 状态词同义词 → 规范状态（小写、去首尾空白与标点后匹配）。 */
const STATUS_SYNONYMS: ReadonlyArray<readonly [ResultStatus, readonly string[]]> = [
  ["pause", ["暂停", "暂停等待", "等待", "等待修复", "挂起", "paused", "pause.", "waiting"]],
  ["continue", ["继续", "已完成", "完成", "完成本阶段", "继续执行", "continued", "continues", "done", "ok"]],
  ["error", ["错误", "失败", "出错", "报错", "无法继续", "无法完成", "err", "failed", "failure", "fatal"]],
];

/**
 * 把 <status> 原文规范化为 continue | pause | error。
 * 字面值直接通过；中文同义词与常见英文变体映射；无法识别返回 undefined。
 */
export function normalizeStatus(raw: string | undefined): ResultStatus | undefined {
  const t = (raw ?? "").trim().toLowerCase().replace(/^[\s`'"*_]+|[\s`'"*_.。]+$/g, "");
  if (!t) return undefined;
  if ((SETTLED_STATUSES as readonly string[]).includes(t)) return t as ResultStatus;
  for (const [canonical, words] of STATUS_SYNONYMS) {
    if (words.includes(t)) return canonical;
  }
  // "status: 暂停" / "状态：暂停" 这类带前缀的写法
  const m = /^(?:status|状态)\s*[:：]\s*(.+)$/.exec(t);
  if (m) return normalizeStatus(m[1]);
  return undefined;
}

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
      protocolError: "未找到 <result> 块",
    };
  }
  const close = lower.indexOf("</result>", open);
  const raw = close === -1 ? text.slice(open) : text.slice(open, close + "</result>".length);
  const block = close === -1 ? text.slice(open) : raw;
  const statusRaw = child(block, "status");
  const canonical = normalizeStatus(statusRaw);
  const message = child(block, "message");
  const parsed: ParsedResult = {
    status: canonical ?? "error",
    message: message ?? "",
    found: true,
    raw,
    statusRaw,
    statusNormalized: canonical !== undefined && statusRaw?.trim().toLowerCase() !== canonical,
  };
  const targetFile = child(block, "target_file");
  if (targetFile) parsed.targetFile = targetFile.trim();
  const reason = child(block, "reason");
  if (reason) parsed.reason = reason;
  const plan = child(block, "plan");
  if (plan !== undefined) parsed.plan = plan;

  const protocol = (why: string): void => {
    parsed.status = "error";
    parsed.protocolError = why;
    parsed.message = `[${why}] ${parsed.message}`.trim();
  };
  if (close === -1) {
    protocol("result 块未闭合（输出可能被截断）");
  } else if (!canonical) {
    protocol(`status 缺失或非法：${JSON.stringify(statusRaw ?? null)}，应为 continue|pause|error`);
  } else if (parsed.status === "pause" && !parsed.targetFile) {
    protocol("pause 必须附带 <target_file>");
  } else if (!parsed.message) {
    if (parsed.status === "pause") {
      parsed.message = "(pause，无 message)";
    } else {
      protocol("result 缺少 <message>");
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
