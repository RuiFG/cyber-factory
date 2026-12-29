/**
 * fetch_content：仅 analyzer 注入的自定义工具（§7 Stage 1 / §9.4）。
 *
 * fetch + HTML 转文本；默认最多读取 1 MiB（硬上限 4 MiB），跟随重定向，带超时；
 * 所有错误以可读文本返回，不抛异常。
 */

import { defineTool } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { htmlToText, isHtmlContentType } from "./html_to_text.ts";

export const FETCH_CONTENT_TOOL_NAME = "fetch_content";
export const DEFAULT_MAX_BYTES = 1024 * 1024;
export const HARD_MAX_BYTES = 4 * 1024 * 1024;
export const DEFAULT_TIMEOUT_MS = 30_000;
/** 转文本后保留的最大字符数（避免单页撑爆上下文）。 */
export const MAX_TEXT_CHARS = 120_000;

export interface FetchContentOptions {
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  userAgent?: string;
}

export interface FetchResult {
  text: string;
  status: number;
  contentType: string;
  finalUrl: string;
  bytes: number;
  truncated: boolean;
  error?: string;
}

export function isAllowedScheme(url: URL): boolean {
  return url.protocol === "http:" || url.protocol === "https:";
}

/** 核心 实现（可独立测试）：抓取并转为文本。 */
export async function fetchAsText(
  target: string,
  options: FetchContentOptions & { maxBytes?: number; signal?: AbortSignal } = {},
): Promise<FetchResult> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBytes = Math.min(Math.max(1024, options.maxBytes ?? DEFAULT_MAX_BYTES), HARD_MAX_BYTES);
  const fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
  const userAgent =
    options.userAgent ??
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";

  let url: URL;
  try {
    url = new URL(target);
  } catch {
    return { text: `fetch_content 失败："${target}" 不是合法的 URL。`, status: 0, contentType: "", finalUrl: target, bytes: 0, truncated: false, error: "invalid url" };
  }
  if (!isAllowedScheme(url)) {
    return { text: `fetch_content 失败：只支持 http/https，不接受 ${url.protocol}。`, status: 0, contentType: "", finalUrl: target, bytes: 0, truncated: false, error: "scheme" };
  }

  const timeout = AbortSignal.timeout(timeoutMs);
  const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
  try {
    const response = await fetchImpl(url, {
      method: "GET",
      redirect: "follow",
      signal,
      headers: {
        "User-Agent": userAgent,
        Accept: "text/html,application/xhtml+xml,application/json,text/plain,text/*;q=0.9,*/*;q=0.5",
        "Accept-Language": "en-US,en;q=0.8",
      },
    });
    const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
    const declared = Number(response.headers.get("content-length") ?? Number.NaN);
    const finalUrl = response.url || url.toString();
    const meta = { status: response.status, contentType, finalUrl };

    if (!response.ok) {
      const text = `fetch_content 失败：HTTP ${response.status} ${response.statusText}（${finalUrl}）。`;
      return { ...meta, text, bytes: 0, truncated: false, error: `http ${response.status}` };
    }
    if (!response.body) {
      const text = `fetch_content：${finalUrl} 返回空响应体。`;
      return { ...meta, text, bytes: 0, truncated: false };
    }

    // 读取至多 maxBytes
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let bytes = 0;
    let truncated = false;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      if (bytes + value.length > maxBytes) {
        chunks.push(value.slice(0, Math.max(0, maxBytes - bytes)));
        bytes = maxBytes;
        truncated = true;
        await reader.cancel().catch(() => {});
        break;
      }
      chunks.push(value);
      bytes += value.length;
    }
    const merged = new Uint8Array(bytes);
    let offset = 0;
    for (const c of chunks) {
      merged.set(c, offset);
      offset += c.length;
    }

    const isText =
      isHtmlContentType(contentType) ||
      /^text\//.test(contentType) ||
      /json|xml|yaml|javascript|csv/.test(contentType) ||
      contentType === "";
    if (!isText) {
      const text = `fetch_content：${finalUrl} 是二进制内容（${contentType || "unknown"}，${bytes} 字节${Number.isFinite(declared) ? `，Content-Length ${declared}` : ""}），未做解析。请改为抓取对应的 HTML / 文本页面（如 GitHub 页面、raw 文件、advisory）。`;
      return { ...meta, text, bytes, truncated };
    }

    const charset = /charset=([^;]+)/i.exec(contentType)?.[1]?.trim().toLowerCase();
    let raw: string;
    try {
      raw = new TextDecoder(charset || "utf-8").decode(merged);
    } catch {
      raw = new TextDecoder("utf-8").decode(merged);
    }
    let text = isHtmlContentType(contentType) ? htmlToText(raw, { maxChars: MAX_TEXT_CHARS }) : raw;
    if (text.length > MAX_TEXT_CHARS) text = `${text.slice(0, MAX_TEXT_CHARS)}\n\n[... truncated at ${MAX_TEXT_CHARS} chars ...]`;
    const header = `[fetch_content] ${response.status} ${finalUrl} (${contentType || "unknown"}; ${bytes} bytes${truncated ? `, 截断于 ${maxBytes} 字节` : ""})\n\n`;
    return { ...meta, text: header + text, bytes, truncated };
  } catch (err) {
    const message = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    const hint = /timeout|abort|TimeoutError/i.test(message) ? `（超时 ${timeoutMs} ms）` : "";
    return {
      text: `fetch_content 失败：无法抓取 ${target}${hint}：${message}。请检查网络 / 代理，或改用其它来源。`,
      status: 0,
      contentType: "",
      finalUrl: target,
      bytes: 0,
      truncated: false,
      error: message,
    };
  }
}

export function createFetchContentTool(options: FetchContentOptions = {}) {
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  return defineTool({
    name: FETCH_CONTENT_TOOL_NAME,
    label: "Fetch Content",
    description:
      `Fetch a URL (http/https, follows redirects) and return its content as plain text (HTML is converted to text; links keep their href). ` +
      `Reads at most ${DEFAULT_MAX_BYTES / 1024} KiB by default (hard cap ${HARD_MAX_BYTES / 1024} KiB), timeout ${timeoutMs / 1000}s. ` +
      "Use it to read advisories, commits, release notes, raw source files and PoC pages found with web_search.",
    promptSnippet: "Fetch a URL as text (analyzer only)",
    parameters: Type.Object({
      url: Type.String({ description: "Absolute http(s) URL to fetch" }),
      maxBytes: Type.Optional(
        Type.Number({ description: `Maximum bytes to read (default ${DEFAULT_MAX_BYTES}, max ${HARD_MAX_BYTES})` }),
      ),
    }),
    async execute(_toolCallId, params, signal) {
      const result = await fetchAsText(params.url, {
        ...options,
        maxBytes: params.maxBytes,
        signal: signal ?? undefined,
      });
      const { text, ...details } = result;
      return { content: [{ type: "text", text }], details };
    },
  });
}
