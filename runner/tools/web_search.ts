/**
 * web_search：仅 analyzer 注入的自定义工具（§7 Stage 1 / §9.4）。
 *
 * 默认提供方为 DuckDuckGo HTML 端点；可通过 config.web_search_url 模板替换提供方，
 * 模板中的 {query} 会被替换为 URL 编码后的查询词，例如：
 *   https://html.duckduckgo.com/html/?q={query}
 *   https://www.bing.com/search?q={query}&setlang=en
 * 非 DDG 的页面会退化为「抽取所有链接 + 页面文本」的通用解析。
 */

import { defineTool } from "@earendil-works/pi-coding-agent";
import { Type } from "typebox";
import { formatHits, looksLikeDdgChallenge, parseDdgResults, type SearchHit } from "./ddg_parse.ts";
import { htmlToText } from "./html_to_text.ts";

export const WEB_SEARCH_TOOL_NAME = "web_search";
export const DEFAULT_SEARCH_URL = "https://html.duckduckgo.com/html/?q={query}";
export const DEFAULT_TIMEOUT_MS = 20_000;
export const DEFAULT_MAX_RESULTS = 8;
export const HARD_MAX_RESULTS = 20;
export const MAX_RESPONSE_BYTES = 2 * 1024 * 1024;

export interface WebSearchOptions {
  /** 提供方 URL 模板，含 {query}。 */
  searchUrl?: string;
  timeoutMs?: number;
  maxResults?: number;
  /** 测试注入。 */
  fetchImpl?: typeof fetch;
  userAgent?: string;
}

export function buildSearchUrl(template: string, query: string): string {
  return template.replaceAll("{query}", encodeURIComponent(query));
}

async function readBodyText(response: Response, maxBytes: number): Promise<{ text: string; bytes: number; truncated: boolean }> {
  if (!response.body) return { text: "", bytes: 0, truncated: false };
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
  const contentType = response.headers.get("content-type") ?? "";
  const charset = /charset=([^;]+)/i.exec(contentType)?.[1]?.trim().toLowerCase();
  let text: string;
  try {
    text = new TextDecoder(charset || "utf-8").decode(merged);
  } catch {
    text = new TextDecoder("utf-8").decode(merged);
  }
  return { text, bytes, truncated };
}

function errorText(url: string, err: unknown): string {
  const message = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
  return `web_search 失败（${url}）：${message}。请稍后重试、更换关键词，或改用 fetch_content 直接抓取已知页面。`;
}

export function createWebSearchTool(options: WebSearchOptions = {}) {
  const template = options.searchUrl?.trim() || DEFAULT_SEARCH_URL;
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const defaultLimit = options.maxResults ?? DEFAULT_MAX_RESULTS;
  const fetchImpl = options.fetchImpl ?? ((input, init) => fetch(input, init));
  const userAgent =
    options.userAgent ??
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36";

  return defineTool({
    name: WEB_SEARCH_TOOL_NAME,
    label: "Web Search",
    description:
      "Search the web and return the top results (title, URL, snippet) as plain text. " +
      "Use it to find the upstream repository, fix commit, advisories and PoCs for the CVE under research.",
    promptSnippet: "Search the web (analyzer only)",
    parameters: Type.Object({
      query: Type.String({ description: "Search query" }),
      limit: Type.Optional(
        Type.Number({ description: `Maximum number of results (default ${defaultLimit}, max ${HARD_MAX_RESULTS})` }),
      ),
    }),
    async execute(_toolCallId, params, signal) {
      const query = params.query.trim();
      const limit = Math.min(Math.max(1, Math.floor(params.limit ?? defaultLimit)), HARD_MAX_RESULTS);
      const url = buildSearchUrl(template, query);
      const details: { query: string; url: string; hits: SearchHit[]; error?: string } = { query, url, hits: [] };
      if (!query) {
        const text = "web_search 失败：query 为空。";
        return { content: [{ type: "text", text }], details: { ...details, error: "empty query" } };
      }
      const timeout = AbortSignal.timeout(timeoutMs);
      const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
      try {
        const response = await fetchImpl(url, {
          method: "GET",
          redirect: "follow",
          signal: combined,
          headers: {
            "User-Agent": userAgent,
            Accept: "text/html,application/xhtml+xml",
            "Accept-Language": "en-US,en;q=0.8",
          },
        });
        if (!response.ok) {
          const text = `web_search 失败：提供方返回 HTTP ${response.status} ${response.statusText}。请稍后重试或改用 fetch_content。`;
          return { content: [{ type: "text", text }], details: { ...details, error: `http ${response.status}` } };
        }
        const { text: html } = await readBodyText(response, MAX_RESPONSE_BYTES);
        if (looksLikeDdgChallenge(html)) {
          const text =
            "web_search 失败：DuckDuckGo 返回了人机验证页面（请求过于频繁）。请降低频率、稍后重试，或改用 fetch_content 直接抓取已知页面（如 GitHub / NVD / advisory）。";
          return { content: [{ type: "text", text }], details: { ...details, error: "ddg challenge" } };
        }
        let hits = parseDdgResults(html, limit);
        if (hits.length === 0) {
          // 非 DDG 提供方：退化为通用解析（标题 + 链接 + 文本）
          const generic = htmlToText(html, { maxChars: 12_000 });
          hits = [];
          const text = generic
            ? `web_search "${query}"：提供方未返回可解析的结果条目，以下是页面文本：\n\n${generic}`
            : `web_search "${query}"：提供方返回了空页面。`;
          return { content: [{ type: "text", text }], details: { ...details, error: "unparsed" } };
        }
        const text = formatHits(hits, query);
        return { content: [{ type: "text", text }], details: { ...details, hits } };
      } catch (err) {
        return { content: [{ type: "text", text: errorText(url, err) }], details: { ...details, error: String(err) } };
      }
    },
  });
}
