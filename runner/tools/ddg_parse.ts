/**
 * DuckDuckGo HTML 端点（https://html.duckduckgo.com/html/?q=...）结果解析（纯函数）。
 *
 * 页面结构（节选）：
 *   <div class="result results_links results_links_deep web-result">
 *     <a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=<urlencoded>&amp;rut=...">标题</a>
 *     <a class="result__snippet" href="...">摘要</a>
 *   </div>
 */

import { decodeEntities } from "./html_to_text.ts";

export interface SearchHit {
  title: string;
  url: string;
  snippet: string;
}

/** 从 DDG 的跳转链接里取出真实 URL（uddg 参数）。 */
export function unwrapDdgHref(href: string): string {
  const h = decodeEntities(href).trim();
  const m = /[?&]uddg=([^&]+)/.exec(h);
  if (m) {
    try {
      return decodeURIComponent(m[1]);
    } catch {
      return m[1];
    }
  }
  if (h.startsWith("//")) return `https:${h}`;
  return h;
}

function stripTags(html: string): string {
  return decodeEntities(html.replace(/<[^>]+>/g, "")).replace(/\s+/g, " ").trim();
}

/** 解析结果列表；解析不到任何条目时返回空数组（由调用方给出可读错误）。 */
export function parseDdgResults(html: string, limit: number): SearchHit[] {
  const hits: SearchHit[] = [];
  const resultRe =
    /<a\b[^>]*class="[^"]*result__a[^"]*"[^>]*href="([^"]*)"[^>]*>([\s\S]*?)<\/a>/gi;
  const snippetRe = /<a\b[^>]*class="[^"]*result__snippet[^"]*"[^>]*>([\s\S]*?)<\/a>/gi;
  const titles: Array<{ href: string; title: string; index: number }> = [];
  let m: RegExpExecArray | null;
  while ((m = resultRe.exec(html)) !== null) {
    titles.push({ href: m[1], title: stripTags(m[2]), index: m.index });
  }
  const snippets: Array<{ text: string; index: number }> = [];
  while ((m = snippetRe.exec(html)) !== null) {
    snippets.push({ text: stripTags(m[1]), index: m.index });
  }
  for (const t of titles) {
    // 摘要紧随标题之后
    const snippet = snippets.find((s) => s.index > t.index)?.text ?? "";
    hits.push({ title: t.title, url: unwrapDdgHref(t.href), snippet });
    if (hits.length >= limit) break;
  }
  return hits;
}

/** 把结果渲染为纯文本。 */
export function formatHits(hits: readonly SearchHit[], query: string): string {
  if (hits.length === 0) {
    return `web_search：没有解析到 "${query}" 的结果。页面结构可能已变化，可改用 fetch_content 直接抓取已知页面。`;
  }
  const lines = [`web_search "${query}"：${hits.length} 条结果`, ""];
  hits.forEach((h, i) => {
    lines.push(`${i + 1}. ${h.title || "(untitled)"}`);
    lines.push(`   ${h.url}`);
    if (h.snippet) lines.push(`   ${h.snippet}`);
    lines.push("");
  });
  return lines.join("\n").trim();
}

/** 是否是 DDG 的验证码 / 限流页面。 */
export function looksLikeDdgChallenge(html: string): boolean {
  return /anomaly\.js|challenge-form|bots use DuckDuckGo|Unfortunately, bots/i.test(html);
}
