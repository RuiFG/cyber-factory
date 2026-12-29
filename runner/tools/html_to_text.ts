/**
 * HTML → 纯文本（无依赖、纯函数）。目标不是完美还原页面，而是给模型一份可读、紧凑的文本：
 * - 去掉 script / style / noscript / svg / 注释
 * - 块级标签与 <br> 转为换行，标题前加 "# "
 * - <a href> 输出为 "文本 (href)"，便于 analyzer 提取仓库 / advisory 链接
 * - 解码常见实体，压缩空白
 */

const BLOCK_TAGS =
  /<\/?(p|div|section|article|header|footer|nav|aside|ul|ol|li|table|thead|tbody|tr|td|th|dl|dt|dd|blockquote|pre|hr|form|fieldset|address|main|figure|figcaption)[^>]*>/gi;

const HEADING_TAG = /<h([1-6])[^>]*>/gi;

const DROP_BLOCK = /<(script|style|noscript|svg|template|iframe|canvas)\b[^>]*>[\s\S]*?<\/\1\s*>/gi;

const DROP_COMMENT = /<!--[\s\S]*?-->/g;

const ENTITIES: Record<string, string> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  hellip: "…",
  mdash: "—",
  ndash: "–",
  lsquo: "‘",
  rsquo: "’",
  ldquo: "“",
  rdquo: "”",
  copy: "©",
};

export function decodeEntities(text: string): string {
  return text.replace(/&(#x?[0-9a-f]+|[a-z]+);/gi, (whole, body: string) => {
    const key = body.toLowerCase();
    if (key.startsWith("#x")) {
      const code = Number.parseInt(key.slice(2), 16);
      return Number.isNaN(code) ? whole : String.fromCodePoint(code);
    }
    if (key.startsWith("#")) {
      const code = Number.parseInt(key.slice(1), 10);
      return Number.isNaN(code) ? whole : String.fromCodePoint(code);
    }
    return ENTITIES[key] ?? whole;
  });
}

/** 把 <title> 单独提出来（若有）。 */
export function extractTitle(html: string): string | null {
  const m = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  if (!m) return null;
  const t = decodeEntities(m[1]).replace(/\s+/g, " ").trim();
  return t || null;
}

export function htmlToText(html: string, options: { maxChars?: number } = {}): string {
  const maxChars = options.maxChars ?? 200_000;
  let s = html;
  s = s.replace(DROP_COMMENT, "");
  s = s.replace(DROP_BLOCK, "");
  s = s.replace(/<head\b[^>]*>[\s\S]*?<\/head>/gi, (head) => {
    // head 里只保留 title
    const title = extractTitle(head);
    return title ? `<p>${escapeHtmlText(title)}</p>` : "";
  });
  s = s.replace(HEADING_TAG, (_m, level: string) => `\n\n${"#".repeat(Number(level))} `);
  s = s.replace(/<br\s*\/?>/gi, "\n");
  s = s.replace(/<\/h[1-6]>/gi, "\n");
  s = s.replace(/<a\s+[^>]*href=["']([^"']*)["'][^>]*>([\s\S]*?)<\/a>/gi, (_m, href: string, inner: string) => {
    const text = inner.replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim();
    const h = decodeEntities(href).trim();
    if (!h || h.startsWith("javascript:") || h.startsWith("#")) return text;
    return text ? `${text} (${h})` : h;
  });
  s = s.replace(/<li\b[^>]*>/gi, "\n- ");
  s = s.replace(BLOCK_TAGS, "\n");
  s = s.replace(/<[^>]+>/g, "");
  // 输入可能被按字节截断，末尾会残留半个标签（如 "<link data-href="https://g"），一并去掉
  s = s.replace(/<[^<>]*$/, "");
  s = decodeEntities(s);
  s = s.replace(/[ \t\f\v]+/g, " ");
  s = s.replace(/\s*\n\s*/g, "\n");
  s = s.replace(/\n{3,}/g, "\n\n");
  s = s.trim();
  if (s.length > maxChars) s = `${s.slice(0, maxChars)}\n\n[... truncated at ${maxChars} chars ...]`;
  return s;
}

function escapeHtmlText(text: string): string {
  return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;");
}

/** 根据Content-Type 判断是否按 HTML 处理。 */
export function isHtmlContentType(contentType: string | null | undefined): boolean {
  if (!contentType) return false;
  const ct = contentType.split(";")[0].trim().toLowerCase();
  return ct === "text/html" || ct === "application/xhtml+xml";
}
