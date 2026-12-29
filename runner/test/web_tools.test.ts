import { test } from "node:test";
import assert from "node:assert/strict";
import { decodeEntities, extractTitle, htmlToText, isHtmlContentType } from "../tools/html_to_text.ts";
import { formatHits, looksLikeDdgChallenge, parseDdgResults, unwrapDdgHref } from "../tools/ddg_parse.ts";
import { buildSearchUrl, createWebSearchTool, DEFAULT_SEARCH_URL } from "../tools/web_search.ts";
import { createFetchContentTool, fetchAsText } from "../tools/fetch_content.ts";

const DDG_HTML = `<html><body>
<div class="result results_links results_links_deep web-result">
  <a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fgithub.com%2Fexample%2Fapp%2Fcommit%2Fabc&amp;rut=1">Fix overflow in parser</a>
  <a class="result__snippet" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fgithub.com%2Fexample%2Fapp&amp;rut=1">Patch for <b>CVE-2025-1234</b> in the parser &amp; loader</a>
</div>
<div class="result">
  <a class="result__a" href="https://nvd.nist.gov/vuln/detail/CVE-2025-1234">NVD - CVE-2025-1234</a>
  <a class="result__snippet">Directory traversal in app 2.x</a>
</div>
</body></html>`;

function htmlResponse(body: string, init: ResponseInit = {}): Response {
  return new Response(body, { status: 200, headers: { "content-type": "text/html; charset=utf-8" }, ...init });
}

test("htmlToText：去脚本/样式、保留链接 href、解码实体", () => {
  const html = `<html><head><title>Example &amp; Co</title><style>p{}</style><script>var x=1;</script></head>
<body><h1>Hello</h1><p>First <b>bold</b> paragraph.</p><ul><li>one</li><li>two</li></ul>
<a href="/commit/abc">commit abc</a> <a href="javascript:void(0)">bad</a> <a href="#anchor">skip</a>
<!-- comment --><noscript>no js</noscript></body></html>`;
  const text = htmlToText(html);
  assert.ok(!text.includes("var x"));
  assert.ok(!text.includes("p{}"));
  assert.ok(!text.includes("comment"));
  assert.ok(!text.includes("no js"));
  assert.ok(text.includes("Example & Co"));
  assert.ok(text.includes("# Hello"));
  assert.ok(text.includes("- one"));
  assert.ok(text.includes("commit abc (/commit/abc)"));
  assert.ok(!text.includes("javascript:"));
  assert.equal(extractTitle(html), "Example & Co");
  assert.equal(decodeEntities("&lt;a&gt; &quot;b&quot; &#39;c&#39; &#x41;&#66;"), "<a> \"b\" 'c' AB");
  assert.equal(isHtmlContentType("text/html; charset=utf-8"), true);
  assert.equal(isHtmlContentType("application/json"), false);
});

test("htmlToText：截断在标签中间时不残留半个标签", () => {
  const text = htmlToText('<p>ok</p>\n<link data-color-theme="light" crossorigin="anonymous" href="https://x');
  assert.equal(text, "ok");
});

test("htmlToText：截断", () => {
  const text = htmlToText(`<p>${"x".repeat(5000)}</p>`, { maxChars: 100 });
  assert.ok(text.includes("truncated at 100"));
  assert.ok(text.length < 200);
});

test("ddg_parse：解析标题 / URL / 摘要，解开 uddg 跳转", () => {
  const hits = parseDdgResults(DDG_HTML, 8);
  assert.equal(hits.length, 2);
  assert.equal(hits[0].title, "Fix overflow in parser");
  assert.equal(hits[0].url, "https://github.com/example/app/commit/abc");
  assert.equal(hits[0].snippet, "Patch for CVE-2025-1234 in the parser & loader");
  assert.equal(hits[1].url, "https://nvd.nist.gov/vuln/detail/CVE-2025-1234");
  assert.equal(unwrapDdgHref("//example.com/x"), "https://example.com/x");
  assert.equal(unwrapDdgHref("https://plain.example/x"), "https://plain.example/x");
  const text = formatHits(hits, "cve-2025-1234 fix");
  assert.ok(text.startsWith('web_search "cve-2025-1234 fix"：2 条结果'));
  assert.ok(text.includes("1. Fix overflow in parser"));
  assert.ok(formatHits([], "nothing").includes("没有解析到"));
  assert.equal(looksLikeDdgChallenge(DDG_HTML), false);
  assert.equal(looksLikeDdgChallenge("<form id='challenge-form'>anomaly.js</form>"), true);
});

test("web_search：通过注入的 fetch 返回结果（无网络）", async () => {
  const calls: string[] = [];
  const tool = createWebSearchTool({
    fetchImpl: (async (input: string | URL | Request) => {
      calls.push(String(input));
      return htmlResponse(DDG_HTML);
    }) as typeof fetch,
  });
  const res = await tool.execute("t1", { query: "cve-2025-1234 fix" }, undefined, undefined, {} as never);
  const text = res.content.map((c) => (c.type === "text" ? c.text : "")).join("");
  assert.equal(calls.length, 1);
  assert.ok(calls[0].startsWith(DEFAULT_SEARCH_URL.replace("{query}", "")));
  assert.ok(text.includes("https://github.com/example/app/commit/abc"));
  assert.equal(res.details.hits.length, 2);
});

test("web_search：HTTP 错误 / 网络错误 / 验证码 → 可读文本，不抛异常", async () => {
  const http = createWebSearchTool({ fetchImpl: (async () => new Response("nope", { status: 503, statusText: "Service Unavailable" })) as typeof fetch });
  const r1 = await http.execute("t", { query: "x" }, undefined, undefined, {} as never);
  assert.ok(r1.content[0].type === "text" && r1.content[0].text.includes("HTTP 503"));

  const net = createWebSearchTool({ fetchImpl: (async () => { throw new TypeError("fetch failed"); }) as typeof fetch });
  const r2 = await net.execute("t", { query: "x" }, undefined, undefined, {} as never);
  assert.ok(r2.content[0].type === "text" && r2.content[0].text.includes("web_search 失败"));
  assert.ok(r2.content[0].type === "text" && r2.content[0].text.includes("fetch failed"));

  const challenge = createWebSearchTool({ fetchImpl: (async () => htmlResponse("<form id='challenge-form'>anomaly.js</form>")) as typeof fetch });
  const r3 = await challenge.execute("t", { query: "x" }, undefined, undefined, {} as never);
  assert.ok(r3.content[0].type === "text" && r3.content[0].text.includes("人机验证"));

  const empty = createWebSearchTool();
  const r4 = await empty.execute("t", { query: "   " }, undefined, undefined, {} as never);
  assert.ok(r4.content[0].type === "text" && r4.content[0].text.includes("query 为空"));
});

test("web_search：可替换提供方模板；非 DDG 页面退化为文本", async () => {
  assert.equal(buildSearchUrl("https://www.bing.com/search?q={query}&setlang=en", "a b&c"), "https://www.bing.com/search?q=a%20b%26c&setlang=en");
  const tool = createWebSearchTool({
    searchUrl: "https://search.example/?q={query}",
    fetchImpl: (async () => htmlResponse("<html><body><p>No structured results here, but some text.</p></body></html>")) as typeof fetch,
  });
  const res = await tool.execute("t", { query: "x" }, undefined, undefined, {} as never);
  const text = res.content[0].type === "text" ? res.content[0].text : "";
  assert.ok(text.includes("No structured results"));
});

test("fetchAsText：HTML 转文本并带头部信息（注入 fetch，无网络）", async () => {
  const r = await fetchAsText("https://example.example/advisory", {
    fetchImpl: (async () => htmlResponse("<html><body><h2>Advisory</h2><p>Patched in 2.3.1</p></body></html>")) as typeof fetch,
  });
  assert.equal(r.error, undefined);
  assert.equal(r.status, 200);
  assert.ok(r.text.startsWith("[fetch_content] 200 https://example.example/advisory"));
  assert.ok(r.text.includes("## Advisory"));
  assert.ok(r.text.includes("Patched in 2.3.1"));
});

test("fetchAsText：JSON / 大小上限 / 非 http 协议 / 错误", async () => {
  const json = await fetchAsText("https://x.example/api.json", {
    fetchImpl: (async () => new Response('{"a":1}', { status: 200, headers: { "content-type": "application/json" } })) as typeof fetch,
  });
  assert.ok(json.text.includes('{"a":1}'));

  const big = "y".repeat(5000);
  const limited = await fetchAsText("https://x.example/big.txt", {
    maxBytes: 2048,
    fetchImpl: (async () => new Response(big, { status: 200, headers: { "content-type": "text/plain" } })) as typeof fetch,
  });
  assert.equal(limited.truncated, true);
  assert.equal(limited.bytes, 2048);
  assert.ok(!limited.text.includes("yyyyy".repeat(500)));

  const scheme = await fetchAsText("file:///etc/passwd");
  assert.ok(scheme.error && scheme.text.includes("只支持 http/https"));
  const invalid = await fetchAsText("not a url");
  assert.ok(invalid.error);

  const http = await fetchAsText("https://x.example/missing", {
    fetchImpl: (async () => new Response("", { status: 404, statusText: "Not Found" })) as typeof fetch,
  });
  assert.ok(http.error === "http 404" && http.text.includes("HTTP 404"));

  const binary = await fetchAsText("https://x.example/a.pdf", {
    fetchImpl: (async () => new Response(new Uint8Array([1, 2, 3]), { status: 200, headers: { "content-type": "application/pdf" } })) as typeof fetch,
  });
  assert.ok(binary.text.includes("二进制内容"));

  const thrown = await fetchAsText("https://x.example/", {
    fetchImpl: (async () => { throw new DOMException("The operation was aborted due to timeout", "TimeoutError"); }) as typeof fetch,
  });
  assert.ok(thrown.error && thrown.text.includes("fetch_content 失败"));
  assert.ok(thrown.text.includes("超时"));
});

test("fetch_content 工具：execute 返回文本与 details", async () => {
  const tool = createFetchContentTool({ fetchImpl: (async () => htmlResponse("<p>ok</p>")) as typeof fetch });
  const res = await tool.execute("t", { url: "https://x.example/" }, undefined, undefined, {} as never);
  assert.equal(res.content[0].type, "text");
  assert.equal((res.details as { status: number }).status, 200);
  assert.equal(tool.name, "fetch_content");
});
