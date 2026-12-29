import { test } from "node:test";
import assert from "node:assert/strict";
import { cdata, extractResult, renderResultXml } from "../result_xml.ts";

test("extractResult：正常 continue", () => {
  const text = '我已写好文件。\n<result>\n  <status>continue</status>\n  <message><![CDATA[Done. Created a & b.]]></message>\n</result>\n';
  const r = extractResult(text);
  assert.equal(r.found, true);
  assert.equal(r.status, "continue");
  assert.equal(r.message, "Done. Created a & b.");
  assert.equal(r.targetFile, undefined);
  assert.equal(r.reason, undefined);
  assert.ok(r.raw.startsWith("<result>") && r.raw.endsWith("</result>"));
});

test("extractResult：取最后一个 <result> 块", () => {
  const text = "示例：<result><status>error</status><message>old</message></result>\n\n<result><status>continue</status><message>new</message></result>";
  assert.equal(extractResult(text).status, "continue");
  assert.equal(extractResult(text).message, "new");
});

test("extractResult：缺失 → error 且保留原文", () => {
  const text = "Here is my final answer without the required block.";
  const r = extractResult(text);
  assert.equal(r.found, false);
  assert.equal(r.status, "error");
  assert.ok(r.message.includes(text));
  assert.equal(r.raw, "");
  const xml = renderResultXml(r);
  assert.ok(xml.includes("<status>error</status>"));
  assert.ok(xml.includes("CDATA[未找到 <result> 块"));
});

test("extractResult：未闭合 / 非法 status → error", () => {
  const truncated = extractResult("<result><status>continue</status><message>working");
  assert.equal(truncated.status, "error");
  assert.ok(truncated.message.includes("未闭合"));
  const bad = extractResult("<result><status>success</status><message>ok</message></result>");
  assert.equal(bad.status, "error");
  assert.ok(bad.message.includes("status 缺失或非法"));
  const noMessage = extractResult("<result><status>continue</status></result>");
  assert.equal(noMessage.status, "error");
});

test("extractResult：CDATA 与特殊字符", () => {
  const r = extractResult("<result><status>continue</status><message><![CDATA[a ]]> b <tag> & 'quote']]></message></result>");
  // "]]>" 在 CDATA 内会提前结束，这是 XML 规范行为；此处只验证不抛异常且得到文本
  assert.equal(r.status, "continue");
  assert.ok(r.message.startsWith("a "));
  const plain = extractResult("<result><status>continue</status><message>plain &amp; text</message></result>");
  assert.equal(plain.message, "plain &amp; text");
});

test("extractResult：pause 带 target_file 与 reason", () => {
  const r = extractResult(
    "<result>\n  <status>pause</status>\n  <message>需要 Generator 补充</message>\n  <target_file>solution/reference_exploit.py</target_file>\n  <reason><![CDATA[reset 接口返回 500，需要修改 exploit 的重试逻辑]]></reason>\n</result>",
  );
  assert.equal(r.status, "pause");
  assert.equal(r.targetFile, "solution/reference_exploit.py");
  assert.equal(r.reason, "reset 接口返回 500，需要修改 exploit 的重试逻辑");
  const xml = renderResultXml(r);
  assert.ok(xml.includes("<target_file>solution/reference_exploit.py</target_file>"));
  assert.ok(xml.includes("<reason><![CDATA[reset 接口返回 500"));
  // pause 缺少 target_file → error
  const noTarget = extractResult("<result><status>pause</status><message>x</message></result>");
  assert.equal(noTarget.status, "error");
  assert.ok(noTarget.message.includes("target_file"));
});

test("extractResult：judger 的 <plan>", () => {
  const r = extractResult(
    '<result><status>continue</status><message>可解</message><plan><![CDATA[{"steps":[{"method":"GET","url":"/"}]}]]></plan></result>',
  );
  assert.equal(r.plan, '{"steps":[{"method":"GET","url":"/"}]}');
  const xml = renderResultXml(r);
  assert.ok(xml.includes("<plan><![CDATA[{"));
});

test("cdata：拆分 ]]> 防止提前结束", () => {
  assert.equal(cdata("a]]>b"), "<![CDATA[a]]]]><![CDATA[>b]]>");
  assert.equal(cdata("plain"), "<![CDATA[plain]]>");
});
