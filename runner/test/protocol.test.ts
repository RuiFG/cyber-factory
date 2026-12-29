import { test } from "node:test";
import assert from "node:assert/strict";
import { addUsage, EMPTY_USAGE, encodeLine, LineFramer, parseInbound, type InboundMessage } from "../protocol.ts";

test("LineFramer：整行、多行、半包、CRLF", () => {
  const f = new LineFramer();
  assert.deepEqual(f.push('{"type":"abort"}\n'), ['{"type":"abort"}']);
  assert.deepEqual(f.push('{"type":"prompt","text":"a"}\n{"type":"prompt","text":"b"}\n'), [
    '{"type":"prompt","text":"a"}',
    '{"type":"prompt","text":"b"}',
  ]);
  // 半包：第一段没有换行，第二段补齐
  assert.deepEqual(f.push('{"type":"prom'), []);
  assert.equal(f.pending, '{"type":"prom');
  assert.deepEqual(f.push('pt","text":"he'), []);
  assert.deepEqual(f.push('llo"}\n'), ['{"type":"prompt","text":"hello"}']);
  assert.equal(f.pending, "");
  // CRLF
  assert.deepEqual(f.push('{"type":"abort"}\r\n'), ['{"type":"abort"}']);
  // 末尾无换行的半行由 flush 取出
  assert.deepEqual(f.push('{"type":"shutdown"}'), []);
  assert.equal(f.flush(), '{"type":"shutdown"}');
  assert.equal(f.flush(), null);
});

test("parseInbound：prompt / abort / shutdown 分发", () => {
  const prompt = parseInbound('{"type":"prompt","text":"do it"}');
  assert.equal(prompt.ok, true);
  assert.deepEqual(prompt.ok && prompt.message, { type: "prompt", text: "do it" } satisfies InboundMessage);
  const abort = parseInbound('{"type":"abort"}');
  assert.deepEqual(abort.ok && abort.message, { type: "abort" } satisfies InboundMessage);
  const shutdown = parseInbound('{"type":"shutdown"}');
  assert.deepEqual(shutdown.ok && shutdown.message, { type: "shutdown" } satisfies InboundMessage);
  // 允许多余字段
  assert.equal(parseInbound('{"type":"abort","reason":"timeout"}').ok, true);
});

test("parseInbound：协议错误", () => {
  assert.equal(parseInbound("not json").ok, false);
  assert.equal(parseInbound("").ok, false);
  assert.equal(parseInbound("[1,2]").ok, false);
  assert.equal(parseInbound('{"type":"unknown"}').ok, false);
  assert.equal(parseInbound("{}").ok, false);
  assert.equal(parseInbound('{"type":"prompt"}').ok, false);
  assert.equal(parseInbound('{"type":"prompt","text":123}').ok, false);
  assert.equal(parseInbound('{"type":"prompt","text":""}').ok, false);
  const bad = parseInbound('{"type":"prompt"}');
  assert.ok(!bad.ok && /text/.test(bad.error));
});

test("encodeLine：一行一个 JSON，以换行结尾", () => {
  const line = encodeLine({ type: "settled", status: "continue", res_xml: "C:\\x\\y.xml", last_text: "a\nb", usage: EMPTY_USAGE, turn_usage: EMPTY_USAGE, turn: 1, aborted: false });
  assert.ok(line.endsWith("\n"));
  assert.equal(line.split("\n").length, 2);
  const back = JSON.parse(line);
  assert.equal(back.last_text, "a\nb");
  assert.equal(back.res_xml, "C:\\x\\y.xml");
});

test("addUsage：累加", () => {
  const u = addUsage(EMPTY_USAGE, { input: 1, output: 2, total: 3, cost: 0.5 });
  assert.deepEqual(u, { input: 1, output: 2, cacheRead: 0, cacheWrite: 0, total: 3, cost: 0.5 });
  assert.deepEqual(addUsage(u), u);
});
