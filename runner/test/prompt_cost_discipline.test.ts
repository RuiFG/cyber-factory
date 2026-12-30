/**
 * 成本纪律必须写进 Analyzer / Generator 的系统提示词（真实试跑：Analyzer 输出 4 万 token、Generator 输出 6 万 token，
 * cache-read 合计 1400 万）。只改提示词的项也用测试锁定，避免以后的提示词改写把它删掉。
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const AGENTS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "agents");
const read = (name: string): string => fs.readFileSync(path.join(AGENTS_DIR, `${name}.md`), "utf8");

test("analyzer 提示词含成本纪律：先写骨架、不反复读大文件、要点与源码位置为主、不粘贴大段源码", () => {
  const text = read("analyzer");
  assert.match(text, /## 成本纪律/);
  assert.match(text, /先写骨架再补细节/);
  assert.match(text, /不要在会话里反复读取大文件/);
  assert.match(text, /以要点和精确的源码位置为主/);
  assert.match(text, /不要粘贴大段源码/);
});

test("generator 提示词含成本纪律：先骨架后细节、不反复读大文件、最小改动用 edit", () => {
  const text = read("generator");
  assert.match(text, /## 成本纪律/);
  assert.match(text, /先骨架后细节/);
  assert.match(text, /不要在会话里反复读取大文件/);
  assert.match(text, /最小改动用 `edit`/);
});
