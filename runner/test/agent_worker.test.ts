import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DEFAULT_STALL_TIMEOUT_SEC, loadConfig, runWorker, workerPaths, writeJudgerArtifacts, type WorkerDeps } from "../agent_worker.ts";
import { EMPTY_USAGE } from "../protocol.ts";
import { ConfigError, type WorkerEvent, type WorkerSession } from "../session_types.ts";
import { assistantText, FakeSession, toolExchange } from "./fake_session.ts";

const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 5));
const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

function makeTaskDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "cf-worker-"));
}

/** 把若干 chunk 依次喂给 stdin；hold=true 时持续产出空 chunk，模拟不会 EOF 的管道（worker 通过 shutdown 退出）。 */
async function* chunksOf(items: string[], hold = false): AsyncIterable<string> {
  for (const c of items) {
    yield c;
    await tick();
  }
  while (hold) {
    yield "";
    await tick();
  }
}

interface Harness {
  stdout: string[];
  stderr: string[];
  deps: WorkerDeps;
}

function harness(stdin: AsyncIterable<string>, session: WorkerSession, createError?: Error): Harness {
  const stdout: string[] = [];
  const stderr: string[] = [];
  const deps: WorkerDeps = {
    stdin,
    stdout: { write: (s: string) => stdout.push(s) },
    stderr: { write: (s: string) => stderr.push(s) },
    createSession: async () => {
      if (createError) throw createError;
      return session;
    },
  };
  return { stdout, stderr, deps };
}

function lines(h: Harness): Array<Record<string, unknown>> {
  return h.stdout.join("").split("\n").filter(Boolean).map((l) => JSON.parse(l) as Record<string, unknown>);
}

function settled(h: Harness): Array<Record<string, unknown>> {
  return lines(h).filter((m) => m.type === "settled");
}

const baseConfig = { provider: "fake", model: "fake-model", prompts_dir: "agents" };

test("worker：假会话驱动 2 轮 prompt，transcript 与 -res.xml 落盘，settled 格式正确", async () => {
  const taskDir = makeTaskDir();
  const promptsDir = fs.mkdtempSync(path.join(os.tmpdir(), "cf-prompts-"));
  fs.writeFileSync(path.join(promptsDir, "builder.md"), "# Builder\n\nAlways answer with <result>.");
  const session = new FakeSession(async (_text, turn) =>
    turn === 1
      ? [
          ...toolExchange("c1", "read", { path: ".factory/research/for_builder.md" }, "# for_builder\n..."),
          { type: "text_delta", delta: "Working" },
          { type: "text_delta", delta: " on it." },
          assistantText("Working on it.\n<result><status>continue</status><message><![CDATA[env built]]></message></result>", { input: 100, output: 20, total: 120, cost: 0.01 }),
          { type: "agent_settled", aborted: false },
        ]
      : [
          assistantText("<result><status>pause</status><message>need fix</message><target_file>.factory/docker_requirements.md</target_file><reason>port missing</reason></result>", { input: 50, output: 10, total: 60, cost: 0.005 }),
          { type: "agent_settled", aborted: false },
        ],
  );
  const first = '{"type":"prompt","text":"build the environment"}\n{"type":"prom';
  const second = 'pt","text":"now make it healthy"}\n';
  const h = harness(chunksOf([first, second]), session);
  const code = await runWorker({ agent: "builder", taskDir, config: { ...baseConfig, prompts_dir: promptsDir } }, h.deps);
  assert.equal(code, 0);

  const msgs = lines(h);
  assert.equal(msgs[0].type, "ready");
  assert.equal((msgs[0] as { agent: string }).agent, "builder");
  assert.deepEqual(session.prompts, ["build the environment", "now make it healthy"]);

  const st = settled(h);
  assert.equal(st.length, 2);
  assert.equal(st[0].status, "continue");
  assert.equal(st[1].status, "pause");
  assert.equal(st[1].target_file, ".factory/docker_requirements.md");
  assert.equal(st[0].turn, 1);
  assert.equal(st[1].turn, 2);
  assert.equal((st[0].usage as { input: number }).input, 110);
  assert.equal((st[0].turn_usage as { input: number }).input, 110);
  assert.equal((st[1].turn_usage as { input: number }).input, 50);
  assert.equal(st[0].aborted, false);
  assert.ok(String(st[0].res_xml).endsWith(path.join(".factory", "agents", "builder", "builder-res.xml")));
  assert.ok(String(st[0].last_text).includes("<result>"));

  const kinds = msgs.filter((m) => m.type === "event").map((m) => m.kind);
  assert.deepEqual(kinds, ["tool_call", "usage", "tool_result", "text_delta", "text_delta", "usage", "agent_settled", "usage", "agent_settled"]);

  const paths = workerPaths(taskDir, "builder");
  assert.equal(paths.resXml, st[1].res_xml);
  const xml = fs.readFileSync(paths.resXml, "utf8");
  assert.ok(xml.includes("<status>pause</status>"));
  assert.ok(xml.includes("<target_file>.factory/docker_requirements.md</target_file>"));
  assert.ok(xml.includes("<reason><![CDATA[port missing]]></reason>"));

  const transcript = fs.readFileSync(paths.transcript, "utf8").trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
  assert.equal(transcript.length, 6, JSON.stringify(transcript.map((t) => t.role)));
  assert.deepEqual(
    transcript.map((t) => t.role),
    ["user", "assistant", "toolResult", "assistant", "user", "assistant"],
  );
  assert.equal(transcript[0].text, "build the environment");
  assert.equal((transcript[1].toolCalls as Array<{ name: string }>)[0].name, "read");
  assert.equal((transcript[2] as { content: string }).content, "# for_builder\n...");
  assert.equal(transcript[5].turn, 2);
  assert.equal(session.disposed, 1);
  fs.rmSync(taskDir, { recursive: true, force: true });
  fs.rmSync(promptsDir, { recursive: true, force: true });
});

test("worker：abort 中断进行中的轮次 → settled(aborted=true, status=error)", async () => {
  const taskDir = makeTaskDir();
  const promptsDir = fs.mkdtempSync(path.join(os.tmpdir(), "cf-prompts-"));
  fs.writeFileSync(path.join(promptsDir, "validator.md"), "# Validator");
  const session = new FakeSession(async () => {
    await session.blockUntilAbort();
    return [{ type: "agent_settled", aborted: true }];
  });
  session.abortFinishesTurn = false;
  const h = harness(chunksOf(['{"type":"prompt","text":"long run"}\n', '{"type":"abort"}\n', '{"type":"shutdown"}\n']), session);
  const code = await runWorker({ agent: "validator", taskDir, config: { ...baseConfig, prompts_dir: promptsDir } }, h.deps);
  assert.equal(code, 0);
  assert.ok(session.aborts >= 1);
  const st = settled(h);
  assert.equal(st.length, 1);
  assert.equal(st[0].aborted, true);
  assert.equal(st[0].status, "error");
  assert.equal(st[0].last_text, "");
  assert.equal(fs.readFileSync(workerPaths(taskDir, "validator").resXml, "utf8").includes("<status>error</status>"), true);
  fs.rmSync(taskDir, { recursive: true, force: true });
  fs.rmSync(promptsDir, { recursive: true, force: true });
});

test("worker：shutdown 正常退出（退出码 0），之后不再接受 prompt", async () => {
  const taskDir = makeTaskDir();
  const promptsDir = fs.mkdtempSync(path.join(os.tmpdir(), "cf-prompts-"));
  fs.writeFileSync(path.join(promptsDir, "judger.md"), "# Judger");
  const session = new FakeSession(async () => [assistantText("<result><status>continue</status><message>ok</message></result>")]);
  const h = harness(chunksOf(['{"type":"shutdown"}\n', '{"type":"prompt","text":"ignored"}\n']), session);
  const code = await runWorker({ agent: "judger", taskDir, config: { ...baseConfig, prompts_dir: promptsDir } }, h.deps);
  assert.equal(code, 0);
  assert.deepEqual(session.prompts, []);
  assert.equal(session.disposed, 1);
  fs.rmSync(taskDir, { recursive: true, force: true });
  fs.rmSync(promptsDir, { recursive: true, force: true });
});

test("worker：stdin EOF 等价于 shutdown", async () => {
  const taskDir = makeTaskDir();
  const promptsDir = fs.mkdtempSync(path.join(os.tmpdir(), "cf-prompts-"));
  fs.writeFileSync(path.join(promptsDir, "designer.md"), "# Designer");
  const session = new FakeSession(async () => [assistantText("<result><status>continue</status><message>ok</message></result>")]);
  const h = harness(chunksOf(['{"type":"prompt","text":"hi"}']), session);
  const code = await runWorker({ agent: "designer", taskDir, config: { ...baseConfig, prompts_dir: promptsDir } }, h.deps);
  assert.equal(code, 0);
  assert.equal(settled(h).length, 1);
  assert.equal(session.disposed, 1);
  fs.rmSync(taskDir, { recursive: true, force: true });
  fs.rmSync(promptsDir, { recursive: true, force: true });
});

test("worker：协议错误 → 退出码 2；配置错误 → 退出码 3", async () => {
  const taskDir = makeTaskDir();
  const promptsDir = fs.mkdtempSync(path.join(os.tmpdir(), "cf-prompts-"));
  fs.writeFileSync(path.join(promptsDir, "generator.md"), "# Generator");
  const session = new FakeSession(async () => [assistantText("<result><status>continue</status><message>ok</message></result>")]);
  const bad = harness(chunksOf(["this is not json\n"]), session);
  assert.equal(await runWorker({ agent: "generator", taskDir, config: { ...baseConfig, prompts_dir: promptsDir } }, bad.deps), 2);
  const unknown = harness(chunksOf(['{"type":"explode"}\n']), session);
  assert.equal(await runWorker({ agent: "generator", taskDir, config: { ...baseConfig, prompts_dir: promptsDir } }, unknown.deps), 2);
  assert.equal(session.disposed, 2);
  assert.ok(bad.stderr.join("").includes("protocol error"));

  const missingPrompt = harness(chunksOf([]), session);
  const code = await runWorker({ agent: "generator", taskDir, config: { ...baseConfig, prompts_dir: path.join(promptsDir, "nope") } }, missingPrompt.deps);
  assert.equal(code, 3);
  assert.ok(missingPrompt.stderr.join("").includes("无法读取提示词文件"));
  assert.equal(missingPrompt.stdout.length, 0);

  const boom = harness(chunksOf([]), session, new ConfigError("model not found"));
  assert.equal(await runWorker({ agent: "generator", taskDir, config: { ...baseConfig, prompts_dir: promptsDir } }, boom.deps), 3);
  assert.ok(boom.stderr.join("").includes("model not found"));
  fs.rmSync(taskDir, { recursive: true, force: true });
  fs.rmSync(promptsDir, { recursive: true, force: true });
});

test("worker：prompt 被会话拒绝 → settled(status=error) 且 last_text 为错误信息", async () => {
  const taskDir = makeTaskDir();
  const promptsDir = fs.mkdtempSync(path.join(os.tmpdir(), "cf-prompts-"));
  fs.writeFileSync(path.join(promptsDir, "analyzer.md"), "# Analyzer");
  const session = new FakeSession(async () => {
    throw new Error("401 invalid api key");
  });
  const h = harness(chunksOf(['{"type":"prompt","text":"go"}\n']), session);
  const code = await runWorker({ agent: "analyzer", taskDir, config: { ...baseConfig, prompts_dir: promptsDir } }, h.deps);
  assert.equal(code, 0);
  const st = settled(h);
  assert.equal(st[0].status, "error");
  assert.ok(String(st[0].last_text).includes("401 invalid api key"));
  assert.ok(fs.readFileSync(workerPaths(taskDir, "analyzer").resXml, "utf8").includes("prompt 执行失败"));
  fs.rmSync(taskDir, { recursive: true, force: true });
  fs.rmSync(promptsDir, { recursive: true, force: true });
});

test("worker：缺少 <result> 的回复 → status=error，原文写入 last_text 与 res.xml", async () => {
  const taskDir = makeTaskDir();
  const promptsDir = fs.mkdtempSync(path.join(os.tmpdir(), "cf-prompts-"));
  fs.writeFileSync(path.join(promptsDir, "hardener.md"), "# Hardener");
  const session = new FakeSession(async () => [assistantText("I could not finish the rung.")]);
  const h = harness(chunksOf(['{"type":"prompt","text":"go"}\n']), session);
  await runWorker({ agent: "hardener", taskDir, config: { ...baseConfig, prompts_dir: promptsDir } }, h.deps);
  const st = settled(h);
  assert.equal(st[0].status, "error");
  assert.equal(st[0].last_text, "I could not finish the rung.");
  assert.ok(fs.readFileSync(workerPaths(taskDir, "hardener").resXml, "utf8").includes("I could not finish the rung."));
  fs.rmSync(taskDir, { recursive: true, force: true });
  fs.rmSync(promptsDir, { recursive: true, force: true });
});

test("worker：judger 额外落盘 plan.json 与 review.md", async () => {
  const taskDir = makeTaskDir();
  const promptsDir = fs.mkdtempSync(path.join(os.tmpdir(), "cf-prompts-"));
  fs.writeFileSync(path.join(promptsDir, "judger.md"), "# Judger");
  const plan = { steps: [{ method: "GET", url: "/", headers: {}, body: null, expect: { status: 200, contains: ["Login"] } }] };
  const session = new FakeSession(async () => [
    assistantText(`<result><status>continue</status><message><![CDATA[可解：入口可达]]></message><plan><![CDATA[${JSON.stringify(plan)}]]></plan></result>`),
  ]);
  const h = harness(chunksOf(['{"type":"prompt","text":"cold read"}\n']), session);
  await runWorker({ agent: "judger", taskDir, config: { ...baseConfig, prompts_dir: promptsDir } }, h.deps);
  const dir = workerPaths(taskDir, "judger").agentDir;
  assert.deepEqual(JSON.parse(fs.readFileSync(path.join(dir, "plan.json"), "utf8")), plan);
  assert.equal(fs.readFileSync(path.join(dir, "review.md"), "utf8"), "可解：入口可达\n");
  // 非法 plan → steps 为空并带 _error
  writeJudgerArtifacts(dir, "m", "not json");
  const bad = JSON.parse(fs.readFileSync(path.join(dir, "plan.json"), "utf8")) as { steps: unknown[]; _error: string };
  assert.deepEqual(bad.steps, []);
  assert.ok(bad._error);
  fs.rmSync(taskDir, { recursive: true, force: true });
  fs.rmSync(promptsDir, { recursive: true, force: true });
});

test("workerPaths：目录布局符合 §5.2", () => {
  const p = workerPaths("/work/cf-89-quill--base--s20260101", "generator");
  assert.equal(p.transcript, path.resolve("/work/cf-89-quill--base--s20260101/.factory/agents/generator/transcript.jsonl"));
  assert.equal(p.resXml, path.resolve("/work/cf-89-quill--base--s20260101/.factory/agents/generator/generator-res.xml"));
});

// ---------------------------------------------------------------- 无进展超时（runner.stall_timeout_sec）

function makePromptsDir(agent: string): string {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), "cf-prompts-"));
  fs.writeFileSync(path.join(d, `${agent}.md`), `# ${agent}\n`, "utf8");
  return d;
}

test("loadConfig：stall_timeout_sec 缺省 300 s，0 / 负数原样保留（表示关闭），支持小数", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cf-stall-cfg-"));
  const file = path.join(dir, "worker-config.json");
  const base = { provider: "fake", model: "fake-model", prompts_dir: "agents" };

  fs.writeFileSync(file, JSON.stringify(base), "utf8");
  assert.equal(loadConfig(file).stall_timeout_sec, DEFAULT_STALL_TIMEOUT_SEC);
  assert.equal(DEFAULT_STALL_TIMEOUT_SEC, 300);

  for (const value of [0, -5, 12.5]) {
    fs.writeFileSync(file, JSON.stringify({ ...base, stall_timeout_sec: value }), "utf8");
    assert.equal(loadConfig(file).stall_timeout_sec, value);
  }
  fs.rmSync(dir, { recursive: true, force: true });
});

test("worker：模型请求长时间无事件（thinking 后静默）→ settled(status=stalled, aborted=true, error=no progress for N s)", async () => {
  const taskDir = makeTaskDir();
  const promptsDir = makePromptsDir("builder");
  let session: FakeSession;
  session = new FakeSession(async () => {
    session.emit({ type: "thinking", delta: "先思考一下" });
    await session.blockUntilAbort(); // 模拟模型请求卡死：不再产生任何事件，直到 abort
    return [];
  });
  const h = harness(chunksOf(['{"type":"prompt","text":"go"}\n']), session);
  const started = Date.now();
  const code = await runWorker(
    { agent: "builder", taskDir, config: { ...baseConfig, prompts_dir: promptsDir, stall_timeout_sec: 0.08 } },
    { ...h.deps, stallAbortGraceMs: 300 },
  );
  assert.equal(code, 0);
  const st = settled(h);
  assert.equal(st.length, 1);
  assert.equal(st[0].status, "stalled");
  assert.equal(st[0].aborted, true);
  assert.equal(st[0].error, "no progress for 0.08 s");
  assert.equal(st[0].protocol_error, undefined);
  assert.ok(session.aborts >= 1);
  assert.ok(Date.now() - started < 2000, `stalled 应及时结束，实际耗时 ${Date.now() - started} ms`);
  const kinds = lines(h).filter((m) => m.type === "event").map((m) => m.kind);
  assert.ok(kinds.includes("thinking"));
  const xml = fs.readFileSync(workerPaths(taskDir, "builder").resXml, "utf8");
  assert.ok(xml.includes("<status>error</status>") && xml.includes("no progress for 0.08 s"));
  fs.rmSync(taskDir, { recursive: true, force: true });
  fs.rmSync(promptsDir, { recursive: true, force: true });
});

test("worker：session.prompt 在 abort 后仍不返回时，stalled 也在宽限内输出 settled 而不无限挂住", async () => {
  const taskDir = makeTaskDir();
  const promptsDir = makePromptsDir("generator");
  let abortCalls = 0;
  const listeners = new Set<(ev: WorkerEvent) => void>();
  const stuckSession: WorkerSession = {
    prompt: () => new Promise<void>(() => {}), // 永远不 resolve（模拟 SDK / 上游 HTTP 彻底卡死）
    abort: async () => {
      abortCalls += 1; // 只记录调用，不结束上面的 promise
    },
    subscribe: (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    cumulativeUsage: () => EMPTY_USAGE,
    activeTools: () => [],
    dispose: async () => {},
  };
  const h = harness(chunksOf(['{"type":"prompt","text":"go"}\n']), stuckSession);
  const started = Date.now();
  const code = await runWorker(
    { agent: "generator", taskDir, config: { ...baseConfig, prompts_dir: promptsDir, stall_timeout_sec: 0.06 } },
    { ...h.deps, stallAbortGraceMs: 50 },
  );
  assert.equal(code, 0);
  const st = settled(h);
  assert.equal(st.length, 1);
  assert.equal(st[0].status, "stalled");
  assert.equal(st[0].error, "no progress for 0.06 s");
  assert.ok(abortCalls >= 1);
  assert.ok(Date.now() - started < 1500, `prompt 挂死时 worker 也不应被拖住，耗时 ${Date.now() - started} ms`);
  fs.rmSync(taskDir, { recursive: true, force: true });
  fs.rmSync(promptsDir, { recursive: true, force: true });
});

test("worker：持续收到 thinking / text_delta / usage 事件会刷新无进展计时，不会被误伤；停止事件后才判 stalled", async () => {
  const taskDir = makeTaskDir();
  const promptsDir = makePromptsDir("analyzer");
  let abortsDuringStream = -1;
  const session = new FakeSession(async () => {
    for (let i = 0; i < 6; i++) {
      await sleep(40); // 阈值 100 ms，心跳间隔 40 ms：没有刷新机制时第 100 ms 就会误报
      session.emit({ type: "thinking", delta: `step ${i}` });
      session.emit({ type: "text_delta", delta: "x" });
      session.emit(assistantText("", { input: 1, output: 1, total: 2, cost: 0.0001 }));
    }
    abortsDuringStream = session.aborts;
    await session.blockUntilAbort();
    return [];
  });
  const h = harness(chunksOf(['{"type":"prompt","text":"stream"}\n']), session);
  await runWorker(
    { agent: "analyzer", taskDir, config: { ...baseConfig, prompts_dir: promptsDir, stall_timeout_sec: 0.1 } },
    { ...h.deps, stallAbortGraceMs: 300 },
  );
  assert.equal(abortsDuringStream, 0, "有持续模型事件时不应触发 abort");
  const st = settled(h);
  assert.equal(st.length, 1);
  assert.equal(st[0].status, "stalled");
  assert.equal(st[0].error, "no progress for 0.1 s");
  const thinkingEvents = lines(h).filter((m) => m.type === "event" && m.kind === "thinking");
  assert.equal(thinkingEvents.length, 6);
  fs.rmSync(taskDir, { recursive: true, force: true });
  fs.rmSync(promptsDir, { recursive: true, force: true });
});

test("worker：工具执行期间（含并行工具部分返回后剩余工具仍在跑）长时间运行不误判 stalled", async () => {
  const taskDir = makeTaskDir();
  const promptsDir = makePromptsDir("builder");
  let maxSilentGapMs = 0;
  const session = new FakeSession(async () => {
    const started = Date.now();
    session.emit({ type: "tool_call", toolCallId: "t1", toolName: "bash", args: { command: "sleep 1" } });
    session.emit({ type: "tool_call", toolCallId: "t2", toolName: "bash", args: { command: "sleep 2" } });
    // 两个并行工具：第一个在 160 ms 后返回，第二个直到 330 ms 才返回——中间没有任何模型事件，远超 60 ms 阈值
    await sleep(160);
    session.emit({ type: "tool_result", toolCallId: "t1", toolName: "bash", text: "ok1", isError: false });
    await sleep(170);
    maxSilentGapMs = Date.now() - started;
    session.emit({ type: "tool_result", toolCallId: "t2", toolName: "bash", text: "ok2", isError: false });
    return [assistantText("<result><status>continue</status><message><![CDATA[build ok]]></message></result>", { output: 5 })];
  });
  const h = harness(chunksOf(['{"type":"prompt","text":"long tools"}\n']), session);
  const code = await runWorker(
    { agent: "builder", taskDir, config: { ...baseConfig, prompts_dir: promptsDir, stall_timeout_sec: 0.06 } },
    { ...h.deps, stallAbortGraceMs: 200 },
  );
  assert.equal(code, 0);
  assert.ok(maxSilentGapMs >= 300);
  assert.equal(session.aborts, 0, "长命令执行期间不应被无进展超时 abort");
  const st = settled(h);
  assert.equal(st.length, 1);
  assert.equal(st[0].status, "continue");
  assert.equal(st[0].aborted, false);
  fs.rmSync(taskDir, { recursive: true, force: true });
  fs.rmSync(promptsDir, { recursive: true, force: true });
});

test("worker：stall_timeout_sec <= 0 时关闭无进展超时（0 与负数都不触发 stalled）", async () => {
  for (const stallSec of [0, -10]) {
    const taskDir = makeTaskDir();
    const promptsDir = makePromptsDir("builder");
    const session = new FakeSession(async () => {
      await sleep(140); // 比对照测试的无进展阈值更久，但配置为关闭
      return [assistantText("<result><status>continue</status><message><![CDATA[done]]></message></result>")];
    });
    const h = harness(chunksOf(['{"type":"prompt","text":"go"}\n']), session);
    const code = await runWorker(
      { agent: "builder", taskDir, config: { ...baseConfig, prompts_dir: promptsDir, stall_timeout_sec: stallSec } },
      { ...h.deps, stallAbortGraceMs: 50 },
    );
    assert.equal(code, 0);
    assert.equal(session.aborts, 0);
    assert.equal(settled(h)[0].status, "continue");
    fs.rmSync(taskDir, { recursive: true, force: true });
    fs.rmSync(promptsDir, { recursive: true, force: true });
  }
});
