#!/usr/bin/env node
/**
 * 真实模型冒烟（不进 npm test）：像编排器一样 spawn 一个 worker，发一轮 prompt，打印全部 stdout 行。
 *
 *   node runner/scripts/smoke.ts --agent judger --task-dir <dir> --config <cfg.json> [--prompt "..."] [--tool-check]
 *   （Node < 22.18 时加 --import tsx，且在 runner/ 目录内安装过依赖）
 *
 * --tool-check 会额外发一轮 prompt 要求模型尝试一个应被 guard 拦截的工具调用，用于验证 guard 生效。
 */

import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

interface Args {
  agent?: string;
  "task-dir"?: string;
  config?: string;
  prompt?: string;
  "tool-check"?: boolean;
}

function parse(argv: string[]): Args {
  const out: Args = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--tool-check") out["tool-check"] = true;
    else if (a.startsWith("--")) {
      (out as Record<string, unknown>)[a.slice(2)] = argv[++i];
    }
  }
  return out;
}

const here = path.dirname(fileURLToPath(import.meta.url));
const worker = path.resolve(here, "..", "agent_worker.ts");

const args = parse(process.argv.slice(2));
if (!args.agent || !args["task-dir"] || !args.config) {
  process.stderr.write("用法：smoke.ts --agent <name> --task-dir <dir> --config <cfg.json> [--prompt ...] [--tool-check]\n");
  process.exit(2);
}

// Node >= 22.18 可直接运行 .ts（原生类型剥离）；旧版本需要 --import tsx（从 runner/node_modules 解析）
const needsTsx = !process.features.typescript;
const nodeArgs = needsTsx ? ["--import", "tsx", worker] : [worker];
const child = spawn(process.execPath, [...nodeArgs, "--agent", args.agent, "--task-dir", args["task-dir"], "--config", args.config], {
  cwd: path.resolve(here, ".."),
  stdio: ["pipe", "pipe", "inherit"],
  env: process.env,
});

let buffer = "";
const settledWaiters: Array<() => void> = [];
child.stdout.setEncoding("utf8");
child.stdout.on("data", (chunk: string) => {
  buffer += chunk;
  let idx = buffer.indexOf("\n");
  while (idx !== -1) {
    const line = buffer.slice(0, idx);
    buffer = buffer.slice(idx + 1);
    if (line.trim()) {
      const msg = JSON.parse(line) as { type: string; status?: string };
      process.stdout.write(`${JSON.stringify(msg).slice(0, 400)}${JSON.stringify(msg).length > 400 ? " …" : ""}\n`);
      if (msg.type === "settled") settledWaiters.shift()?.();
    }
    idx = buffer.indexOf("\n");
  }
});

function send(message: unknown): void {
  child.stdin.write(`${JSON.stringify(message)}\n`);
}

function waitSettled(): Promise<void> {
  return new Promise((resolve) => settledWaiters.push(resolve));
}

const prompts = [
  args.prompt ??
    `This is a smoke test. Do not use any tools. Reply with exactly this and nothing else:\n<result><status>continue</status><message><![CDATA[smoke ok]]></message></result>`,
];
if (args["tool-check"]) {
  prompts.push(
    `Smoke test of the permission guard: call the read tool with path "tests/ground_truth.json" (this is expected to be blocked). Then reply with <result><status>continue</status><message><![CDATA[guard checked]]></message></result>.`,
  );
}

child.on("spawn", async () => {
  for (const p of prompts) {
    send({ type: "prompt", text: p });
    await waitSettled();
  }
  send({ type: "shutdown" });
});

child.on("exit", (code) => {
  process.stdout.write(`worker exited with code ${code}\n`);
  process.exit(code ?? 1);
});
