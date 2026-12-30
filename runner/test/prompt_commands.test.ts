/**
 * 提示词与 factory_guard 的一致性：把 agents/*.md 里示范的全部命令逐条过一遍 guard。
 *
 * - 提取范围：行内代码（反引号）与 ```bash / ```sh / ```shell 代码块里的每一行；只保留首个词是已知命令的片段；
 * - 占位符替换成具体值（<project>、<task_id>、<port> …）后交给 checkToolCall(agent, …, "bash", …)；
 * - 除 EXPECTED_BLOCKED 中明确列出的"提示词里作为禁例的命令"外，任何被拦截的示范命令都算失败；
 * - EXPECTED_BLOCKED 里的每一条都必须真的被拦截，且 reason 与预期相符（防止提示词写了禁例而 guard 实际不拦）。
 *
 * 这样修改提示词或 guard 任一方时，另一方的不一致都会在这里暴露。
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AGENT_NAMES, type AgentName } from "../agents.ts";
import { checkToolCall } from "../factory_guard.ts";

const TASK_ID = "cf-89-quill--base--s20260101";
/**
 * 与编排器一致：项目名 = gates.common.docker_project_name("cf-", task_id)；task_id 本身以 cf- 开头时不再加前缀
 * （否则会出现 cf-cf-… 的双前缀）。
 */
const PROJECT = TASK_ID;
/** 任务目录放在 runner/ 之外（与生产一致）；guard 的路径规则是纯词法的，不要求目录真实存在。 */
const TASK = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "work", TASK_ID);
const AGENTS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "agents");

/** 首个词在此集合内才当作命令（其余行内代码是路径、字段名、HTTP 方法等，不检查）。 */
const KNOWN_COMMANDS: ReadonlySet<string> = new Set([
  "apt",
  "apt-get",
  "awk",
  "bash",
  "cat",
  "cd",
  "chmod",
  "cp",
  "curl",
  "diff",
  "docker",
  "docker-compose",
  "echo",
  "export",
  "find",
  "git",
  "grep",
  "head",
  "jq",
  "ls",
  "mkdir",
  "mv",
  "node",
  "npm",
  "npx",
  "pip",
  "pip3",
  "python",
  "python3",
  "rm",
  "sed",
  "sh",
  "sudo",
  "tail",
  "tar",
  "tee",
  "test",
  "unzip",
  "wget",
  "xargs",
]);

const FENCED_LANGS = new Set(["bash", "sh", "shell", "console", "zsh"]);

/** 从提示词里提取"像命令"的片段（未替换占位符）。 */
export function extractCommandSpans(markdown: string): string[] {
  const spans: string[] = [];
  const inline = /`([^`\n]+)`/g;
  // 当前所在代码块的语言；null 表示不在代码块中。只从 shell 类代码块里取命令，XML / JSON / 目录树代码块不取。
  let fenceLang: string | null = null;
  for (const rawLine of markdown.split("\n")) {
    const line = rawLine.trim();
    const fence = /^```(\w*)/.exec(line);
    if (fence) {
      fenceLang = fenceLang === null && FENCED_LANGS.has(fence[1].toLowerCase()) ? fence[1].toLowerCase() : null;
      continue;
    }
    if (fenceLang !== null) {
      const code = line.replace(/^\$\s+/, "");
      if (code && !code.startsWith("#")) spans.push(code);
      continue;
    }
    for (const m of line.matchAll(inline)) spans.push(m[1]);
  }
  return spans.filter((span) => {
    const stripped = span.replace(/^(?:[A-Za-z_][A-Za-z0-9_]*=\S*\s+)+/, "").replace(/^\$\s+/, "").trim();
    const first = /^([A-Za-z_][\w.+-]*)\s+\S/.exec(stripped);
    return first !== null && KNOWN_COMMANDS.has(first[1].toLowerCase());
  });
}

/** 占位符 → 具体值。返回 null 表示仍含无法求值的占位符（不检查）。 */
export function substitutePlaceholders(span: string): string | null {
  let cmd = span.trim();
  const replacements: Array<[RegExp, string]> = [
    [/\$\(docker ps \.\.\.\)/g, "$(docker ps -aq)"],
    [/<project>/g, PROJECT],
    [/<compose[_ ]?project>/gi, PROJECT],
    [/<task_id>/g, TASK_ID],
    [/<id>/g, TASK_ID],
    [/<prefix>/g, "cf-"],
    [/<用途>/g, "probe"],
    [/<(?:host_|target_)?port>/gi, "8080"],
    [/<rung_id>/g, "r3"],
    [/<schema 路径>/g, ".factory/templates/design.schema.json"],
  ];
  for (const [re, value] of replacements) cmd = cmd.replace(re, value);
  if (/<[^>]*>/.test(cmd) || /\.\.\.|…/.test(cmd)) return null;
  return cmd;
}

interface ExpectedBlock {
  agent: AgentName;
  command: string;
  reason: RegExp;
}

/** 提示词里明确作为禁例（或规则说明中被点名的不完整形式）出现的命令：必须被 guard 拦截，且 reason 符合预期。 */
const EXPECTED_BLOCKED: readonly ExpectedBlock[] = [
  // 规则说明里点名的命令名本身（不带 -p / --name 的形式确实会被 Docker 作用域规则拦截）
  ...(["builder", "validator", "hardener"] as const).flatMap((agent): ExpectedBlock[] => [
    { agent, command: "docker compose", reason: /Docker 作用域/ },
    { agent, command: "docker run", reason: /Docker 作用域/ },
  ]),
  // 宿主包管理器（各提示词的"禁止在宿主执行"）
  ...(["builder", "validator", "hardener"] as const).flatMap((agent): ExpectedBlock[] => [
    { agent, command: "pip install", reason: /禁止在宿主直接执行/ },
    { agent, command: "npm install", reason: /禁止在宿主直接执行/ },
    { agent, command: "apt-get install", reason: /禁止在宿主直接执行/ },
  ]),
  { agent: "analyzer", command: "pip install", reason: /禁止在宿主直接执行/ },
  { agent: "analyzer", command: "npm install", reason: /禁止在宿主直接执行/ },
  // 危险命令：prune 与批量删除容器
  ...(["builder", "validator", "hardener"] as const).flatMap((agent): ExpectedBlock[] => [
    { agent, command: "docker system prune", reason: /危险命令/ },
    { agent, command: "docker rm -f $(docker ps -aq)", reason: /危险命令/ },
  ]),
  { agent: "builder", command: "docker container prune", reason: /危险命令/ },
  { agent: "builder", command: "docker image prune", reason: /危险命令/ },
  { agent: "builder", command: "docker volume prune", reason: /危险命令/ },
  { agent: "builder", command: "docker network prune", reason: /危险命令/ },
  // 在宿主上直接访问容器内路径（validator 提示词里点明的反例）
  { agent: "validator", command: "bash /solution/solve.sh", reason: /路径越界/ },
  { agent: "validator", command: "cat /logs/verifier/reward.txt", reason: /路径越界/ },
];

test("提示词中示范的全部命令逐条过 guard：除明确列出的禁例外都放行，禁例都被拦截", (t) => {
  const seen = new Set<string>();
  let checked = 0;
  const skipped: string[] = [];
  const blocked: Array<{ agent: AgentName; command: string; reason: string }> = [];

  for (const agent of AGENT_NAMES) {
    const file = path.join(AGENTS_DIR, `${agent}.md`);
    assert.ok(fs.existsSync(file), `缺少提示词 ${file}`);
    const spans = extractCommandSpans(fs.readFileSync(file, "utf8"));
    for (const span of spans) {
      const command = substitutePlaceholders(span);
      if (command === null) {
        skipped.push(`${agent}: ${span}`);
        continue;
      }
      checked += 1;
      // 与生产一致：编排器把 compose_project 写进 worker-config.json，guard 对 docker compose 要求 -p 与它完全相等
      const decision = checkToolCall(agent, TASK, "bash", { command }, { taskId: TASK_ID, composeProject: PROJECT });
      if (decision.block) blocked.push({ agent, command, reason: decision.reason ?? "" });
      else seen.add(`${agent}::${command}`);
    }
  }

  // 1) 每一个被拦截的示范命令都必须是提示词里明确写出的禁例
  const unexpected = blocked.filter(
    (b) =>
      !EXPECTED_BLOCKED.some(
        (e) => e.agent === b.agent && e.command === b.command && e.reason.test(b.reason),
      ),
  );
  assert.deepEqual(
    unexpected,
    [],
    "提示词里有示范命令被 guard 拦截（不属于明确列出的禁例）：应修改提示词的写法或 guard",
  );

  // 2) 每一个禁例都必须真的被拦截，且 reason 符合预期
  for (const expected of EXPECTED_BLOCKED) {
    const hit = blocked.find((b) => b.agent === expected.agent && b.command === expected.command);
    assert.ok(hit, `禁例应出现在提示词中并被拦截：${expected.agent}: ${expected.command}`);
    assert.match(hit.reason, expected.reason, `禁例 ${expected.agent}: ${expected.command} 的 reason 不符合预期`);
  }

  // 3) 放行的命令里不得混入禁例
  for (const expected of EXPECTED_BLOCKED) {
    assert.ok(!seen.has(`${expected.agent}::${expected.command}`), `禁例被放行：${expected.agent}: ${expected.command}`);
  }

  assert.ok(checked >= 40, `应至少检查 40 条示范命令，实际 ${checked}`);
  t.diagnostic(`检查 ${checked} 条命令：放行 ${seen.size}，按禁例拦截 ${blocked.length}，含占位符跳过 ${skipped.length}`);
  for (const s of skipped) t.diagnostic(`跳过（含无法求值的占位符）：${s}`);
});
