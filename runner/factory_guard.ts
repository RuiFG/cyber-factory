/**
 * factory_guard：pi inline extension，在 `tool_call` 层强制执行 ARCHITECTURE.md §9.3 的权限规则。
 *
 * 六条规则（按检查顺序）：
 *   0. 工具白名单（judger 仅 read/grep/find/ls；其它 agent 不得调用 AGENT_TOOLS 之外的工具）
 *   4. 危险命令（全部 agent）→ block + terminate   —— 移植自上游 tool_controller.py 的 DANGEROUS_COMMAND_PATTERNS
 *   6. 宿主包管理器（全部 agent）→ block             —— pip/npm/apt 必须在 Dockerfile 或容器内执行
 *   5. Docker 作用域（builder/validator/hardener）→ block；无 Docker 权限的 agent 一律拦截 docker 命令
 *   1. 工作目录边界（全部 agent）→ block             —— read/write/edit/grep/find/ls 的路径必须位于 task-dir 内，且不得触及 .factory/agents/*；
 *                                                      bash 命令中的路径参数、重定向目标、tee 目标与内嵌代码同样受检（bash_paths.ts）
 *   2. 盲建（builder）→ block                        —— solution/**、tests/**、for_exploit.md、for_grader.md、design.json 原件（文件工具与 bash 同样受限）
 *   3'. bash 外部绝对路径（全部 agent）→ block         —— bash 参数若是 task-dir 之外的绝对路径或 ../ 逃逸则拦截；
 *                                                      /tmp、系统临时目录、/dev 常见设备、/proc、/sys、node 可执行文件、runner 自身路径例外，
 *                                                      docker / git / node / npm 等命令不受限
 *   3. 只读可见范围（judger）→ block                 —— 仅可见 instruction.md、solution/public_context.json、research/public.md、task.toml
 *
 * task-deps/fix.diff 对 builder 可见（fixed profile 的 patched 阶段需要应用它，见 templates/harbor_task）。
 *
 * 核心是纯函数 checkToolCall()，便于单元测试；factoryGuardExtension() 只是把它挂到 pi 的 tool_call 事件上。
 */

import path from "node:path";
import type {
  ExtensionAPI,
  ExtensionFactory,
  ToolCallEvent,
  ToolCallEventResult,
} from "@earendil-works/pi-coding-agent";
import { AGENT_TOOLS, AGENTS_WITH_DOCKER, JUDGER_VISIBLE_FILES, type AgentName } from "./agents.ts";
import { inlineScriptOf, splitBashSegments, stripHeredocBodies, type BashSegment } from "./bash_parse.ts";
import { extractPathCandidates, isAllowedOutside } from "./bash_paths.ts";
import { isInside, pathRuleMatches, relativePosix, resolveInTask, type ResolvedPath } from "./paths.ts";

export interface GuardDecision {
  block: boolean;
  reason?: string;
  terminate?: boolean;
}

export interface GuardOptions {
  /** 覆盖默认的 task_id（默认取 task-dir 的目录名），用于 docker compose -p / docker run --name 的作用域校验。 */
  taskId?: string;
  /**
   * 编排器算好的 compose 项目名（`gates.common.docker_project_name(prefix, task_id)`，写在 worker-config.json 的
   * `compose_project` 里）。给出时，builder / validator / hardener 的 `docker compose -p` / `COMPOSE_PROJECT_NAME`
   * 必须与它**完全相等**——门禁与编排器清理用的就是这个项目名，写成别的名字会另起一套容器并争抢宿主端口；
   * 未给出时（如 scripts/smoke.ts）退回“包含 task_id”的宽松校验。
   */
  composeProject?: string;
  /** 每次拦截时的回调（worker 用它写日志 / 事件）。 */
  onBlock?: (info: GuardBlockInfo) => void;
  /** bash 规则 3 额外放行的 task-dir 之外目录（绝对路径），例如编排器挂进来的模板目录。 */
  allowedOutsidePaths?: readonly string[];
  /** bash 工具未指定 timeout 时注入的缺省超时（秒）；未给出时用 DEFAULT_BASH_TIMEOUT_SEC，<= 0 表示不注入。 */
  bashDefaultTimeoutSec?: number;
}

/** bash 工具的缺省超时（秒）。pi 的 bash 工具没有缺省超时：一条落入交互 REPL 或等待 stdin 的命令会占满整个会话超时并消耗一次重试。 */
export const DEFAULT_BASH_TIMEOUT_SEC = 900;

export interface GuardBlockInfo {
  agent: AgentName;
  toolName: string;
  toolCallId?: string;
  input: Record<string, unknown>;
  reason: string;
  terminate: boolean;
}

/* ------------------------------------------------------------------------------------ */
/* 规则 4：危险命令（移植自 reference/cve-factory/orchestrator/tool_controller.py，MIT） */
/* ------------------------------------------------------------------------------------ */

const RM_RF_FLAGS = String.raw`(-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*r[a-zA-Z]*)`;

export const DANGEROUS_COMMAND_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  // 影响全部容器的 docker 命令（`$(docker ps …)` 必须与 docker rm/stop/kill 同在一段命令里：
  // `docker stop <单个容器名>; …; echo "$(docker ps -q | wc -l)"` 是只停一个容器再统计，不是批量操作）
  [/\bdocker\s+rm\s+[^;&|\n]*\$\(\s*docker\s+(container\s+)?(ps|ls)/i, "批量删除容器 docker rm $(docker ps ...)"],
  [/\bdocker\s+stop\s+[^;&|\n]*\$\(\s*docker\s+(container\s+)?(ps|ls)/i, "批量停止容器 docker stop $(docker ps ...)"],
  [/\bdocker\s+kill\s+[^;&|\n]*\$\(\s*docker\s+(container\s+)?(ps|ls)/i, "批量杀死容器 docker kill $(docker ps ...)"],

  // 危险系统命令（只匹配真正危险的模式：rm -rf /app/xxx 是允许的，只有 rm -rf / 或 /* 被拦截）
  [new RegExp(String.raw`\brm\s+${RM_RF_FLAGS}\s+/\s*$`, "i"), "删除根文件系统 rm -rf /"],
  [new RegExp(String.raw`\brm\s+${RM_RF_FLAGS}\s+/\s*[;&|]`, "i"), "删除根文件系统 rm -rf /"],
  [new RegExp(String.raw`\brm\s+${RM_RF_FLAGS}\s+/\*`, "i"), "删除全部文件 rm -rf /*"],
  [/\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+~(\s|$)/i, "删除 home 目录 rm -rf ~"],
  [/\bmkfs\./i, "格式化文件系统 mkfs.*"],
  [/\bdd\s+if=.*of=\/dev\//i, "写入块设备 dd of=/dev/..."],
  [/>\s*\/dev\/sd/i, "覆写磁盘 > /dev/sd*"],

  // Fork 炸弹与资源耗尽
  [/:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:/, "Fork 炸弹 :(){ :|:& };:"],
  [/\bwhile\s+true\b.*\bdone\b/i, "无限循环 while true ... done（容器内的重启循环请写入 entrypoint 脚本，不要直接在命令行运行）"],
];

/** 只在命令位置判断的危险命令：避免 echo "docker system prune" 之类的误报。 */
const DOCKER_PRUNE = /^docker(-compose)?$/;
const PRUNE_TARGETS = new Set(["system", "container", "image", "volume", "network"]);
const HOST_POWER_COMMANDS = new Set(["shutdown", "reboot", "halt", "poweroff", "init"]);

function commandPositionReason(seg: BashSegment): string | null {
  const next = seg.words[seg.commandIndex + 1];
  const after = seg.words[seg.commandIndex + 2];
  if (DOCKER_PRUNE.test(seg.command) && next && PRUNE_TARGETS.has(next) && after === "prune") {
    return `docker ${next} prune 会影响全部容器/镜像/卷/网络`;
  }
  if (HOST_POWER_COMMANDS.has(seg.command)) {
    if (seg.command === "init") {
      const level = next;
      if (level !== "0" && level !== "6") return null;
    }
    return `关机/重启宿主 ${seg.words[seg.commandIndex] ?? seg.command}`;
  }
  return null;
}

/** 判断一条 bash 命令是否命中危险模式；返回原因或 null。 */
export function dangerousCommandReason(command: string): string | null {
  for (const [pattern, reason] of DANGEROUS_COMMAND_PATTERNS) {
    if (pattern.test(command)) return reason;
  }
  // 逐段再查一次：覆盖 "echo a && sudo rm -rf /"、"( rm -rf / )" 等前缀包装
  const segments = splitBashSegments(command);
  for (const seg of segments) {
    const positional = commandPositionReason(seg);
    if (positional) return positional;
    const probe = `${seg.text} ;`;
    for (const [pattern, reason] of DANGEROUS_COMMAND_PATTERNS) {
      if (pattern.test(seg.text) || pattern.test(probe)) return reason;
    }
  }
  return null;
}

/* ------------------------------------------------------------------------------------ */
/* 规则 6：禁止宿主包管理器                                                                */
/* ------------------------------------------------------------------------------------ */

/** 宿主上禁止直接执行的包管理命令：command → 需拦截的子命令集合（空集合表示任何子命令都拦截）。 */
const HOST_PACKAGE_MANAGERS: Readonly<Record<string, ReadonlySet<string>>> = {
  pip: new Set(["install"]),
  pip3: new Set(["install"]),
  npm: new Set(["install", "i", "add", "ci"]),
  pnpm: new Set(["install", "i", "add"]),
  yarn: new Set(["install", "add"]),
  apt: new Set(),
  "apt-get": new Set(),
};

const PYTHON_INTERPRETERS = new Set([
  "python",
  "python3",
  "python3.9",
  "python3.10",
  "python3.11",
  "python3.12",
  "python3.13",
]);

function packageManagerHit(segment: BashSegment): string | null {
  const { words, commandIndex } = segment;
  if (commandIndex >= words.length) return null;
  let name = segment.command;
  let subIndex = commandIndex + 1;
  // python -m pip install ...
  if (PYTHON_INTERPRETERS.has(name) && words[subIndex] === "-m" && words[subIndex + 1] === "pip") {
    name = "pip";
    subIndex += 2;
  }
  const subcommands = HOST_PACKAGE_MANAGERS[name];
  if (!subcommands) return null;
  if (subcommands.size === 0) return name;
  const sub = words[subIndex];
  return sub !== undefined && subcommands.has(sub) ? `${name} ${sub}` : null;
}

function hostPackageManagerReason(command: string): string | null {
  const scan = (text: string, depth: number): string | null => {
    if (depth > 5) return null;
    for (const seg of splitBashSegments(text)) {
      if (seg.command === "docker" || seg.command === "docker-compose") continue; // 容器内执行，允许
      const hit = packageManagerHit(seg);
      if (hit) return hit;
      const inner = inlineScriptOf(seg);
      if (inner !== null) {
        const nested = scan(inner, depth + 1);
        if (nested) return nested;
      }
    }
    return null;
  };
  return scan(stripHeredocBodies(command), 0);
}

/* ------------------------------------------------------------------------------------ */
/* 规则 5：Docker 作用域                                                                   */
/* ------------------------------------------------------------------------------------ */

function optionValue(words: readonly string[], flags: readonly string[]): string | null {
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (flags.includes(w)) return words[i + 1] ?? null;
    for (const f of flags) {
      if (w.startsWith(`${f}=`)) return w.slice(f.length + 1);
    }
  }
  return null;
}

function composeProjectName(seg: BashSegment, vars: ShellVars = new Map()): string | null {
  const rest = seg.words.slice(seg.commandIndex);
  for (const w of seg.words) {
    const m = /^COMPOSE_PROJECT_NAME=(.+)$/i.exec(w);
    if (m) return resolveVar(m[1], vars);
  }
  const p = optionValue(rest, ["-p", "--project-name"]);
  if (p !== null) return resolveVar(p, vars);
  // 没写 -p：同一条命令里更早的 `COMPOSE_PROJECT_NAME=x;` 赋值也算指定了项目名
  const fromEnv = vars.get("COMPOSE_PROJECT_NAME");
  return fromEnv ? fromEnv : null;
}

/** 去掉 shell 引号：`-p "cf-x"` 的项目名是 cf-x。 */
function stripQuotes(v: string): string {
  const m = /^(["'])(.*)\1$/.exec(v.trim());
  return m ? m[2] : v.trim();
}

/** shell 变量表：同一条命令里更早出现的 `NAME=value` / `export NAME=value` 赋值。 */
type ShellVars = Map<string, string>;

const ASSIGN_RE = /^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/;

/** 登记一个片段里的变量赋值（`P=x`、`export P=x`、`P="x" docker …` 的前缀赋值）。 */
function recordAssignments(seg: BashSegment, vars: ShellVars): void {
  const words = seg.words;
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (w === "export" || w === "declare" || w === "local") continue;
    const m = ASSIGN_RE.exec(w);
    if (m) vars.set(m[1], stripQuotes(m[2]));
  }
}

/** 把 `"$P"` / `${P}` / `$P` 换成变量表里的值；查不到返回 null（无法校验，仍然拦截）。 */
function resolveVar(token: string, vars: ShellVars): string | null {
  const t = stripQuotes(token);
  const m = /^\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?$/.exec(t);
  if (!m) return t;
  return vars.get(m[1]) ?? null;
}

function dockerScopeReason(seg: BashSegment, taskId: string, composeProject?: string, vars: ShellVars = new Map()): string | null {
  const rest = seg.words.slice(seg.commandIndex);
  const isCompose = seg.command === "docker-compose" || (seg.command === "docker" && rest[1] === "compose");
  if (isCompose) {
    const project = composeProjectName(seg, vars);
    if (composeProject) {
      // 严格模式：与编排器 / 门禁 / 清理所用的项目名完全相等（真实试跑中 Builder 写成少了前缀的 cf-94-…，宽松校验没有拦）
      if (project === composeProject) return null;
      return (
        `docker compose 的项目名必须与编排器给出的完全一致：\`-p ${composeProject}\`（或 COMPOSE_PROJECT_NAME=${composeProject}），` +
        `当前${project ? `项目名为 "${project}"` : "未指定 -p"}。门禁与清理只作用于该项目，换成别的名字会另起一套容器并争抢宿主端口。`
      );
    }
    if (project && project.toLowerCase().includes(taskId.toLowerCase())) return null;
    return (
      `docker compose 必须带项目名：\`-p ${taskId}\`（或 COMPOSE_PROJECT_NAME=${taskId}），` +
      `当前${project ? `项目名为 "${project}"` : "未指定 -p"}。所有 compose 操作都只允许作用于本题的容器。`
    );
  }
  if (seg.command !== "docker") return null;
  const sub = rest[1];
  const sub2 = rest[2];
  const isRun = sub === "run" || (sub === "container" && (sub2 === "run" || sub2 === "create"));
  if (!isRun) return null;
  const name = optionValue(rest, ["--name"]);
  const expected = `${taskId.toLowerCase()}-`;
  if (name && name.toLowerCase().startsWith(expected)) return null;
  return (
    `docker run 必须带容器名：\`--name ${taskId}-<用途>\`，` +
    `当前${name ? `容器名为 "${name}"` : "未指定 --name"}。容器名必须以 "${taskId}-" 开头，以便只操作本题的容器。`
  );
}

/* ------------------------------------------------------------------------------------ */
/* 路径工具（实现在 paths.ts，这里再导出以便测试与外部使用）                                  */
/* ------------------------------------------------------------------------------------ */

export { isInside, resolveInTask, type ResolvedPath };

const FACTORY_AGENTS_RULE = ".factory/agents/**";

/** Builder 盲建：不可见路径（文件工具用）。 */
export const BUILDER_BLIND_PATH_RULES: readonly string[] = [
  "solution/**",
  "tests/**",
  ".factory/research/for_exploit.md",
  ".factory/research/for_grader.md",
  ".factory/design/design.json",
];

function builderBlindPathReason(rel: string): string | null {
  for (const rule of BUILDER_BLIND_PATH_RULES) {
    if (pathRuleMatches(rel, rule)) {
      const hint =
        rule === ".factory/design/design.json"
          ? "；请改读编排器提供的脱敏副本 .factory/design/design.sanitized.json"
          : "";
      return `盲建规则：builder 不得访问 ${rule}（避免照答案搭环境）${hint}。请只依据 public.md、for_builder.md、docker_requirements.md、design.sanitized.json 与 task-deps/ 构建。`;
    }
  }
  return null;
}

/**
 * bash 侧的路径规则（规则 1 / 2 / 3）。路径解析见 bash_paths.ts。
 *
 * 规则 1（全部）：任何位置出现解析后位于 <task-dir>/.factory/agents/ 的路径（相对、绝对或 ../ 回绕）→ block
 * 规则 2（builder）：解析后位于 solution/**、tests/**、for_exploit.md、for_grader.md、design.json 原件 → block
 * 规则 3（全部）：task-dir 之外的绝对路径（/x、C:/x、~、$HOME）或 ../ 逃逸 → block，
 *                除非命令属于 docker / git / node / npm 等，或位置在放行名单内（/tmp、临时目录、/dev/null、/proc、node、runner 自身）
 */
function bashPathReason(agent: AgentName, taskDir: string, command: string, options: GuardOptions): GuardDecision {
  const root = path.resolve(taskDir);
  const candidates = extractPathCandidates(command, root);

  // 规则 1：会话目录
  for (const c of candidates) {
    if (c.rel !== null && pathRuleMatches(c.rel, FACTORY_AGENTS_RULE)) {
      return {
        block: true,
        reason:
          `禁止访问会话目录 .factory/agents/（其它会话的 transcript、结果文件与 worker 配置由 worker 维护，agent 不可读写）：bash 命令引用了 "${c.raw}"。`,
      };
    }
  }

  // 规则 2：builder 盲建
  if (agent === "builder") {
    for (const c of candidates) {
      if (c.rel === null) continue;
      const blind = builderBlindPathReason(c.rel);
      if (blind) {
        return {
          block: true,
          reason: `bash 命令引用了 "${c.raw}"。${blind}`,
        };
      }
    }
  }

  // 规则 3：task-dir 之外的绝对路径
  const extra = options.allowedOutsidePaths ?? [];
  for (const c of candidates) {
    if (c.source === "inline" || !c.outside || !c.absoluteForm || c.exemptCommand) continue;
    if (isAllowedOutside(c, extra)) continue;
    const shown = c.rel === null ? c.abs : relativePosix(root, c.abs);
    return {
      block: true,
      reason:
        `路径越界：bash 命令 ${c.command} 的参数 "${c.raw}"（解析为 ${shown}）位于单题工作目录之外。` +
        "只允许访问 task-dir 内的路径；例外：/tmp 与系统临时目录、/dev/null 等设备、/proc 与 /sys、node 可执行文件、runner 自身路径；" +
        "docker / git / node / npm 等命令不受此限制。",
    };
  }
  return { block: false };
}

/* ------------------------------------------------------------------------------------ */
/* 主入口                                                                                  */
/* ------------------------------------------------------------------------------------ */

const FILE_TOOLS = new Set(["read", "write", "edit", "grep", "find", "ls"]);
const JUDGER_TOOLS = new Set(AGENT_TOOLS.judger);

export function defaultTaskId(taskDir: string): string {
  return path.basename(path.resolve(taskDir));
}

/**
 * 纯函数：审查一次工具调用。不访问网络或文件系统。
 *
 * @param agent    会话 agent 名
 * @param taskDir  单题工作目录（绝对或相对均可）
 * @param toolName 工具名（read / write / edit / bash / grep / find / ls / web_search / ...）
 * @param input    工具参数
 */
export function checkToolCall(
  agent: AgentName,
  taskDir: string,
  toolName: string,
  input: Record<string, unknown>,
  options: GuardOptions = {},
): GuardDecision {
  const taskId = options.taskId ?? defaultTaskId(taskDir);

  // 规则 0 / 3：工具白名单
  if (agent === "judger") {
    if (!JUDGER_TOOLS.has(toolName)) {
      return { block: true, reason: `judger 为只读评审，仅允许 ${[...JUDGER_TOOLS].join(" / ")}，不允许 ${toolName}。` };
    }
  } else if (!AGENT_TOOLS[agent].includes(toolName)) {
    return { block: true, reason: `${agent} 不允许使用工具 ${toolName}（可用：${AGENT_TOOLS[agent].join(", ")}）。` };
  }

  if (toolName === "bash") {
    const command = typeof input.command === "string" ? input.command : "";
    if (!command.trim()) return { block: true, reason: "bash 命令为空。" };

    // 缺省超时：模型没有给出 timeout 时就地补一个（pi 的 tool_call 事件允许原地修改 input）。长构建请模型显式给更大的 timeout。
    const defaultTimeout = options.bashDefaultTimeoutSec ?? DEFAULT_BASH_TIMEOUT_SEC;
    if (defaultTimeout > 0 && !(typeof input.timeout === "number" && Number.isFinite(input.timeout) && input.timeout > 0)) {
      input.timeout = defaultTimeout;
    }

    // 规则 4：危险命令 → block + terminate
    const dangerous = dangerousCommandReason(command);
    if (dangerous) return { block: true, reason: `危险命令已拦截：${dangerous}。会话将被终止。`, terminate: true };

    // 规则 6：宿主包管理器
    const pkg = hostPackageManagerReason(command);
    if (pkg) {
      return {
        block: true,
        reason: `禁止在宿主直接执行 "${pkg}"：依赖安装必须发生在 Dockerfile（RUN ...）或容器内（docker run / docker compose exec ...）。`,
      };
    }

    // 规则 5：Docker 作用域
    const noHeredoc = stripHeredocBodies(command);
    const vars: ShellVars = new Map(); // 同一条命令里更早的 NAME=value 赋值，供 `-p "$P"` 解析
    for (const seg of splitBashSegments(noHeredoc)) {
      recordAssignments(seg, vars); // 独立的 P=x 片段或 docker 命令前的前缀赋值 P=x docker …
      if (seg.command !== "docker" && seg.command !== "docker-compose") continue;
      if (!AGENTS_WITH_DOCKER.includes(agent)) {
        return { block: true, reason: `${agent} 没有 Docker 权限（仅 ${AGENTS_WITH_DOCKER.join(" / ")} 可用 docker）。` };
      }
      const scope = dockerScopeReason(seg, taskId, options.composeProject, vars);
      if (scope) return { block: true, reason: `Docker 作用域违规：${scope}` };
    }

    // 规则 1 / 2 / 3（bash 侧）：解析命令中的路径参数、重定向目标、tee 目标与内嵌代码（尽力而为的启发式）
    return bashPathReason(agent, path.resolve(taskDir), command, options);
  }

  if (FILE_TOOLS.has(toolName)) {
    const target = typeof input.path === "string" ? input.path : "";
    if (!target) {
      if (toolName === "read" || toolName === "write" || toolName === "edit") {
        return { block: true, reason: `${toolName} 缺少 path 参数。` };
      }
      // grep/find/ls 缺省路径为 cwd（= taskDir）
      if (agent === "judger" && toolName === "grep") {
        return {
          block: true,
          reason: `judger 的 grep 必须指定 path，且只能是可见文件之一：${JUDGER_VISIBLE_FILES.join(", ")}。`,
        };
      }
      return { block: false };
    }
    const { rel } = resolveInTask(taskDir, target);

    // 规则 1：工作目录边界
    if (rel === null) {
      return { block: true, reason: `路径越界：${target} 位于单题工作目录 ${path.resolve(taskDir)} 之外，禁止访问。` };
    }
    if (pathRuleMatches(rel, FACTORY_AGENTS_RULE)) {
      return { block: true, reason: `禁止访问 ${rel}：.factory/agents/ 保存的是各会话的 transcript 与结果文件，由 worker 维护。` };
    }

    // 规则 3：judger 可见范围
    if (agent === "judger") {
      if ((toolName === "read" || toolName === "grep") && !JUDGER_VISIBLE_FILES.some((f) => pathRuleMatches(rel, f))) {
        return {
          block: true,
          reason: `judger 为无记忆冷读，只能读取 ${JUDGER_VISIBLE_FILES.join(", ")}；${rel} 不在可见范围内。`,
        };
      }
      return { block: false };
    }

    // 规则 2：builder 盲建
    if (agent === "builder") {
      const blind = builderBlindPathReason(rel);
      if (blind) return { block: true, reason: blind };
    }
    return { block: false };
  }

  // web_search / fetch_content 等非文件、非 bash 工具：白名单已放行
  return { block: false };
}

/** 构造 pi inline extension 工厂：把 checkToolCall 挂到 tool_call 事件。 */
export function factoryGuardExtension(
  agent: AgentName,
  taskDir: string,
  options: GuardOptions = {},
): ExtensionFactory {
  const guard: ExtensionFactory = (pi: ExtensionAPI) => {
    pi.on("tool_call", (event: ToolCallEvent): ToolCallEventResult => {
      const input = (event.input ?? {}) as Record<string, unknown>;
      const decision = checkToolCall(agent, taskDir, event.toolName, input, options);
      if (!decision.block) return {};
      options.onBlock?.({
        agent,
        toolName: event.toolName,
        toolCallId: event.toolCallId,
        input,
        reason: decision.reason ?? "blocked by factory_guard",
        terminate: decision.terminate === true,
      });
      const result: ToolCallEventResult = { block: true, reason: decision.reason };
      if (decision.terminate) result.terminate = true;
      return result;
    });
  };
  return guard;
}
