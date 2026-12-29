/**
 * Agent 名称、工具集与权限常量表（§9.2 / §9.3 / §12）。
 *
 * 本模块不依赖 pi SDK 的运行时导出，便于 guard 与 worker 共用，也便于单元测试快速加载。
 */

export const AGENT_NAMES = [
  "analyzer",
  "designer",
  "generator",
  "builder",
  "validator",
  "hardener",
  "judger",
] as const;

export type AgentName = (typeof AGENT_NAMES)[number];

export function isAgentName(value: unknown): value is AgentName {
  return typeof value === "string" && (AGENT_NAMES as readonly string[]).includes(value);
}

/** 仅 analyzer 注入的自定义 web 工具名（与 runner/tools/*.ts 的注册名一致）。 */
export const WEB_TOOL_NAMES = ["web_search", "fetch_content"] as const;

/** pi 内置工具中，七类会话默认可用的集合（judger 另行收窄）。 */
const CORE_TOOLS = ["read", "write", "edit", "bash", "grep", "find", "ls"] as const;

/** Stage 7 Judger 只读工具集。 */
const JUDGER_TOOLS = ["read", "grep", "find", "ls"] as const;

/**
 * 每个 agent 的工具白名单（传给 createAgentSession 的 `tools`）。
 * 注意：SDK 的 `tools` 是完整白名单，自定义工具也必须列在这里才会被启用。
 */
export const AGENT_TOOLS: Readonly<Record<AgentName, readonly string[]>> = {
  analyzer: [...CORE_TOOLS, ...WEB_TOOL_NAMES],
  designer: [...CORE_TOOLS],
  generator: [...CORE_TOOLS],
  builder: [...CORE_TOOLS],
  validator: [...CORE_TOOLS],
  hardener: [...CORE_TOOLS],
  judger: [...JUDGER_TOOLS],
};

/** 每个 agent 的工具黑名单（传给 `excludeTools`）。非 analyzer 一律排除 web 工具。 */
export const AGENT_EXCLUDE: Readonly<Record<AgentName, readonly string[]>> = {
  analyzer: [],
  designer: [...WEB_TOOL_NAMES],
  generator: [...WEB_TOOL_NAMES],
  builder: [...WEB_TOOL_NAMES],
  validator: [...WEB_TOOL_NAMES],
  hardener: [...WEB_TOOL_NAMES],
  judger: [...WEB_TOOL_NAMES],
};

/** 拥有 Docker 权限的会话（§4 / §9.3「Docker 作用域」行）。 */
export const AGENTS_WITH_DOCKER: readonly AgentName[] = ["builder", "validator", "hardener"];

/** Judger 在 Stage 7 的可见文件（相对单题工作目录）。 */
export const JUDGER_VISIBLE_FILES: readonly string[] = [
  "instruction.md",
  "solution/public_context.json",
  ".factory/research/public.md",
  "task.toml",
];
