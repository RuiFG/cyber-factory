/**
 * 路径工具（纯词法，不访问文件系统）：factory_guard 与 bash_paths 共用。
 */

import path from "node:path";

const IS_WINDOWS = process.platform === "win32";

function fold(p: string): string {
  return IS_WINDOWS ? p.toLowerCase() : p;
}

/** resolve 后判断 candidate 是否位于 root 之内（含 root 本身）；Windows 下不区分大小写。 */
export function isInside(root: string, candidate: string): boolean {
  const r = fold(root);
  const c = fold(candidate);
  return c === r || c.startsWith(r.endsWith(path.sep) ? r : r + path.sep);
}

/** 相对 root 的 posix 风格路径；root 自身记为 "."；位于 root 之外时为 null。 */
export function relativePosix(root: string, candidate: string): string | null {
  if (!isInside(root, candidate)) return null;
  const rel = path.relative(root, candidate).split(path.sep).join("/");
  return rel === "" ? "." : rel;
}

export interface ResolvedPath {
  abs: string;
  /** 相对 taskDir 的 posix 风格路径；位于目录之外时为 null。 */
  rel: string | null;
}

/** 把工具参数里的路径解析为绝对路径与相对 taskDir 的路径。 */
export function resolveInTask(taskDir: string, target: string): ResolvedPath {
  const root = path.resolve(taskDir);
  const abs = path.resolve(root, target);
  return { abs, rel: relativePosix(root, abs) };
}

/** 规则形如 "solution/**"（目录及其内容）或 "instruction.md"（精确文件）。 */
export function pathRuleMatches(rel: string, rule: string): boolean {
  const r = fold(rel);
  const n = fold(rule);
  if (n.endsWith("/**")) {
    const base = n.slice(0, -3);
    return r === base || r.startsWith(`${base}/`);
  }
  return r === n;
}
