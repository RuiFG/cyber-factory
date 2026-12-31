/**
 * bash 命令中的路径候选提取 —— factory_guard 规则 1 / 2 / 3 在 bash 侧的实现基础。
 *
 * 这是尽力而为的启发式：把命令切成片段（bash_parse.ts），逐个词判断是否像路径，解析成绝对路径后
 * 交给 factory_guard 比对。覆盖：普通参数、重定向目标（>、>>、<）、tee 的目标、cd/pushd 的目录、
 * docker -v 之类 `宿主路径:容器路径` 的冒号前部分、`bash -c` / `eval` / `python -c` 等内嵌代码，
 * 以及 `&&`、`|`、`;`、`$(...)` 拼接出来的所有片段。
 *
 * 刻意不做的事（避免高误报）：
 * - 含 `$VAR` 的词一律跳过（只识别 `$PWD`、`${PWD}`、`$HOME`、`${HOME}` 与 `$(pwd)` 占位符）；
 * - 形似正则 / 表达式的词（含 ^ | ; < > " ' ` $ 等）不当作路径；
 * - heredoc 正文不检查（由 stripHeredocBodies 剔除）。
 *
 * 内嵌代码（python -c 等）里的路径片段只套用规则 1 / 2（避免把 URL 路径 "/api/me" 当成绝对路径），
 * 但 open('/x')、readFileSync('/x')、require('/x') 这类明确的"打开文件"调用也套用规则 3。
 */

import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { inlineCodeOf, splitBashSegments, stripHeredocBodies, type BashSegment } from "./bash_parse.ts";
import { isInside, relativePosix } from "./paths.ts";

export type CandidateSource = "arg" | "redirect" | "tee" | "cd" | "inline" | "inline-open";

/** 解释器代码里"打开文件"的调用：其第一个字符串参数按路径处理（规则 3 同样适用）。 */
const FILE_OPEN_CALLS: readonly RegExp[] = [
  /\bopen\(\s*["']([^"']+)["']/g,
  /\b(?:readFileSync|readFile|createReadStream)\(\s*["']([^"']+)["']/g,
  /\brequire\(\s*["']([^"']+)["']/g,
  /\bPath\(\s*["']([^"']+)["']/g,
];

export interface PathCandidate {
  /** 原始词（引号已去除，未做变量替换）。 */
  raw: string;
  /** 去掉 `key=` / `--opt=` 前缀并替换 $PWD / $HOME 之后的词，用于按写法放行（/dev/null、/proc 等）。 */
  token: string;
  /** 词法解析后的绝对路径。 */
  abs: string;
  /** 相对 task-dir 的 posix 路径；位于其外时为 null。 */
  rel: string | null;
  outside: boolean;
  /** 写法是绝对路径（/x、C:/x、~、$HOME）或以 ../ 开头——规则 3 只管这类。 */
  absoluteForm: boolean;
  source: CandidateSource;
  /** 所在片段的命令名。 */
  command: string;
  /** 片段（或其外层 docker 命令）属于规则 3 豁免的命令。 */
  exemptCommand: boolean;
}

export interface ExtractOptions {
  homeDir?: string;
}

/** 这些命令的参数只是文本，不当路径检查（重定向目标仍会检查）。 */
export const TEXT_ONLY_COMMANDS: ReadonlySet<string> = new Set([
  "echo",
  "printf",
  ":",
  "true",
  "false",
  "export",
  "unset",
  "local",
  "declare",
  "typeset",
  "alias",
]);

/** 本身就需要访问系统路径的命令：规则 3（task-dir 之外的绝对路径）对它们不生效。 */
export const OUTSIDE_PATH_EXEMPT_COMMANDS: ReadonlySet<string> = new Set([
  "docker",
  "docker-compose",
  "git",
  "node",
  "npm",
  "npx",
  "yarn",
  "pnpm",
  "bun",
  "deno",
  "corepack",
  "which",
  "whereis",
  "where",
  "command",
  "type",
]);

/**
 * 只做列目录 / 看占用的命令：参数是目录名或挂载点，命令本身不读写文件内容，规则 3（task-dir 之外的绝对路径）
 * 对它们的参数不生效（重定向目标仍检查）。真实试跑中 Builder 执行 `df /`、`du -sh /var/lib/docker` 被误拦。
 */
export const LISTING_COMMANDS: ReadonlySet<string> = new Set([
  "df",
  "du",
  "ls",
  "ll",
  "tree",
  "stat",
  "file",
  "lsblk",
  "findmnt",
]);

/**
 * 带值选项的值是什么：``pattern`` / ``text`` 只是文本（不当作路径）；``file`` 是要读写的文件（按路径规则检查）；
 * ``pattern-file`` 是模式来源文件（grep / sed / awk 的 ``-f``：既按路径检查，又意味着模式已给出、第一个非选项参数是文件）。
 * 注意 ``--exclude-from`` / ``--include-from`` 这类只是"值是文件"，不是模式来源。
 */
export type PatternToolValue = "pattern" | "text" | "file" | "pattern-file";

export interface PatternToolSpec {
  /** 短选项（单字母，可在簇里，值可紧附或分开）→ 值的类型。不在表内的短选项视为无值开关。 */
  short: Readonly<Record<string, PatternToolValue>>;
  /** 长选项名（不含 ``--``，值可紧附 ``=`` 或分开）→ 值的类型。不在表内的长选项视为无值开关（``--x=v`` 的 v 也不当路径）。 */
  long: Readonly<Record<string, PatternToolValue>>;
  /** 出现这些无值长选项时命令没有模式参数（如 ``rg --files``），第一个非选项参数就是路径。 */
  noPattern?: readonly string[];
}

/**
 * 文本处理命令：第一个非选项参数是模式 / 脚本 / 程序文本，不是文件路径（续跑报告 §6 #6：Builder 的
 * `grep -rn '/home/' …`、`'/bower_components/'`、`'/tests/'` 被当成绝对路径拦截）。给出 `-e` / `-f` 等模式或脚本文件选项后，
 * 第一个非选项参数就是文件；模式 / 脚本文件选项的值按各自类型处理；其余非选项参数（文件名位置）照旧检查。
 */
const tool = (short: Record<string, PatternToolValue>, long: Record<string, PatternToolValue>, noPattern?: string[]): PatternToolSpec => ({ short, long, noPattern });

export const PATTERN_TOOLS: ReadonlyMap<string, PatternToolSpec> = new Map<string, PatternToolSpec>([
  [
    "grep",
    tool(
      { e: "pattern", f: "pattern-file", m: "text", A: "text", B: "text", C: "text" },
      {
        regexp: "pattern",
        file: "pattern-file",
        "max-count": "text",
        "after-context": "text",
        "before-context": "text",
        context: "text",
        include: "text",
        exclude: "text",
        "exclude-dir": "text",
        "exclude-from": "file",
        "include-from": "file",
      },
    ),
  ],
  [
    "egrep",
    tool({ e: "pattern", f: "pattern-file", m: "text", A: "text", B: "text", C: "text" }, { regexp: "pattern", file: "pattern-file" }),
  ],
  [
    "fgrep",
    tool({ e: "pattern", f: "pattern-file", m: "text", A: "text", B: "text", C: "text" }, { regexp: "pattern", file: "pattern-file" }),
  ],
  [
    "rg",
    tool(
      { e: "pattern", f: "pattern-file", g: "text", t: "text", T: "text", r: "text", m: "text", A: "text", B: "text", C: "text", j: "text" },
      {
        regexp: "pattern",
        file: "pattern-file",
        glob: "text",
        iglob: "text",
        type: "text",
        "type-not": "text",
        replace: "text",
        "max-count": "text",
        "after-context": "text",
        "before-context": "text",
        context: "text",
        jobs: "text",
      },
      ["files"],
    ),
  ],
  [
    "ag",
    tool(
      { e: "pattern", l: "pattern", p: "file" },
      { regexp: "pattern", "file-search-pattern": "pattern", "path-to-ignore": "file" },
    ),
  ],
  [
    "sed",
    tool(
      { e: "pattern", f: "pattern-file" },
      { expression: "pattern", file: "pattern-file" },
    ),
  ],
  [
    "awk",
    tool({ f: "pattern-file", v: "text" }, { file: "pattern-file", source: "pattern", assign: "text" }),
  ],
  [
    "gawk",
    tool({ f: "pattern-file", v: "text" }, { file: "pattern-file", source: "pattern", assign: "text" }),
  ],
]);

/** 绝对路径写法里不该出现的字符（出现即视为正则 / 表达式而不是路径）。 */
const ABSOLUTE_UNLIKELY = /[\^(){}<>|;"'`$]/;
/** 相对路径写法里不该出现的字符。 */
const RELATIVE_UNLIKELY = /[\^|<>;"'`$]/;

const IS_WINDOWS = process.platform === "win32";
const WINDOWS_DRIVE = /^[A-Za-z]:(?:[\\/]|$)/;
const URL_LIKE = /^[A-Za-z][A-Za-z0-9+.-]*:/;
const REDIRECT = /^(?:\d+)?&?(>{1,2}|<)(.*)$/;

type Form = "absolute" | "escape" | "home" | "relative";

interface Classified {
  token: string;
  abs: string;
  form: Form;
}

/** 去掉 `key=value` / `--opt=value` 的键、`$(pwd)` 占位符，并把 $PWD / $HOME 换成可识别的写法。 */
export function cleanToken(raw: string): string {
  let t = raw;
  const kv = /^(--?[A-Za-z][\w-]*|[A-Za-z_][\w-]*)=(.*)$/.exec(t);
  if (kv) t = kv[2];
  t = t.replace(/^(?:\$\(__SUB__\)|`__SUB__`)/, "");
  t = t.replace(/\$\{?PWD\}?/g, ".");
  t = t.replace(/\$\{?HOME\}?/g, "~");
  return t;
}

/**
 * 判断一个词是否像路径，并解析成绝对路径；不像路径（选项、URL、含未知变量、正则样式）时返回 null。
 */
export function classifyToken(raw: string, baseDir: string, homeDir: string): Classified | null {
  let t = cleanToken(raw);
  if (!t || t === "-") return null;
  if (/^--?[\w-]*$/.test(t)) return null; // 选项
  if (t.includes("$")) return null; // 含未知变量
  if (URL_LIKE.test(t) && !WINDOWS_DRIVE.test(t)) return null; // http://… 、main:/tmp/x
  // Windows + Git Bash 会把 C:/x 写成 /c/x：单个字母的第一级目录按盘符还原（/tmp、/var 这类多字母根不受影响）
  if (IS_WINDOWS) {
    const msys = /^\/([A-Za-z])(?:\/|$)/.exec(t);
    if (msys) t = `${msys[1].toUpperCase()}:${t.slice(2)}`;
  }
  if (t.startsWith("~")) {
    const rest = t.slice(1);
    if (rest && !rest.startsWith("/") && !rest.startsWith("\\")) return null; // ~user 不展开
    // rest 以 / 开头，必须用 join（resolve 会把它当成当前盘符的根路径）
    return { token: t, abs: path.join(homeDir, rest), form: "home" };
  }
  if (t.startsWith("/") || WINDOWS_DRIVE.test(t)) {
    if (ABSOLUTE_UNLIKELY.test(t)) return null;
    return { token: t, abs: path.resolve(t), form: "absolute" };
  }
  if (RELATIVE_UNLIKELY.test(t)) return null;
  if (/^\.\.(\/|\\|$)/.test(t)) return { token: t, abs: path.resolve(baseDir, t), form: "escape" };
  return { token: t, abs: path.resolve(baseDir, t), form: "relative" };
}

/** runner 自身所在的目录（源码目录，或构建产物的 runner/dist 及其上级）。 */
export function runnerOwnRoots(): string[] {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const roots = [here];
  if (path.basename(here).toLowerCase() === "dist") roots.push(path.dirname(here));
  return roots;
}

/** 按"写法"放行的 task-dir 之外位置（与宿主操作系统无关，Git Bash 下也成立）。 */
const OUTSIDE_ALLOWED_PREFIXES: readonly string[] = [
  "/tmp/",
  "/var/tmp/",
  "/dev/shm/",
  "/dev/null",
  "/dev/zero",
  "/dev/urandom",
  "/dev/random",
  "/dev/stdin",
  "/dev/stdout",
  "/dev/stderr",
  "/dev/fd/",
  "/dev/tty",
];

/** 按"解析后位置"放行的 task-dir 之外目录：系统临时目录、node 所在目录、runner 自身路径。 */
export function defaultOutsideRoots(): string[] {
  return [path.resolve(os.tmpdir()), path.dirname(process.execPath), ...runnerOwnRoots()];
}

/**
 * 规则 3 的放行判断：/tmp、/var/tmp、系统临时目录、/dev 下的常见设备、/proc 与 /sys（environ 除外）、
 * node 可执行文件、runner 自身路径，以及调用方额外放行的目录。
 */
export function isAllowedOutside(candidate: Pick<PathCandidate, "token" | "abs">, extraRoots: readonly string[] = []): boolean {
  const norm = candidate.token.replace(/\\/g, "/");
  const lower = norm.toLowerCase();
  if (lower === "/tmp" || lower === "/var/tmp" || lower === "/dev/shm") return true;
  for (const prefix of OUTSIDE_ALLOWED_PREFIXES) {
    if (lower.startsWith(prefix)) return true;
  }
  for (const root of extraRoots) {
    const r = root.replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
    if (r && (lower === r || lower.startsWith(`${r}/`))) return true;
  }
  if (lower === "/proc" || lower.startsWith("/proc/") || lower === "/sys" || lower.startsWith("/sys/")) {
    return !/\/environ$/.test(lower);
  }
  // node 可执行文件（任意安装位置）
  const base = lower.split("/").pop() ?? "";
  if (base === "node" || base === "node.exe") return true;
  const roots = [...defaultOutsideRoots(), ...extraRoots.map((r) => path.resolve(r))];
  return roots.some((root) => isInside(root, candidate.abs));
}

/**
 * 提取一条 bash 命令里的全部路径候选。
 *
 * @param command bash 工具的 command 参数
 * @param taskDir 单题工作目录（bash 工具的 cwd）
 */
export function extractPathCandidates(command: string, taskDir: string, options: ExtractOptions = {}): PathCandidate[] {
  const root = path.resolve(taskDir);
  const home = options.homeDir ?? os.homedir();
  const out: PathCandidate[] = [];
  const seen = new Set<string>();
  let curDir = root;
  const hasUrl = /\bhttps?:\/\//.test(command);

  const push = (c: Classified, raw: string, source: CandidateSource, seg: BashSegment, exempt: boolean): void => {
    const key = `${source}|${c.abs}|${c.token}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({
      raw,
      token: c.token,
      abs: c.abs,
      rel: relativePosix(root, c.abs),
      outside: !isInside(root, c.abs),
      absoluteForm: c.form !== "relative",
      source,
      command: seg.command,
      exemptCommand: exempt,
    });
  };

  /** 解析一个词并登记；返回整词的解析结果（供 cd 更新基准目录）。``listingAbs`` 为真表示这是列出型命令的绝对路径参数（规则 3 放行）。 */
  const emit = (raw: string, source: CandidateSource, seg: BashSegment, exempt: boolean, listingAbs = false): Classified | null => {
    const c = classifyToken(raw, curDir, home);
    if (!c) return null;
    push(c, raw, source, seg, exempt || (listingAbs && c.form === "absolute"));
    // `宿主路径:容器路径` / `tests:ro` 这类写法：冒号前部分若像路径，也作为候选
    const colon = c.token.indexOf(":");
    if (colon > 0 && c.form === "relative") {
      const head = c.token.slice(0, colon);
      if (head.includes("/") || head.includes("\\") || head === "." || head.startsWith(".") || head.startsWith("~")) {
        const hc = classifyToken(head, curDir, home);
        if (hc) push(hc, head, source, seg, exempt);
      }
    }
    return c;
  };

  const visit = (seg: BashSegment, inheritedExempt: boolean, depth: number): void => {
    if (depth > 6) return;
    const cmd = seg.command;
    if (!cmd) return;
    const exempt = inheritedExempt || OUTSIDE_PATH_EXEMPT_COMMANDS.has(cmd);
    const args = seg.words.slice(seg.commandIndex + 1);

    // cd / pushd：目标目录参与检查，并更新后续相对路径的基准目录
    if (cmd === "cd" || cmd === "pushd") {
      const target = args.find((a) => !a.startsWith("-") || a === "-");
      if (target === undefined) {
        if (cmd === "cd") curDir = home; // 裸 cd 回到 home
        return;
      }
      if (target === "-") return; // 上一个目录：未知，保守不追踪
      const c = emit(target, "cd", seg, exempt);
      if (c) curDir = c.abs;
      return;
    }

    // 内嵌代码：shell 脚本按命令行递归；解释器代码只扫描其中的路径片段（规则 1 / 2）
    const inline = inlineCodeOf(seg);
    // 承载内嵌代码的那个词不再作为普通参数检查（它可能是带空格 / 括号的代码）
    const inlineIndex = inline ? seg.words.indexOf(inline.text, seg.commandIndex + 1) : -1;
    const codeWord = inlineIndex >= 0 ? seg.words[inlineIndex] : undefined;
    if (inline) {
      if (inline.lang === "shell") {
        for (const inner of splitBashSegments(inline.text)) visit(inner, exempt, depth + 1);
      } else {
        for (const piece of inline.text.split(/[^\w.\/~\-]+/u)) {
          if (!piece.includes("/") && piece !== "." && !/^\.\.(\/|$)/.test(piece)) continue;
          const c = classifyToken(piece, curDir, home);
          if (c) push(c, piece, "inline", seg, exempt);
        }
        // open('/abs/path') / readFileSync('/abs/path') / require('/abs/path')：明确是文件路径，规则 3 同样适用
        for (const re of FILE_OPEN_CALLS) {
          re.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = re.exec(inline.text)) !== null) {
            const c = classifyToken(m[1], curDir, home);
            if (c) push(c, m[1], "inline-open", seg, exempt);
          }
        }
      }
    }

    // for <var> in <词表>; do … done：词表是循环数据。同一条命令里出现 http:// / https:// 时（真实试跑：
    // B=http://127.0.0.1:7860 && for p in /health_check /api/v1/version …; do curl … $B$p），词表几乎必然是一组 URL 路径，
    // 不是宿主文件路径——规则 3 不检查它们；没有 URL 时词表仍按普通参数检查（for f in /etc/passwd … 仍被拦截）。
    // 规则 1 / 2 对词表始终生效；循环体里的命令各自作为独立片段受检。
    if (cmd === "for") {
      const inIdx = args.indexOf("in");
      const list = inIdx >= 0 ? args.slice(inIdx + 1).filter((w) => w !== "do" && !w.startsWith(";")) : [];
      for (const w of list) {
        const c = classifyToken(w, curDir, home);
        if (c) push(c, w, "arg", seg, hasUrl);
      }
      return;
    }

    // 文本处理命令（grep / rg / sed / awk …）：模式 / 脚本位置的参数不当路径，文件名位置照旧检查
    const tool = PATTERN_TOOLS.get(cmd);
    if (tool) {
      emitPatternToolArgs(args, tool, seg, exempt, codeWord, emit);
      return;
    }

    // 参数与重定向目标
    const textOnly = TEXT_ONLY_COMMANDS.has(cmd);
    const listing = LISTING_COMMANDS.has(cmd);
    const isTee = cmd === "tee" || cmd === "sponge";
    let pendingRedirect = false;
    for (const arg of args) {
      if (arg === codeWord) {
        pendingRedirect = false;
        continue;
      }
      const m = REDIRECT.exec(arg);
      if (m) {
        const rest = m[2];
        if (m[1] === "<" && rest.startsWith("<")) continue; // heredoc / here-string
        if (rest) {
          if (!rest.startsWith("&")) emit(rest, "redirect", seg, exempt); // &1 / &2 是文件描述符复制
        } else {
          pendingRedirect = true;
        }
        continue;
      }
      if (pendingRedirect) {
        pendingRedirect = false;
        if (!arg.startsWith("&")) emit(arg, "redirect", seg, exempt);
        continue;
      }
      if (textOnly) continue;
      if (listing) {
        // df / du / ls …：只列出，不读写文件——绝对路径参数不套用规则 3；规则 1 / 2 与 ../ 逃逸照常检查
        emit(arg, "arg", seg, exempt, true);
        continue;
      }
      if (isTee) {
        if (!arg.startsWith("-")) emit(arg, "tee", seg, exempt);
        continue;
      }
      emit(arg, "arg", seg, exempt);
    }
  };

  for (const seg of splitBashSegments(stripHeredocBodies(command))) visit(seg, false, 0);
  return out;
}

/**
 * 文本处理命令的参数：按 GNU 风格解析选项（短选项簇 ``-rn``、紧附加值 ``-ePAT`` / ``--regexp=PAT``、分开的值 ``-e PAT``、``--`` 结束选项），
 * 第一个非选项参数是模式 / 脚本（不登记为路径候选），除非已经用 ``-e`` / ``-f`` 等给出了模式或脚本文件、或命令本身没有模式参数
 * （``rg --files``）；带值选项的值只有 ``file`` 类型才登记；其余非选项参数（文件名位置）照旧登记；重定向目标照旧检查。
 */
function emitPatternToolArgs(
  args: readonly string[],
  tool: PatternToolSpec,
  seg: BashSegment,
  exempt: boolean,
  codeWord: string | undefined,
  emit: (raw: string, source: CandidateSource, seg: BashSegment, exempt: boolean, listingAbs?: boolean) => Classified | null,
): void {
  let endOpts = false;
  let sawPatternOpt = false;
  let noPattern = false;
  let leadingConsumed = false;
  let pendingRedirect = false;
  const takeValue = (kind: PatternToolValue | undefined, value: string | undefined): void => {
    if (kind === undefined || value === undefined) return;
    if (kind === "file" || kind === "pattern-file") emit(value, "arg", seg, exempt);
    if (kind === "pattern" || kind === "pattern-file") sawPatternOpt = true;
  };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === codeWord) {
      pendingRedirect = false;
      continue;
    }
    const m = REDIRECT.exec(arg);
    if (m) {
      const rest = m[2];
      if (m[1] === "<" && rest.startsWith("<")) continue;
      if (rest) {
        if (!rest.startsWith("&")) emit(rest, "redirect", seg, exempt);
      } else {
        pendingRedirect = true;
      }
      continue;
    }
    if (pendingRedirect) {
      pendingRedirect = false;
      if (!arg.startsWith("&")) emit(arg, "redirect", seg, exempt);
      continue;
    }
    if (endOpts) {
      // -- 之后不再有选项，但第一个非选项参数仍是模式（grep -- -foo file）
      if (!leadingConsumed) {
        leadingConsumed = true;
        if (!sawPatternOpt && !noPattern) continue;
      }
      emit(arg, "arg", seg, exempt);
      continue;
    }
    if (arg === "--") {
      endOpts = true;
      continue;
    }
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      const name = eq >= 0 ? arg.slice(2, eq) : arg.slice(2);
      const kind = tool.long[name];
      if (tool.noPattern?.includes(name)) noPattern = true;
      if (kind === undefined) continue; // 未知长选项：无值开关（--x=v 的 v 也不当路径）
      if (eq >= 0) takeValue(kind, arg.slice(eq + 1));
      else takeValue(kind, args[++i]);
      continue;
    }
    if (arg.length > 1 && arg.startsWith("-")) {
      for (let j = 1; j < arg.length; j++) {
        const kind = tool.short[arg[j]];
        if (kind === undefined) continue; // 簇里的无值开关
        const attached = arg.slice(j + 1);
        if (attached) takeValue(kind, attached);
        else takeValue(kind, args[++i]);
        break;
      }
      continue;
    }
    // 非选项参数
    if (!leadingConsumed) {
      leadingConsumed = true;
      if (!sawPatternOpt && !noPattern) continue; // 模式 / 脚本 / 程序文本，不是路径
    }
    emit(arg, "arg", seg, exempt);
  }
}
