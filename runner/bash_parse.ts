/**
 * 轻量 bash 命令切分器：把一条命令拆成若干「简单命令」片段，供 factory_guard 逐段审查。
 *
 * 只做 guard 需要的最小解析，不追求与 bash 完全等价：
 * - 按 `&&`、`||`、`|`、`;`、`&`、换行、以及裸括号 `(` `)` 切分；
 * - 尊重单引号 / 双引号 / 反斜杠转义，引号内的分隔符不切分；
 * - `$(...)` 与反引号中的子命令会被递归切分并单独输出（外层片段保留占位符）；
 * - heredoc 正文可通过 stripHeredocBodies() 预先剔除（正文只是写入文件的数据，不是要执行的命令）。
 */

export interface BashSegment {
  /** 片段原文（已去除首尾空白，子命令以 $(__SUB__) 占位）。 */
  text: string;
  /** 尊重引号后按空白切出的词（引号已去除）。 */
  words: string[];
  /** 跳过环境变量赋值与 sudo/nohup/then 等前缀后，首个真正命令词的下标；无命令词时等于 words.length。 */
  commandIndex: number;
  /** 首个命令词的 basename（小写，去掉 .exe/.cmd/.bat 后缀）；无命令词时为空串。 */
  command: string;
}

/** 这些词只是包装器或 shell 关键字，跳过后再看真正的命令。 */
const WRAPPER_WORDS = new Set([
  "sudo",
  "doas",
  "nohup",
  "time",
  "command",
  "exec",
  "env",
  "nice",
  "xargs",
  "if",
  "then",
  "do",
  "else",
  "elif",
  "fi",
  "done",
  "esac",
  "!",
]);

const ENV_ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*=/;

/** 去掉路径与 Windows 可执行后缀，得到命令基名。 */
export function commandBasename(word: string): string {
  const base = word.split(/[\\/]/).pop() ?? word;
  return base.replace(/\.(exe|cmd|bat)$/i, "").toLowerCase();
}

/** 按空白切词，尊重单引号 / 双引号 / 反斜杠；返回的词已去掉外层引号。 */
export function wordsOf(text: string): string[] {
  const words: string[] = [];
  let cur = "";
  let has = false;
  let quote: "'" | '"' | null = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === "\\" && quote === '"') {
        const next = text[i + 1];
        if (next !== undefined) {
          cur += next;
          i++;
        }
        continue;
      }
      if (ch === quote) {
        quote = null;
        continue;
      }
      cur += ch;
      continue;
    }
    if (ch === "\\") {
      const next = text[i + 1];
      if (next !== undefined) {
        cur += next;
        i++;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      has = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (has || cur.length > 0) words.push(cur);
      cur = "";
      has = false;
      continue;
    }
    cur += ch;
    has = true;
  }
  if (has || cur.length > 0) words.push(cur);
  return words;
}

function makeSegment(text: string): BashSegment {
  const words = wordsOf(text);
  let idx = 0;
  while (idx < words.length) {
    const w = words[idx];
    if (ENV_ASSIGNMENT.test(w) || WRAPPER_WORDS.has(commandBasename(w))) {
      idx++;
      continue;
    }
    break;
  }
  return {
    text: text.trim(),
    words,
    commandIndex: idx,
    command: idx < words.length ? commandBasename(words[idx]) : "",
  };
}

/** 找到与 openIdx 处 "(" 配对的 ")" 下标；找不到返回 -1。 */
function matchParen(src: string, openIdx: number): number {
  let depth = 0;
  let quote: "'" | '"' | null = null;
  for (let i = openIdx; i < src.length; i++) {
    const ch = src[i];
    if (quote) {
      if (ch === "\\") {
        i++;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === "\\") {
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === "(") depth++;
    else if (ch === ")") {
      depth--;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/**
 * 把命令拆成片段。子命令（`$(...)`、反引号）的片段会排在外层片段之前（深度优先）。
 */
export function splitBashSegments(command: string): BashSegment[] {
  const out: BashSegment[] = [];
  const walk = (src: string): void => {
    let buf = "";
    let quote: "'" | '"' | null = null;
    const flush = (): void => {
      if (buf.trim().length > 0) out.push(makeSegment(buf));
      buf = "";
    };
    for (let i = 0; i < src.length; i++) {
      const ch = src[i];
      if (quote) {
        if (ch === "\\" && quote === '"') {
          buf += ch + (src[i + 1] ?? "");
          i++;
          continue;
        }
        if (ch === quote) quote = null;
        buf += ch;
        continue;
      }
      if (ch === "\\") {
        buf += ch + (src[i + 1] ?? "");
        i++;
        continue;
      }
      if (ch === "'" || ch === '"') {
        quote = ch;
        buf += ch;
        continue;
      }
      if (ch === "$" && src[i + 1] === "(") {
        const end = matchParen(src, i + 1);
        if (end !== -1) {
          walk(src.slice(i + 2, end));
          buf += "$(__SUB__)";
          i = end;
          continue;
        }
      }
      if (ch === "`") {
        const end = src.indexOf("`", i + 1);
        if (end !== -1) {
          walk(src.slice(i + 1, end));
          buf += "`__SUB__`";
          i = end;
          continue;
        }
      }
      // 文件描述符重定向（2>&1、<&0）中的 & 不是分隔符
      if (ch === "&" && /[<>]\s*$/.test(buf)) {
        buf += ch;
        continue;
      }
      if (ch === "\n" || ch === ";" || ch === "&" || ch === "|" || ch === "(" || ch === ")") {
        if ((ch === "&" || ch === "|") && src[i + 1] === ch) i++;
        flush();
        continue;
      }
      buf += ch;
    }
    flush();
  };
  walk(command);
  return out;
}

const HEREDOC_START = /<<(?!<)-?\s*(?:'([^']+)'|"([^"]+)"|\\?([A-Za-z_][A-Za-z0-9_]*))/;

/**
 * 剔除 heredoc 正文（从含 `<<DELIM` 的行之后，到只含 DELIM 的行之前）。
 * 正文只是写入文件的数据，不应参与「宿主包管理器」「docker 作用域」等命令级判断。
 */
export function stripHeredocBodies(command: string): string {
  if (!command.includes("<<")) return command;
  const lines = command.split("\n");
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    out.push(line);
    const m = HEREDOC_START.exec(line);
    if (!m) continue;
    const delim = (m[1] ?? m[2] ?? m[3] ?? "").replace(/^\\/, "");
    i++;
    let skipped = 0;
    while (i < lines.length && lines[i].replace(/^\t+/, "").trim() !== delim) {
      i++;
      skipped++;
    }
    // 结束分隔符所在行不再输出（它不是命令）
    out.push(...new Array<string>(skipped).fill(""));
  }
  return out.join("\n");
}

const SHELL_COMMANDS = new Set(["bash", "sh", "zsh", "dash", "powershell", "pwsh"]);

/** 取出 `-c '<脚本>'` 形式的内嵌 shell 脚本（或 `eval '<脚本>'`）；无则返回 null。 */
export function inlineScriptOf(segment: BashSegment): string | null {
  const { words, commandIndex } = segment;
  if (segment.command === "eval") return words[commandIndex + 1] ?? null;
  if (!SHELL_COMMANDS.has(segment.command)) return null;
  for (let i = commandIndex + 1; i < words.length; i++) {
    if (words[i] === "-c") return words[i + 1] ?? null;
    if (words[i].startsWith("-c") && words[i].length > 2) return words[i].slice(2);
  }
  return null;
}

/** 解释器命令 → 承载内嵌代码的参数。 */
const CODE_FLAGS: Readonly<Record<string, readonly string[]>> = {
  python: ["-c"],
  perl: ["-e"],
  ruby: ["-e"],
  php: ["-r", "-e"],
  node: ["-e", "-p", "--eval", "--print"],
  bun: ["-e", "-p", "--eval", "--print"],
};

export interface InlineCode {
  /** shell：可再按命令行切分；code：解释器代码，只能按路径片段扫描。 */
  lang: "shell" | "code";
  text: string;
}

/** 取出片段中的内嵌代码：`bash -c` / `eval` 为 shell，`python -c` / `perl -e` / `node -e` 等为 code；无则 null。 */
export function inlineCodeOf(segment: BashSegment): InlineCode | null {
  const shell = inlineScriptOf(segment);
  if (shell !== null) return { lang: "shell", text: shell };
  const command = /^python(\d+(\.\d+)?)?$/.test(segment.command) ? "python" : segment.command;
  const flags = CODE_FLAGS[command];
  if (!flags) return null;
  const { words, commandIndex } = segment;
  for (let i = commandIndex + 1; i < words.length; i++) {
    const w = words[i];
    if (flags.includes(w)) return { lang: "code", text: words[i + 1] ?? "" };
    const glued = flags.find((f) => w.startsWith(f) && w.length > f.length);
    if (glued) return { lang: "code", text: w.slice(glued.length) };
  }
  return null;
}
