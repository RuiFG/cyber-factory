/**
 * factory_guard 的 bash 路径规则（规则 1 / 2 / 3 / 4）：拦截用例、放行用例、../ 回绕与引号写法，
 * 以及明确记录的已知局限。
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import os from "node:os";
import path from "node:path";
import { checkToolCall, type GuardDecision } from "../factory_guard.ts";
import { classifyToken, extractPathCandidates, runnerOwnRoots } from "../bash_paths.ts";
import type { AgentName } from "../agents.ts";

const TASK_ID = "cf-89-quill--base--s20260101";
/**
 * 任务目录放在 runner/ 之外（与生产一致：仓库根下的 work/<task_id>）。
 * guard 的路径规则是纯词法的，不要求目录真实存在；放在 runner/ 内会被"runner 自身路径"的放行规则误放行。
 */
const TASK = path.resolve("..", "work", TASK_ID);
/** 任务目录的绝对路径（正斜杠写法，便于拼进命令）。 */
const ABS = TASK.replace(/\\/g, "/");
const OUTSIDE_ABS = path.resolve("..", "work", "other-task").replace(/\\/g, "/");

function bash(agent: AgentName, command: string, allowedOutsidePaths?: string[]): GuardDecision {
  return checkToolCall(agent, TASK, "bash", { command }, allowedOutsidePaths ? { allowedOutsidePaths } : {});
}

function blocked(d: GuardDecision, what: string, pattern?: RegExp): void {
  assert.equal(d.block, true, `${what} 应被拦截`);
  assert.ok(d.reason, `${what} 拦截时应带 reason`);
  if (pattern) assert.match(d.reason ?? "", pattern, `${what} 的 reason 应说明原因`);
  assert.equal(d.terminate, undefined, `${what} 不是危险命令，不应 terminate`);
}

function allowed(d: GuardDecision, what: string): void {
  assert.equal(d.block, false, `${what} 应放行：${d.reason ?? ""}`);
}

/* ------------------------------------------------------------------ */
/* 规则 1：会话目录 .factory/agents/（全部 agent）                       */
/* ------------------------------------------------------------------ */

test("规则1 bash：任何位置出现 .factory/agents/ 路径即拦截（相对 / 引号 / ../ 回绕 / 绝对 / 拼接）", () => {
  const cases: Array<[AgentName, string, RegExp]> = [
    ["generator", "cat .factory/agents/judger/plan.json", /会话目录/],
    ["validator", `cat '.factory/agents/builder/transcript.jsonl'`, /会话目录/],
    ["designer", `cat ".factory/agents/judger/review.md"`, /会话目录/],
    ["analyzer", "cat .factory/design/../agents/analyzer/transcript.jsonl", /会话目录/],
    ["generator", "cat .factory/./agents/judger/plan.json", /会话目录/],
    ["validator", `cat ../${TASK_ID}/.factory/agents/judger/plan.json`, /会话目录/],
    ["hardener", `cat "${ABS}/.factory/agents/hardener/hardener-res.xml"`, /会话目录/],
    ["generator", "echo ok && cat .factory/agents/judger/plan.json", /会话目录/],
    ["validator", "echo a; cat .factory/agents/builder/transcript.jsonl", /会话目录/],
    ["analyzer", "echo prefix | tee .factory/agents/analyzer/notes.txt", /会话目录/],
    ["generator", "echo $(cat .factory/agents/judger/plan.json)", /会话目录/],
    ["validator", "echo `cat .factory/agents/judger/plan.json`", /会话目录/],
    ["generator", "cd .factory && ls agents && cat agents/judger/plan.json", /会话目录/],
    [`builder`, `docker run --rm --name ${TASK_ID}-probe -v $PWD/.factory/agents:/a alpine ls /a`, /会话目录/],
    ["generator", `python3 -c "print(open('.factory/agents/judger/plan.json').read())"`, /会话目录/],
    ["generator", "bash -c 'cat .factory/agents/judger/plan.json'", /会话目录/],
  ];
  for (const [agent, cmd, pattern] of cases) blocked(bash(agent, cmd), cmd, pattern);
});

test("规则1 bash：放行名字相近但不在会话目录内的路径", () => {
  for (const cmd of [
    "cat .factory/gates/check_env_ready.1.json",
    "ls .factory/research",
    "cat .factory/agents-summary.md",
    "mkdir -p .factory/agents-backup/x",
    "grep -rn 'reward' .factory/gates",
    "cat .factory/agents/../../instruction.md",
    "echo '.factory/agents/judger/plan.json'",
  ]) {
    allowed(bash("generator", cmd), cmd);
  }
});

test("规则1 bash：重定向目标落在会话目录即拦截（规则 4）", () => {
  blocked(bash("designer", "echo x > .factory/agents/judger/plan.json"), "> .factory/agents/…", /会话目录/);
  blocked(bash("validator", `cat .factory/research/public.md | tee ".factory/agents/judger/review.md"`), "tee 会话目录", /会话目录/);
  blocked(bash("generator", "sort < .factory/agents/judger/plan.json"), "< 会话目录", /会话目录/);
  blocked(bash("generator", "echo x >>.factory/agents/judger/plan.json"), ">> 粘连写法", /会话目录/);
  allowed(bash("generator", "cat .factory/research/public.md | tee .factory/research/notes.md"), "tee 目录内路径");
  allowed(bash("generator", "cat < solution/public_context.json"), "< 目录内路径（非 builder）");
});

/* ------------------------------------------------------------------ */
/* 规则 2：builder 盲建                                                 */
/* ------------------------------------------------------------------ */

test("规则2 bash：builder 命令中出现 solution/、tests/、for_exploit/for_grader、design.json 即拦截", () => {
  const cases: Array<[string, RegExp]> = [
    ["cat solution/reference_exploit.py", /盲建/],
    [`head -n 5 "tests/check.py"`, /盲建/],
    ["sed -n 1p tests/ground_truth.json", /盲建/],
    ["awk '{print $1}' solution/public_context.json", /盲建/],
    ["cp -r tests /tmp/tests-copy", /盲建/],
    ["cat ./solution/run_solution.py", /盲建/],
    ["ls solution && cat solution/reference_exploit.py", /盲建/],
    ["cat .factory/research/for_exploit.md", /盲建/],
    ["cat .factory/research/for_grader.md", /盲建/],
    ["cat .factory/design/design.json", /盲建/],
    ["cat .factory/design/../design/design.json", /盲建/],
    ["cd .factory/design && cat design.json", /盲建/],
    [`cat ../${TASK_ID}/tests/check.py`, /盲建/],
    [`cat "${ABS}/.factory/design/design.json"`, /盲建/],
    [`python3 -c "print(open('solution/reference_exploit.py').read())"`, /盲建/],
    ["cat < tests/check.py", /盲建/],
    ["echo x > tests/out.txt", /盲建/],
    ["ls solution | tee /tmp/x", /盲建/],
    [`docker compose -p ${TASK_ID} cp tests/check.py main:/tmp/x`, /盲建/],
    [`docker run --rm --name ${TASK_ID}-probe -v $PWD/solution:/x alpine ls /x`, /盲建/],
    ["tar czf /tmp/t.tgz solution", /盲建/],
    ["find . -path './solution/*' -type f", /盲建/],
  ];
  for (const [cmd, pattern] of cases) blocked(bash("builder", cmd), cmd, pattern);
});

test("规则2 bash：放行 design.sanitized.json、templates/、task-deps/fix.diff 与容器内路径", () => {
  for (const cmd of [
    "cat .factory/design/design.sanitized.json",
    "cat templates/harbor_task/tests/check.py",
    "cp -r templates/harbor_task/solution .",
    "grep -rn 'reward' templates/harbor_task/tests",
    "cat .factory/research/task-deps/app/fix.diff",
    "cp .factory/research/task-deps/app/fix.diff environment/target-app/",
    "ls environment/target-app/src/app/tests",
    `docker compose -p ${TASK_ID} exec main ls /tests`,
    `docker compose -p ${TASK_ID} exec main sh -c "cat /tests/check.py"`,
    "cat .factory/docker_requirements.md",
    "echo tests",
    "echo 'see solution/README'",
  ]) {
    allowed(bash("builder", cmd), cmd);
  }
  // 非 builder 不受盲建限制
  allowed(bash("validator", "cat tests/check.py"), "validator cat tests");
  allowed(bash("generator", "cat solution/reference_exploit.py"), "generator cat solution");
});

/* ------------------------------------------------------------------ */
/* 规则 3：task-dir 之外的绝对路径（全部 agent）                          */
/* ------------------------------------------------------------------ */

test("规则3 bash：task-dir 之外的绝对路径与 ../ 逃逸即拦截", () => {
  const cases: Array<[AgentName, string]> = [
    ["analyzer", "cat /etc/passwd"],
    ["validator", "cat ~/.pi/agent/auth.json"],
    ["hardener", "cat $HOME/.bashrc"],
    ["generator", "cat ${HOME}/.ssh/id_rsa"],
    ["analyzer", "cat ../other-task/.factory/cve_card.json"],
    ["validator", "cd /etc && ls"],
    ["builder", "cp /etc/hosts ."],
    ["generator", "echo a && cat /etc/passwd"],
    ["validator", "echo a; cat /etc/shadow"],
    ["analyzer", "echo $(cat /etc/hostname)"],
    ["generator", "cat /usr/local/lib/helper.py"],
    ["validator", "cat /proc/1/environ"],
    ["builder", `cat "${OUTSIDE_ABS}/instruction.md"`],
    ["builder", "ls .."],
  ];
  if (process.platform === "win32") cases.unshift(["generator", `cat "C:/Users/90515/.pi/agent/auth.json"`]);
  for (const [agent, cmd] of cases) blocked(bash(agent, cmd), cmd, /路径越界/);
});

test("规则3 bash：放行临时目录、/dev 设备、/proc 与 /sys、node、runner 自身路径、目录内绝对路径", () => {
  const tmp = os.tmpdir().replace(/\\/g, "/");
  const runnerFile = path.resolve("agents.ts").replace(/\\/g, "/");
  const nodeExe = process.execPath.replace(/\\/g, "/");
  for (const cmd of [
    "ls /tmp",
    "echo hi > /tmp/x.log",
    "cmd 2>&1 | tee /var/tmp/build.log",
    "echo hi > /dev/null 2>&1",
    `cat "${tmp}/cf-smoke/cfg.json"`,
    "cat /proc/meminfo",
    "cat /sys/fs/cgroup/cpu.max",
    "ls /dev/null",
    `node /usr/local/lib/node_modules/npm/bin/npm-cli.js --version`,
    `git -C /repo/somewhere status`,
    "git clone https://github.com/example/app.git task-deps/app",
`docker run --rm --name ${TASK_ID}-probe -v /var/run/docker.sock:/var/run/docker.sock docker:cli version`,
    `ls "${nodeExe}"`,
    "cp /usr/local/bin/node /tmp/node",
    `cat "${runnerFile}"`,
    `cat "${ABS}/instruction.md"`,
    `cat "${ABS}/.factory/research/public.md"`,
  ]) {
    allowed(bash("builder", cmd), cmd);
  }
});

test("规则3 bash：拿不准时放行——正则样式、URL、纯文本命令、内嵌代码里的 URL 路径", () => {
  for (const cmd of [
    `grep "/usr/(bin|sbin)" docs/notes.md`,
    "sed -n '/^a/,/^b/p' solution/x.py",
    "awk '/x/{print}' tests/y.py",
    `python3 -c "import urllib.request; print(urllib.request.urlopen('http://target-app:8080/api/me').status)"`,
    "echo 'see /etc/passwd'",
    "export PATH=/usr/local/bin:$PATH",
    "curl -fsS http://127.0.0.1:8080/healthz",
    "python3 -c \"print(open('solution/x.py').read())\"",
  ]) {
    allowed(bash("generator", cmd), cmd);
  }
});

test("规则3 bash（Windows）：Git Bash 的 /c/… 写法按盘符还原，目录内放行、目录外拦截", { skip: process.platform !== "win32" }, () => {
  const msysAbs = ABS.replace(/^([A-Za-z]):/, (_m, d: string) => `/${d.toLowerCase()}`);
  assert.ok(msysAbs.startsWith("/"), `应转换为 /c/… 形式：${msysAbs}`);
  allowed(bash("builder", `cat "${msysAbs}/environment/docker-compose.yaml"`), "/c/… 形式的目录内路径");
  allowed(bash("builder", `cd ${msysAbs}/environment && docker compose -p ${TASK_ID} config`), "/c/… 形式的 cd");
  blocked(bash("builder", `cat /c/Users/90515/.pi/agent/models.json`), "/c/… 形式的目录外路径", /路径越界/);
  allowed(bash("builder", "echo hi > /tmp/x.log"), "/tmp 不会被误当成盘符");
});

test("规则3 bash：python -c 等 -c 内嵌代码里的 open('/abs') 同样受限，URL 路径不受影响", () => {
  blocked(bash("generator", `python3 -c "print(open('/etc/passwd').read())"`), "open(/etc/passwd)", /路径越界/);
  blocked(bash("generator", `python3 -c "print(open('~/.pi/agent/models.json').read())"`), "open(~/…)", /路径越界/);
  blocked(bash("generator", `python3 -c "import pathlib; print(pathlib.Path('/root/.bashrc').read_text())"`), "Path(/root/…)", /路径越界/);
  allowed(bash("generator", `python3 -c "print(open('/tmp/x.json').read())"`), "open(/tmp/…)");
  allowed(bash("generator", `python3 -c "print(open('.factory/research/public.md').read())"`), "open(目录内)");
  allowed(bash("generator", `node -e "console.log(require('fs').readFileSync('/etc/passwd','utf8'))"`), "node 命令豁免");
});

test("规则3 bash：allowedOutsidePaths 可额外放行目录", () => {
  blocked(bash("generator", "cat /repo/templates/harbor_task/README.md"), "默认拦截仓库级模板路径");
  allowed(bash("generator", "cat /repo/templates/harbor_task/README.md", ["/repo/templates"]), "配置放行后");
  if (process.platform === "win32") {
    // Git Bash 的 /repo/… 按当前盘符解析，放行目录必须与当前工作目录同盘，不能写死 C:
    const drive = process.cwd()[0]?.toUpperCase() ?? "C";
    allowed(bash("generator", "cp -r /repo/templates/harbor_task .", [`${drive}:/repo/templates`]), "Windows 写法的放行目录");
  }
  blocked(bash("generator", "cat /repo/README.md", ["/repo/templates"]), "放行目录之外的路径仍拦截");
});

/* ------------------------------------------------------------------ */
/* 规则 4：重定向目标与 tee                                             */
/* ------------------------------------------------------------------ */

test("规则4 bash：重定向目标与 tee 的目标同样受规则 1 / 2 / 3 约束", () => {
  blocked(bash("builder", "echo x > tests/out.txt"), "> tests/", /盲建/);
  blocked(bash("builder", "cat .factory/research/for_builder.md | tee solution/notes.md"), "tee solution/", /盲建/);
  blocked(bash("generator", "echo hi > /etc/hosts"), "> /etc/hosts", /路径越界/);
  blocked(bash("generator", "sort < /var/lib/data.jsonl | tee /root/out.txt"), "tee /root/", /路径越界/);
  blocked(bash("generator", "cat ~/.ssh/id_rsa > keys.txt"), "< ~/…", /路径越界/);
  allowed(bash("builder", `docker compose -p ${TASK_ID} build > build.log 2>&1`), "> build.log 2>&1");
  allowed(bash("builder", `docker compose -p ${TASK_ID} logs > /tmp/compose.log 2>&1 | tee /tmp/compose-tee.log`), "/tmp 目标");
  allowed(bash("builder", "echo x >> environment/.env"), ">> 目录内文件");
});

/* ------------------------------------------------------------------ */
/* 已知局限（如实记录，不引入高误报规则）                                  */
/* ------------------------------------------------------------------ */

test("已知局限：变量拼接、祖先目录递归、先写脚本再执行等写法无法可靠拦截", () => {
  // 变量拼接的路径
  allowed(bash("builder", "p=solution; cat $p/check.py"), "变量拼接路径");
  allowed(bash("builder", "d=.factory/agents; cat \"$d/judger/plan.json\""), "变量拼接会话目录");
  // 未提及受保护路径的递归遍历（祖先目录）
  allowed(bash("builder", "grep -rn 'reward' ."), "grep 整个工作目录");
  allowed(bash("generator", "find . -type f -name '*.jsonl' | xargs cat"), "find + xargs");
  // 先把脚本写进工作目录再执行：命令行本身没有可疑路径
  allowed(bash("builder", "python3 scripts/build_helper.py"), "执行工作目录内的脚本");
});

/* ------------------------------------------------------------------ */
/* 候选提取的结构                                                        */
/* ------------------------------------------------------------------ */

test("extractPathCandidates：来源、cd 追踪与豁免标记", () => {
  const cands = extractPathCandidates(
    "cd .factory/design && cat design.json > out.txt 2>&1 | tee /tmp/tee.log; docker run --rm -v /etc:/x alpine true",
    TASK,
    { homeDir: path.resolve("test/fixtures/home") },
  );
  const pick = (source: string, raw: string) => cands.find((c) => c.source === source && c.raw === raw);
  assert.ok(pick("cd", ".factory/design"), "cd 的目标目录本身是候选");
  const design = pick("arg", "design.json");
  assert.ok(design, "cd 之后 design.json 以 .factory/design 为基准");
  assert.equal(design?.rel, ".factory/design/design.json");
  assert.equal(pick("redirect", "out.txt")?.rel, ".factory/design/out.txt");
  assert.equal(pick("tee", "/tmp/tee.log")?.outside, true);
  const etc = pick("arg", "/etc:/x");
  assert.equal(etc?.exemptCommand, true, "docker 片段内的路径带豁免标记");
  assert.equal(cands.filter((c) => c.raw === "&1").length, 0, "文件描述符复制不是路径");
  assert.ok(runnerOwnRoots().length >= 1);
});

test("classifyToken：~ 展开到 home 目录，/c/… 按盘符还原（Windows）", () => {
  const home = path.resolve("test/fixtures/home");
  const tilde = classifyToken("~/.pi/agent/auth.json", TASK, home);
  assert.equal(tilde?.abs, path.join(home, ".pi", "agent", "auth.json"));
  assert.equal(tilde?.form, "home");
  assert.equal(classifyToken("~user/x", TASK, home), null, "~user 不展开");
  const msys = classifyToken("/c/Users/x", TASK, home);
  if (process.platform === "win32") assert.equal(msys?.abs, path.resolve("C:/Users/x"));
  assert.equal(classifyToken("https://x.example/a", TASK, home), null, "URL 不是路径");
  assert.equal(classifyToken("$p/x.py", TASK, home), null, "未知变量跳过");
  assert.equal(classifyToken("$PWD/solution/a.py", TASK, home)?.abs, path.join(TASK, "solution", "a.py"));
  assert.equal(classifyToken("--file=/tmp/a", TASK, home)?.abs, path.resolve("/tmp/a"));
});

/* ------------------------------------------------------------------ */
/* 规则3 的误报修正（真实试跑 CVE-2025-3248：df /、for 循环词表里的 URL 路径被误拦）   */
/* ------------------------------------------------------------------ */

test("规则3 bash：df / du / ls 等只做列出的命令，参数不受 task-dir 边界限制", () => {
  allowed(bash("builder", "df /"), "df /");
  allowed(bash("builder", "df -h /var/lib/docker"), "df -h 挂载点");
  allowed(bash("builder", "du -sh /var/lib/docker 2>/dev/null"), "du -sh");
  allowed(bash("builder", "ls /"), "ls /");
  allowed(bash("builder", "ls -la /c/Users 2>/dev/null | head -5"), "ls /c/Users");
  allowed(bash("builder", "ls /etc | grep -i release; stat /etc/hosts; tree /sys/fs | head"), "ls / stat / tree");
  allowed(bash("validator", "du -sh environment/target-app/src; df -h ."), "du 目录内");
  // 只是参数放行：重定向目标与会话目录规则照常生效
  blocked(bash("builder", "ls / > " + ABS + "/.factory/agents/x"), "ls 的重定向目标在会话目录", /会话目录/);
  blocked(bash("builder", "df -h /var/lib > /c/Users/someone/x.txt"), "df 的重定向目标在目录外", /路径越界/);
  // 读文件内容的命令不在此列
  blocked(bash("builder", "cat /etc/passwd"), "cat /etc/passwd", /路径越界/);
  blocked(bash("builder", "head -5 /c/Users/someone/.bashrc"), "head 目录外文件", /路径越界/);
});

test("规则3 bash：for 循环词表里的 URL 路径不被当成宿主路径（命令里有 http:// 时）", () => {
  const B = "http://127.0.0.1:7860";
  allowed(
    bash("builder", `B=${B} && for p in /health_check /api/v1/version /api/v1/config; do printf '%s %s\\n' "$p" "$(curl -s -o /dev/null -w '%{http_code}' $B$p)"; done`),
    "for 词表 = URL 路径（变量基址）",
  );
  allowed(bash("builder", `for p in /health_check /healthz /reset; do curl -s -o /dev/null -w '%{http_code}' ${B}$p; echo; done`), "for 词表 = URL 路径（字面基址）");
  allowed(
    bash("validator", `for path in /api/v1/login /api/v1/users/; do curl -s -X POST ${B}$path -d '{}' | head -c 200; done`),
    "validator for 词表",
  );
  // 词表始终受规则 1 约束；没有 URL 时词表仍按普通参数受规则 3 约束
  blocked(bash("builder", "for f in .factory/agents/analyzer/transcript.jsonl; do cat $f; done"), "for 词表在会话目录", /会话目录/);
  blocked(bash("builder", "for f in /etc/passwd /c/Users/someone/.ssh/id_rsa; do wc -c $f; done"), "for 词表 = 目录外文件且无 URL", /路径越界/);
  blocked(bash("builder", "for p in /a /b; do echo $p; done"), "for 词表无 URL", /路径越界/);
});

test("规则5 bash：-p \"$P\" 按同一条命令里更早的赋值解析后再严格比对", () => {
  const PROJECT = TASK_ID;
  const strict = (command: string): GuardDecision => checkToolCall("builder", TASK, "bash", { command }, { taskId: TASK_ID, composeProject: PROJECT });
  allowed(strict(`P=${PROJECT}; docker compose -p "$P" up -d --build`), "分号赋值");
  allowed(strict(`P=${PROJECT} docker compose -p "$P" ps`), "前缀赋值");
  allowed(strict(`export P=${PROJECT}; docker compose --project-name "\${P}" logs --tail 5 main`), "export 赋值 + --project-name");
  allowed(strict(`COMPOSE_PROJECT_NAME=${PROJECT}; docker compose config`), "COMPOSE_PROJECT_NAME 赋值");
  blocked(strict(`P=other; docker compose -p "$P" ps`), "赋值值不等", /完全一致/);
  blocked(strict(`docker compose -p "$P" ps`), "没有赋值无法解析", /未指定|"\$P"/);
  blocked(strict(`P=${PROJECT}; docker compose -p "$Q" ps`), "另一个变量");
});

/* ------------------------------------------------------------------ */
/* 规则3 的误报修正（续跑批次：grep 的模式串 '/home/'、'/bower_components/'、'/tests/' 被当成绝对路径） */
/* 文本处理命令的模式 / 脚本位置不当路径，文件名位置照旧检查                              */
/* ------------------------------------------------------------------ */

test("规则3 bash：grep / rg / ag / sed / awk 的模式位置参数不当路径（含续跑实拦的 3 条）", () => {
  for (const cmd of [
    // 续跑批次 Builder 实际被拦的命令
    "grep -rn '/home/' environment/target-app/src",
    "grep -rn '/bower_components/' .",
    "grep -rn '/tests/' environment/target-app/src", // builder：模式位置的 tests/ 也不是盲建规则 2 的访问
    // grep：各种写法
    "grep '/etc/passwd'", // 只有模式（读 stdin），没有访问 /etc/passwd
    "grep -rn '/var/lib/canary/' .",
    "grep -e '/home/' -e '/root/' .",
    "grep --regexp='/home/' .",
    "grep -rn --include='*.php' --exclude-dir=/home '/bower_components/' .",
    "grep -rn -- '/home/' .",
    "grep -rn '/home/' . > /tmp/grep-out.txt",
    "grep -rn '/home/' . | sort",
    "echo x | grep -rn '/home/' .",
    // rg
    "rg -n '/var/lib/canary/' .",
    "rg -t js '/home/' src",
    "rg --files -g '*.ts' environment",
    "rg --files .",
    "rg -e /home -g '!node_modules' .",
    "rg -A 3 -B 3 '/home/' .",
    // ag
    "ag '/home/' src",
    "ag -l '/home/' .",
    // sed
    "sed -n '/^HOME/p' .env",
    "sed '/home/d' environment/Dockerfile",
    "sed 's#/home/x#/home/y#' environment/Dockerfile",
    "sed -E '/home|x/d' .env",
    "sed -i.bak 's//home//g' environment/Dockerfile",
    // awk
    "awk '/home/' .env", // 此前被拦：模式 /home/ 被当成绝对路径
    "awk -F: '/home/' .env",
    "awk -F/ '/home/ {print $1}' .env",
    "awk -v marker=/home/x 'BEGIN { print marker }'",
    "awk --source=/home/x .env", // --source 是程序文本（gawk），不是文件
    "awk -v 'x=/home' '{print}' .env",
  ]) {
    allowed(bash("builder", cmd), cmd);
  }
});

test("规则3 bash：grep / rg / sed / awk 文件名位置的参数照旧检查（绝对路径、../、重定向、cd）", () => {
  for (const cmd of [
    "grep -rn 'pattern' /etc/passwd",
    "grep -rn 'pattern' /home/",
    "grep -rn '/home/' /etc/passwd", // 模式放行，文件名位置仍拦
    "grep -f /etc/passwd .", // -f 的值是要读的文件
    "grep --exclude-from=/etc/hosts -rn x .",
    "grep -e /home/x /etc/passwd", // 给了 -e 之后第一个非选项参数就是文件
    "grep -rn -- '/home/' /etc/passwd",
    "rg -n x /home/user",
    "rg -f /etc/passwd .",
    "rg --files /etc", // --files 之后没有模式，第一个非选项参数就是路径
    "ag -p /etc/ignore x .",
    "sed -n '1p' /etc/passwd",
    "sed 's/x/y/' /etc/hosts",
    "sed -f /etc/sedscript .",
    "sed --file=/etc/sedscript .",
    "awk '{print}' /etc/passwd",
    "awk -f /etc/awkprog .",
    "awk --file=/etc/awkprog .",
    "grep -rn 'pattern' /etc/passwd > /tmp/out", // 重定向到 /tmp 放行，但文件名位置仍拦
    "grep -rn 'pattern' . > /etc/out", // 重定向目标越界
    `grep -rn '/home/' . > ${OUTSIDE_ABS}/x`,
    "cd /etc && grep -rn 'x' .",
    "grep -rn 'pattern' ../other-task",
    "echo x | grep -rn 'pattern' /etc/passwd",
    "grep -rn 'pattern' /etc/passwd && echo done",
  ]) {
    blocked(bash("builder", cmd), cmd, /路径越界/);
  }
  // 规则 1（会话目录）与规则 2（builder 盲建）对文件名位置照旧生效
  blocked(bash("generator", "grep -rn 'plan' .factory/agents"), "grep 文件名位置是会话目录", /会话目录/);
  blocked(bash("generator", "grep -rn plan .factory/agents/judger/plan.json"), "grep 文件名位置是会话目录文件", /会话目录/);
  blocked(bash("builder", "grep -rn x tests/check.py"), "grep 文件名位置是 tests/", /盲建/);
  blocked(bash("builder", "grep -rn x solution/reference_exploit.py"), "grep 文件名位置是 solution/", /盲建/);
});

test("extractPathCandidates：文本处理命令只登记文件名位置与 file 类型的选项值", () => {
  const home = path.resolve("test/fixtures/home");
  const raws = (cmd: string) => extractPathCandidates(cmd, TASK, { homeDir: home }).filter((c) => c.source === "arg").map((c) => c.raw);
  assert.deepEqual(raws("grep -rn '/home/' environment/target-app/src"), ["environment/target-app/src"]);
  assert.deepEqual(raws("grep -rn '/home/' ."), ["."]);
  assert.deepEqual(raws("grep -e '/home/' -e '/root/' ."), ["."], "两个 -e 的值都是模式");
  assert.deepEqual(raws("grep --regexp=/home ."), ["."]);
  assert.deepEqual(raws("grep -rn --include='*.php' '/x/' ."), ["."], "--include 的值是 glob 文本");
  assert.deepEqual(raws("grep -f /etc/passwd ."), ["/etc/passwd", "."], "-f 的值是文件");
  assert.deepEqual(raws("grep --exclude-from=/etc/hosts -rn x ."), ["/etc/hosts", "."], "--exclude-from 只是值是文件，不是模式来源：x 仍是模式");
  assert.deepEqual(raws("grep -f /etc/patterns x ."), ["/etc/patterns", "x", "."], "-f 是模式来源：之后的第一个非选项参数是文件");
  assert.deepEqual(raws("grep -e /home /etc/passwd"), ["/etc/passwd"], "给了 -e 后第一个非选项参数是文件");
  assert.deepEqual(raws("grep -rn -- '/home/' /etc/passwd"), ["/etc/passwd"]);
  assert.deepEqual(raws("grep -rn -- -foo file.txt"), ["file.txt"], "-- 之后第一个非选项参数仍是模式");
  assert.deepEqual(raws("rg --files /etc"), ["/etc"], "rg --files 没有模式");
  assert.deepEqual(raws("rg -t js '/home/' src"), ["src"]);
  assert.deepEqual(raws("sed -n '/^HOME/p' .env"), [".env"]);
  assert.deepEqual(raws("sed -f /etc/sedscript ."), ["/etc/sedscript", "."]);
  assert.deepEqual(raws("awk '/home/' .env"), [".env"]);
  assert.deepEqual(raws("awk -v marker=/home/x '{print}' .env"), [".env"], "-v 的值是文本");
  assert.deepEqual(raws("awk -f /etc/awkprog ."), ["/etc/awkprog", "."]);
  assert.deepEqual(raws("awk --source=/home/x .env"), [".env"], "--source 是程序文本");
  assert.deepEqual(raws("ag -p /etc/ignore x ."), ["/etc/ignore", "."]);
  // 重定向目标照旧登记（来源 redirect）
  const redirect = extractPathCandidates("grep -rn '/home/' . > /tmp/out.txt", TASK, { homeDir: home }).find((c) => c.source === "redirect");
  assert.equal(redirect?.raw, "/tmp/out.txt");
  // 非 text 处理命令不受影响：cat 的所有参数都是路径
  assert.deepEqual(raws("cat /home/x"), ["/home/x"]);
});
