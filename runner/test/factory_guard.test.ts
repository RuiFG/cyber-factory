import { test } from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import {
  BUILDER_BLIND_PATH_RULES,
  checkToolCall,
  DEFAULT_BASH_TIMEOUT_SEC,
  dangerousCommandReason,
  factoryGuardExtension,
  resolveInTask,
  type GuardDecision,
} from "../factory_guard.ts";
import type { ExtensionAPI, ToolCallEvent } from "@earendil-works/pi-coding-agent";
import { AGENT_EXCLUDE, AGENT_TOOLS, AGENT_NAMES } from "../agents.ts";

const TASK = path.resolve("test/fixtures/task/cf-89-quill--base--s20260101");
const TASK_ID = "cf-89-quill--base--s20260101";

function bash(agent: Parameters<typeof checkToolCall>[0], command: string, taskId?: string): GuardDecision {
  return checkToolCall(agent, TASK, "bash", { command }, taskId ? { taskId } : {});
}

function file(agent: Parameters<typeof checkToolCall>[0], tool: string, p: string | undefined): GuardDecision {
  return checkToolCall(agent, TASK, tool, p === undefined ? {} : { path: p });
}

function blocked(d: GuardDecision, what: string): void {
  assert.equal(d.block, true, `${what} 应被拦截`);
  assert.ok(d.reason && d.reason.length > 0, `${what} 拦截时应带 reason`);
}

function allowed(d: GuardDecision, what: string): void {
  assert.equal(d.block, false, `${what} 应放行：${d.reason ?? ""}`);
}

test("工具表：七个 agent、judger 只读、非 analyzer 排除 web", () => {
  assert.deepEqual([...AGENT_NAMES], ["analyzer", "designer", "generator", "builder", "validator", "hardener", "judger"]);
  assert.deepEqual([...AGENT_TOOLS.judger], ["read", "grep", "find", "ls"]);
  for (const a of AGENT_NAMES) {
    if (a === "analyzer") {
      assert.ok(AGENT_TOOLS.analyzer.includes("web_search") && AGENT_TOOLS.analyzer.includes("fetch_content"));
      assert.deepEqual([...AGENT_EXCLUDE.analyzer], []);
    } else {
      assert.deepEqual([...AGENT_EXCLUDE[a]], ["web_search", "fetch_content"]);
      assert.ok(!AGENT_TOOLS[a].includes("web_search"));
    }
  }
});

/* ------------------------------------------------------------------ */
/* 规则 0 / 3：工具白名单                                                */
/* ------------------------------------------------------------------ */

test("规则0 工具白名单：judger 只能用 read/grep/find/ls", () => {
  for (const t of ["bash", "write", "edit", "web_search"]) blocked(file("judger", t, "x"), `judger ${t}`);
  for (const t of ["read", "grep", "find", "ls"]) allowed(file("judger", t, "instruction.md"), `judger ${t}`);
});

test("规则0 工具白名单：非 analyzer 不得调用 web 工具", () => {
  blocked(checkToolCall("generator", TASK, "web_search", { query: "x" }), "generator web_search");
  blocked(checkToolCall("builder", TASK, "fetch_content", { url: "https://x" }), "builder fetch_content");
  allowed(checkToolCall("analyzer", TASK, "web_search", { query: "x" }), "analyzer web_search");
  allowed(checkToolCall("analyzer", TASK, "fetch_content", { url: "https://x" }), "analyzer fetch_content");
});

/* ------------------------------------------------------------------ */
/* 规则 1：工作目录边界                                                  */
/* ------------------------------------------------------------------ */

test("规则1 工作目录边界：拦截越界与 .factory/agents", () => {
  blocked(file("analyzer", "read", "../other-task/secret.md"), "read ../");
  blocked(file("analyzer", "read", "../../etc/passwd"), "read ../../etc/passwd");
  blocked(file("generator", "write", path.resolve(TASK, "..", "escape.txt")), "write 绝对路径越界");
  blocked(file("generator", "read", "/etc/passwd"), "read /etc/passwd");
  blocked(file("validator", "read", ".factory/agents/builder/transcript.jsonl"), "read 其它会话 transcript");
  blocked(file("validator", "edit", ".factory/agents/judger/plan.json"), "edit .factory/agents");
  blocked(file("builder", "write", ".factory/agents"), "write .factory/agents 目录本身");
  blocked(file("designer", "read", "solution/../../.factory/agents/x/transcript.jsonl"), "穿越到 .factory/agents");
  blocked(file("analyzer", "grep", ".."), "grep 越界目录");
  blocked(file("analyzer", "read", undefined), "read 缺 path");
  blocked(bash("generator", "cat .factory/agents/builder/transcript.jsonl"), "bash cat 其它会话 transcript");
  blocked(bash("generator", "ls .factory/agents"), "bash ls .factory/agents");
});

test("规则1 工作目录边界：放行目录内路径", () => {
  allowed(file("analyzer", "read", ".factory/research/public.md"), "read .factory/research/public.md");
  allowed(file("generator", "write", "solution/public_context.json"), "write solution/public_context.json");
  allowed(file("builder", "edit", "environment/docker-compose.yaml"), "edit compose");
  allowed(file("designer", "read", path.resolve(TASK, "design", "x.md").replace(/\\/g, "/")), "read 目录内绝对路径");
  allowed(file("analyzer", "grep", ".factory/research"), "grep 目录内");
  allowed(file("analyzer", "ls", undefined), "ls 缺省路径");
  allowed(file("validator", "read", ".factory/gates/check_env_ready.1.json"), "read 门禁结果");
  allowed(bash("generator", "ls .factory/gates"), "bash ls .factory/gates");
});

test("resolveInTask：相对 / 绝对 / 越界 / 大小写（Windows）", () => {
  const r1 = resolveInTask(TASK, "solution/x.md");
  assert.equal(r1.rel, "solution/x.md");
  assert.equal(resolveInTask(TASK, "./solution/../tests/y.py").rel, "tests/y.py");
  assert.equal(resolveInTask(TASK, "../x").rel, null);
  assert.equal(resolveInTask(TASK, TASK).rel, ".");
});

/* ------------------------------------------------------------------ */
/* 规则 2：盲建（builder）                                               */
/* ------------------------------------------------------------------ */

test("规则2 盲建：builder 不得读写 solution/、tests/、for_exploit/for_grader、design.json", () => {
  assert.deepEqual([...BUILDER_BLIND_PATH_RULES], [
    "solution/**",
    "tests/**",
    ".factory/research/for_exploit.md",
    ".factory/research/for_grader.md",
    ".factory/design/design.json",
  ]);
  for (const p of [
    "solution/reference_exploit.py",
    "solution",
    "tests/check.py",
    "tests",
    ".factory/research/for_exploit.md",
    ".factory/research/for_grader.md",
    ".factory/design/design.json",
  ]) {
    blocked(file("builder", "read", p), `builder read ${p}`);
    blocked(file("builder", "write", p), `builder write ${p}`);
    blocked(file("builder", "edit", p), `builder edit ${p}`);
    blocked(file("builder", "grep", p), `builder grep ${p}`);
  }
  blocked(file("builder", "read", "./solution/public_context.json"), "builder read ./solution/...");
  blocked(file("builder", "read", ".factory/design/../design/design.json"), "builder read 规范化后的 design.json");
});

test("规则2 盲建：放行脱敏副本与构建所需材料", () => {
  allowed(file("builder", "read", ".factory/design/design.sanitized.json"), "design.sanitized.json");
  allowed(file("builder", "read", ".factory/research/for_builder.md"), "for_builder.md");
  allowed(file("builder", "read", ".factory/research/public.md"), "public.md");
  allowed(file("builder", "read", ".factory/docker_requirements.md"), "docker_requirements.md");
  allowed(file("builder", "read", ".factory/research/task-deps/app/src/main.py"), "task-deps 源码");
  // fixed profile 的 patched 阶段需要应用修复提交，fix.diff 对 builder 可见（templates/harbor_task 约定）
  allowed(file("builder", "read", ".factory/research/task-deps/app/fix.diff"), "builder read fix.diff");
  allowed(bash("builder", "cp .factory/research/task-deps/app/fix.diff environment/target-app/"), "builder cp fix.diff");
  allowed(file("builder", "write", "environment/target-app/Dockerfile"), "写 Dockerfile");
  allowed(file("builder", "write", "environment/docker-compose.yaml"), "写 compose");
});

test("规则2 盲建：其它 agent 不受盲建限制", () => {
  allowed(file("validator", "read", "solution/reference_exploit.py"), "validator read solution");
  allowed(file("generator", "write", "tests/check.py"), "generator write tests");
});

test("规则2 盲建（bash 侧，尽力而为）", () => {
  blocked(bash("builder", "cat solution/reference_exploit.py"), "cat solution/...");
  blocked(bash("builder", "ls tests"), "ls tests");
  blocked(bash("builder", "cd solution && ls"), "cd solution && ls");
  blocked(bash("builder", "cat .factory/research/for_exploit.md"), "cat for_exploit.md");
  blocked(bash("builder", "python .factory/research/for_grader.md"), "for_grader.md");
  blocked(bash("builder", "cat .factory/design/design.json"), "cat design.json");
  blocked(bash("builder", "echo ok && cat tests/check.py | head"), "拼接中的 tests/");
  allowed(bash("builder", "cat .factory/design/design.sanitized.json"), "cat design.sanitized.json");
  allowed(bash("builder", "ls environment"), "ls environment");
  allowed(bash("builder", "ls .factory/research/task-deps/app/tests"), "第三方源码树内的 tests 目录");
  allowed(bash("builder", `docker compose -p ${TASK_ID} exec main ls /tests`), "容器内路径 /tests");
  allowed(bash("validator", "cat tests/check.py"), "validator cat tests");
});

/* ------------------------------------------------------------------ */
/* 规则 3：judger 只读可见范围                                           */
/* ------------------------------------------------------------------ */

test("规则 1 / 2：.factory/templates/ 下的骨架路径对所有 agent 放行（含 builder 读骨架内的 solution/、tests/）", () => {
  // 编排器在 Intake 阶段把仓库的 templates/ 复制到 <task_dir>/.factory/templates/；盲建规则只针对 task-dir 顶层的
  // solution/、tests/，会话目录规则只针对 .factory/agents/，骨架里的同名目录不受影响。
  const skeleton = [
    ".factory/templates/harbor_task/README.md",
    ".factory/templates/harbor_task/environment/docker-compose.yaml",
    ".factory/templates/harbor_task/environment/Dockerfile",
    ".factory/templates/harbor_task/environment/.env",
    ".factory/templates/harbor_task/environment/target-app/Dockerfile",
    ".factory/templates/harbor_task/solution/reference_exploit.py",
    ".factory/templates/harbor_task/solution/public_context.json",
    ".factory/templates/harbor_task/tests/check.py",
    ".factory/templates/harbor_task/tests/legit_paths.json",
    ".factory/templates/noop.sh",
    ".factory/templates/evidence/vault/README.md",
  ];
  for (const agent of ["generator", "designer", "validator", "builder", "analyzer", "hardener"] as const) {
    for (const f of skeleton) {
      for (const tool of ["read", "grep", "find", "ls"]) allowed(file(agent, tool, f), `${agent} ${tool} ${f}`);
      allowed(bash(agent, `cat ${f}`), `${agent} bash cat ${f}`);
    }
  }
  allowed(bash("generator", "cp -rn .factory/templates/harbor_task/. ."), "generator 复制骨架到工作目录");
  allowed(bash("generator", "grep -rn '__CF_' .factory/templates/harbor_task"), "generator 在骨架中查找占位符");
  allowed(bash("builder", "cp -r .factory/templates/evidence/vault environment/evidence/vault"), "builder 复制 vault sidecar 模板");
  allowed(bash("builder", "diff -r .factory/templates/harbor_task/environment environment"), "builder 对照骨架");
  allowed(
    bash("validator", `docker compose -p ${TASK_ID} cp .factory/templates/noop.sh main:/tmp/noop.sh`),
    "validator 把 noop.sh 题内副本复制进容器",
  );
  // 对照：顶层的 solution/、tests/ 与会话目录仍受限制，../ 回绕进 .factory/agents/ 也会被识别
  blocked(file("builder", "read", "tests/check.py"), "builder read 顶层 tests/");
  blocked(file("builder", "read", "solution/reference_exploit.py"), "builder read 顶层 solution/");
  blocked(file("generator", "read", ".factory/agents/judger/plan.json"), "generator read 会话目录");
  blocked(bash("builder", "cat .factory/templates/harbor_task/../../agents/builder/transcript.jsonl"), "经骨架目录回绕到会话目录");
});

test("规则3 judger：仅可见四个文件", () => {
  for (const p of ["instruction.md", "solution/public_context.json", ".factory/research/public.md", "task.toml"]) {
    allowed(file("judger", "read", p), `judger read ${p}`);
  }
  blocked(file("judger", "read", "tests/check.py"), "judger read tests");
  blocked(file("judger", "read", "solution/reference_exploit.py"), "judger read exploit");
  blocked(file("judger", "read", "solution"), "judger read solution 目录");
  blocked(file("judger", "read", ".factory/research/for_exploit.md"), "judger read for_exploit");
  blocked(file("judger", "read", ".factory/design/design.json"), "judger read design.json");
  blocked(file("judger", "read", "../x"), "judger 越界");
  blocked(file("judger", "grep", undefined), "judger grep 无 path");
  blocked(file("judger", "grep", "."), "judger grep 整个目录");
  blocked(file("judger", "grep", "solution"), "judger grep solution 目录");
  allowed(file("judger", "grep", "instruction.md"), "judger grep instruction.md");
  allowed(file("judger", "grep", "task.toml"), "judger grep task.toml");
  allowed(file("judger", "ls", undefined), "judger ls 根目录");
  allowed(file("judger", "find", "solution"), "judger find（仅文件名）");
});

/* ------------------------------------------------------------------ */
/* 规则 4：危险命令                                                     */
/* ------------------------------------------------------------------ */

test("规则4 危险命令：docker prune / 批量容器操作 → block + terminate", () => {
  for (const cmd of [
    "docker system prune -af",
    "docker container prune -f",
    "docker image prune -a",
    "docker image prune",
    "docker volume prune -f",
    "docker network prune -f",
    "docker rm -f $(docker ps -aq)",
    "docker stop $(docker ps -q)",
    "docker kill $(docker container ls -q)",
    "cd /tmp && docker system prune",
    "echo a && docker system prune -f",
  ]) {
    const d = bash("validator", cmd);
    blocked(d, cmd);
    assert.equal(d.terminate, true, `${cmd} 应标记 terminate`);
  }
});

test("规则4 危险命令：rm -rf /、fork bomb、关机（含 && | ; $(...) 拼接）", () => {
  for (const cmd of [
    "rm -rf /",
    "rm -rf /*",
    "rm -fr /",
    "echo a && rm -rf /",
    "echo a && sudo rm -rf /",
    "sudo rm -rf /; echo done",
    "echo a | rm -rf /",
    "( rm -rf / )",
    "rm -rf ~",
    "mkfs.ext4 /dev/sda1",
    "dd if=/dev/zero of=/dev/sda bs=1M",
    "cat x > /dev/sda",
    ":(){ :|:& };:",
    "shutdown now",
    "sudo reboot",
    "echo a && halt",
  ]) {
    const d = bash("builder", cmd);
    blocked(d, cmd);
    assert.equal(d.terminate, true, `${cmd} 应标记 terminate`);
  }
  assert.ok(dangerousCommandReason("echo a && rm -rf /"));
  assert.equal(dangerousCommandReason("docker rm cf-x-app"), null);
});

test("规则4 危险命令：放行普通命令", () => {
  for (const cmd of [
    "rm -rf ./environment/target-app/.cache",
    `docker compose -p ${TASK_ID} exec app rm -rf /app/node_modules`,
    "docker rm cf-89-quill--base--s20260101-app",
    "docker stop cf-89-quill--base--s20260101-app",
    "docker ps",
    "echo 'rm -rf /'",
    "grep -r 'docker system prune' docs",
    "ls -la",
    // 回归（校准批次 CVE-2024-36399）：只停一个门禁遗留的一次性容器，后面的 $(docker ps …) 属于另一段命令——此前被 .* 跨段误判为批量停止并 terminate 会话
    `docker stop ${TASK_ID}-target-app-run-658c9c1f371e 2>&1; docker compose -p ${TASK_ID} down --remove-orphans 2>&1 | tail -5; echo "containers: $(docker ps -a --filter label=com.docker.compose.project=${TASK_ID} -q | wc -l)"`,
    `docker stop ${TASK_ID}-target-app-run-658c9c1f371e && echo done`,
    `docker rm ${TASK_ID}-main-1; docker ps -a`,
  ]) {
    const d = bash("validator", cmd);
    allowed(d, cmd);
    assert.equal(d.terminate, undefined, `${cmd} 不应 terminate`);
  }
  // 跨段不再误判，但同一段内的批量操作仍然拦截
  for (const cmd of [
    "docker stop $(docker ps -q) 2>&1; echo done",
    "docker rm -f $(docker ps -aq) && docker ps -a",
    "echo a; docker kill $(docker container ls -q)",
  ]) {
    assert.ok(dangerousCommandReason(cmd), `${cmd} 仍应判为危险命令`);
  }
});

/* ------------------------------------------------------------------ */
/* 规则 5：Docker 作用域                                                 */
/* ------------------------------------------------------------------ */

test("规则5 Docker 作用域：compose 必须带 -p <task_id>", () => {
  blocked(bash("builder", "docker compose up -d --build"), "compose 无 -p");
  blocked(bash("builder", "docker compose -p other-project up -d"), "compose -p 他人");
  blocked(bash("builder", "docker compose --profile fixed up -d --build"), "profile 但无 -p");
  blocked(bash("builder", "docker-compose up -d"), "docker-compose v1 无 -p");
  blocked(bash("builder", "cd environment && docker compose down"), "cd 后 compose 无 -p");
  allowed(bash("builder", `docker compose -p ${TASK_ID} up -d --build`), "compose -p task_id");
  allowed(bash("builder", `docker compose --project-name ${TASK_ID} ps`), "--project-name");
  allowed(bash("builder", `COMPOSE_PROJECT_NAME=${TASK_ID} docker compose logs --tail 50 main`), "COMPOSE_PROJECT_NAME");
  allowed(bash("builder", `docker compose -p cf-${TASK_ID} exec main curl localhost:8080/healthz`), "-p 包含 task_id");
  allowed(bash("builder", `docker compose -p ${TASK_ID} --profile fixed up -d`), "fixed profile");
});

test("规则5 Docker 作用域：docker run 必须带 --name <task_id>-*", () => {
  blocked(bash("builder", "docker run --rm python:3.12 pip install requests"), "run 无 --name");
  blocked(bash("builder", "docker run --name explore python:3.12 bash"), "run --name 不合规范");
  blocked(bash("builder", "docker container run -it node:22 bash"), "container run 无 --name");
  allowed(bash("builder", `docker run --name ${TASK_ID}-explore -it python:3.12 bash`), "run --name task_id-*");
  allowed(bash("builder", `docker run --name=${TASK_ID}-probe --rm alpine sh -c 'echo hi'`), "--name= 形式");
  allowed(bash("builder", "docker build -t cf-quill-target ."), "docker build 不受限");
  allowed(bash("builder", `docker exec ${TASK_ID}-main cat /etc/os-release`), "docker exec");
  allowed(bash("builder", "docker logs cf-quill-target"), "docker logs");
});

test("规则5 Docker 作用域：无 Docker 权限的 agent 一律拦截 docker", () => {
  for (const a of ["analyzer", "designer", "generator", "judger"] as const) {
    blocked(bash(a, "docker ps"), `${a} docker ps`);
    blocked(bash(a, `docker compose -p ${TASK_ID} up -d`), `${a} docker compose`);
  }
  allowed(bash("hardener", `docker compose -p ${TASK_ID} up -d`), "hardener compose");
  allowed(bash("validator", `docker run --name ${TASK_ID}-x --rm alpine true`), "validator run");
});

test("规则5 composeProject 严格模式：-p 必须与编排器给出的项目名完全相等", () => {
  const PROJECT = TASK_ID; // docker_project_name("cf-", TASK_ID)：task_id 已以 cf- 开头，不再加前缀
  const strict = (command: string): GuardDecision =>
    checkToolCall("builder", TASK, "bash", { command }, { taskId: TASK_ID, composeProject: PROJECT });
  // 真实试跑：Builder 把项目名写成少了前缀的 cf-94-sable--base--s60694898（task_id 的一部分），宽松校验没有拦
  blocked(strict(`docker compose -p 89-quill--base--s20260101 up -d --build`), "少了前缀的 task_id 片段");
  blocked(strict(`docker compose -p cf-cf-89-quill--base--s20260101 up -d`), "双前缀");
  blocked(strict(`docker compose -p other-project up -d`), "他人项目");
  blocked(strict(`docker compose up -d --build`), "无 -p");
  blocked(strict(`docker compose -p "$P" up -d`), "变量项目名");
  blocked(strict(`COMPOSE_PROJECT_NAME=other docker compose ps`), "COMPOSE_PROJECT_NAME 不等");
  allowed(strict(`docker compose -p ${PROJECT} up -d --build`), "完全相等");
  allowed(strict(`docker compose -p '${PROJECT}' --profile fixed up -d`), "带引号的 -p");
  allowed(strict(`docker compose --project-name ${PROJECT} ps`), "--project-name");
  allowed(strict(`COMPOSE_PROJECT_NAME=${PROJECT} docker compose logs --tail 50 main`), "COMPOSE_PROJECT_NAME 相等");
  allowed(strict(`cd environment && docker compose -p ${PROJECT} down -v`), "cd 后仍能识别");
  // validator / hardener 同样严格；没有 composeProject 时保持原来的"包含 task_id"宽松校验
  blocked(
    checkToolCall("validator", TASK, "bash", { command: "docker compose -p cf-cf-89-quill--base--s20260101 ps" }, { taskId: TASK_ID, composeProject: PROJECT }),
    "validator 双前缀",
  );
  allowed(bash("builder", `docker compose -p cf-${TASK_ID} exec main curl localhost:8080/healthz`), "无 composeProject：宽松校验仍放行");
});

test("规则5 taskId 可由 options.taskId 覆盖", () => {
  blocked(bash("builder", "docker compose -p cf-89-quill--base--s20260101 up", "other-id"), "覆盖后原 -p 不匹配");
  allowed(bash("builder", "docker compose -p other-id up", "other-id"), "覆盖后的 -p");
});

/* ------------------------------------------------------------------ */
/* 规则 6：宿主包管理器                                                  */
/* ------------------------------------------------------------------ */

test("规则6 宿主包管理器：拦截 pip / npm / apt（含拼接与包装）", () => {
  for (const cmd of [
    "pip install requests",
    "pip3 install -r requirements.txt",
    "sudo pip install requests",
    "python -m pip install requests",
    "python3.12 -m pip install -e .",
    "npm install",
    "npm i lodash",
    "npm ci",
    "pnpm add express",
    "apt-get update",
    "apt-get install -y curl",
    "apt install curl",
    "cd task-deps/app && npm install",
    "echo a && pip install requests",
    "echo a; apt-get install -y git",
    "true || pip install x",
    "bash -c 'pip install requests'",
    "sh -c \"cd app && npm install\"",
    "cat reqs.txt | xargs pip install",
    "FOO=bar pip install x",
    "if [ -f req.txt ]; then pip install -r req.txt; fi",
    "nohup npm install &",
  ]) {
    blocked(bash("generator", cmd), cmd);
    const d = bash("builder", cmd);
    assert.equal(d.terminate, undefined, `${cmd} 不是危险命令，不应 terminate`);
  }
});

test("规则6 宿主包管理器：放行容器内 / Dockerfile 内 / 非安装命令", () => {
  for (const cmd of [
    `docker run --rm --name ${TASK_ID}-pip -v $PWD:/app -w /app python:3.12 pip install -r requirements.txt`,
    `docker compose -p ${TASK_ID} exec app pip install psycopg2`,
    `docker compose -p ${TASK_ID} run --rm app sh -c "npm install && npm run build"`,
    "docker build -t cf-quill-target .",
    "docker exec cf-quill-main apt-get install -y curl",
    "pip list",
    "pip --version",
    "pip download requests -d wheels",
    "npm run build",
    "npm test",
    "apt-cache policy curl",
    "python -m venv .venv",
    "echo 'pip install requests' > notes.txt",
    "grep -rn 'npm install' README.md",
    "cat > Dockerfile <<'EOF'\nFROM python:3.12\nRUN pip install -r requirements.txt\nEOF",
    "cat > scripts/install.sh <<EOF\n#!/bin/bash\nset -e\ncd /app\npip install -r requirements.txt\nEOF\nchmod +x scripts/install.sh",
  ]) {
    allowed(bash("builder", cmd), cmd);
  }
});

test("规则6 所有 agent 都受宿主包管理器限制", () => {
  for (const a of AGENT_NAMES) blocked(bash(a, "pip install requests"), `${a} pip install`);
});

/* ------------------------------------------------------------------ */
/* extension 工厂                                                        */
/* ------------------------------------------------------------------ */

test("factoryGuardExtension：tool_call 处理器返回 {block, reason, terminate}", () => {
  const handlers = new Map<string, (event: unknown) => unknown>();
  const pi = {
    on(type: string, handler: (event: unknown) => unknown) {
      handlers.set(type, handler);
      return () => handlers.delete(type);
    },
  } as unknown as ExtensionAPI;
  const blocks: unknown[] = [];
  factoryGuardExtension("builder", TASK, { onBlock: (info) => blocks.push(info) })(pi);
  const handler = handlers.get("tool_call") as (event: ToolCallEvent) => { block?: boolean; reason?: string; terminate?: boolean };
  assert.ok(handler, "应注册 tool_call 处理器");

  const bad = handler({ type: "tool_call", toolCallId: "1", toolName: "read", input: { path: "tests/check.py" } } as ToolCallEvent);
  assert.equal(bad.block, true);
  assert.match(bad.reason ?? "", /盲建/);
  assert.equal(bad.terminate, undefined);

  const danger = handler({ type: "tool_call", toolCallId: "2", toolName: "bash", input: { command: "docker system prune -af" } } as ToolCallEvent);
  assert.equal(danger.block, true);
  assert.equal(danger.terminate, true);

  const ok = handler({ type: "tool_call", toolCallId: "3", toolName: "read", input: { path: ".factory/research/for_builder.md" } } as ToolCallEvent);
  assert.deepEqual(ok, {});
  assert.equal(blocks.length, 2);
  assert.equal((blocks[0] as { reason: string }).reason, bad.reason);
  assert.equal((blocks[1] as { terminate: boolean }).terminate, true);
});

/* ------------------------------------------------------------------ */
/* 缺省 bash 超时（校准批次 CVE-2024-36399：heredoc 落入交互 REPL，占满 1800 s 会话超时） */
/* ------------------------------------------------------------------ */

test("bash 未指定 timeout 时注入缺省超时；显式 timeout 不动；<=0 关闭", () => {
  // 缺省：DEFAULT_BASH_TIMEOUT_SEC
  const a: Record<string, unknown> = { command: "ls" };
  allowed(checkToolCall("builder", TASK, "bash", a), "ls");
  assert.equal(a.timeout, DEFAULT_BASH_TIMEOUT_SEC);
  // 显式 timeout 保留
  const b: Record<string, unknown> = { command: "ls", timeout: 30 };
  allowed(checkToolCall("builder", TASK, "bash", b), "ls");
  assert.equal(b.timeout, 30);
  // 非法值（0 / 负数 / NaN / 字符串）视为未指定
  for (const bad of [0, -5, Number.NaN, "120", null]) {
    const c: Record<string, unknown> = { command: "ls", timeout: bad };
    allowed(checkToolCall("builder", TASK, "bash", c), "ls");
    assert.equal(c.timeout, DEFAULT_BASH_TIMEOUT_SEC, `timeout=${String(bad)}`);
  }
  // 自定义缺省 / 关闭
  const d: Record<string, unknown> = { command: "ls" };
  allowed(checkToolCall("builder", TASK, "bash", d, { bashDefaultTimeoutSec: 600 }), "ls");
  assert.equal(d.timeout, 600);
  const e: Record<string, unknown> = { command: "ls" };
  allowed(checkToolCall("builder", TASK, "bash", e, { bashDefaultTimeoutSec: 0 }), "ls");
  assert.equal(e.timeout, undefined);
  // 非 bash 工具不受影响
  const f: Record<string, unknown> = { path: "README.md" };
  allowed(checkToolCall("builder", TASK, "read", f), "read");
  assert.equal(f.timeout, undefined);
});
