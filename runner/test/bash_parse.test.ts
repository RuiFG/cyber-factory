import { test } from "node:test";
import assert from "node:assert/strict";
import { commandBasename, inlineScriptOf, splitBashSegments, stripHeredocBodies, wordsOf } from "../bash_parse.ts";

function cmds(command: string): string[] {
  return splitBashSegments(command)
    .filter((s) => s.command)
    .map((s) => s.command);
}

test("wordsOf：引号与转义", () => {
  assert.deepEqual(wordsOf(`echo "a b" 'c d' e\\ f`), ["echo", "a b", "c d", "e f"]);
  assert.deepEqual(wordsOf(`sh -c "pip install x"`), ["sh", "-c", "pip install x"]);
  assert.deepEqual(wordsOf(""), []);
});

test("commandBasename：路径与 Windows 后缀", () => {
  assert.equal(commandBasename("/usr/bin/pip"), "pip");
  assert.equal(commandBasename("C:\\Python\\pip.exe"), "pip");
  assert.equal(commandBasename("Docker.EXE"), "docker");
});

test("splitBashSegments：按 && | ; 换行切分，跳过 sudo / 环境赋值", () => {
  assert.deepEqual(cmds("echo a && sudo rm -rf /"), ["echo", "rm"]);
  assert.deepEqual(cmds("cd app; FOO=bar pip install x"), ["cd", "pip"]);
  assert.deepEqual(cmds("echo a | grep b"), ["echo", "grep"]);
  assert.deepEqual(cmds("echo a || echo b"), ["echo", "echo"]);
  assert.deepEqual(cmds("docker compose up -d > build.log 2>&1"), ["docker"]);
  assert.deepEqual(cmds("nohup npm install &"), ["npm"]);
  assert.deepEqual(cmds("if [ -f x ]; then apt-get install y; fi"), ["[", "apt-get"]);
});

test("splitBashSegments：$(...) 与反引号子命令单独输出", () => {
  const segs = splitBashSegments("docker rm -f $(docker ps -aq)");
  assert.deepEqual(segs.map((s) => s.command), ["docker", "docker"]);
  assert.ok(segs[1].text.includes("$(__SUB__)"));
  assert.deepEqual(cmds("echo `pip install x`"), ["pip", "echo"]);
});

test("splitBashSegments：引号内的分隔符不切分", () => {
  assert.deepEqual(cmds(`echo "a && b; c | d"`), ["echo"]);
  assert.deepEqual(cmds(`grep 'rm -rf /' docs`), ["grep"]);
});

test("splitBashSegments：括号分组与转义括号", () => {
  assert.deepEqual(cmds("( cd x && ls )"), ["cd", "ls"]);
  assert.deepEqual(cmds(`find . \\( -name a -o -name b \\)`), ["find"]);
});

test("stripHeredocBodies：剔除正文，保留命令行", () => {
  const cmd = "cat > Dockerfile <<'EOF'\nFROM python:3.12\nRUN pip install -r requirements.txt\nEOF\necho done";
  const stripped = stripHeredocBodies(cmd);
  assert.ok(!stripped.includes("pip install"));
  assert.ok(stripped.includes("cat > Dockerfile"));
  assert.ok(stripped.includes("echo done"));
  assert.deepEqual(cmds(stripped), ["cat", "echo"]);
  // here-string 不是 heredoc
  assert.equal(stripHeredocBodies("cat <<< word"), "cat <<< word");
  assert.equal(stripHeredocBodies("echo hi"), "echo hi");
});

test("inlineScriptOf：提取 -c 脚本", () => {
  assert.equal(inlineScriptOf(splitBashSegments(`bash -c "cd x && npm install"`)[0]), "cd x && npm install");
  assert.equal(inlineScriptOf(splitBashSegments(`sh -c 'echo hi'`)[0]), "echo hi");
  assert.equal(inlineScriptOf(splitBashSegments("echo not a script")[0]), null);
});
