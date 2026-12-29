/**
 * 模型凭据解析：config.api_key 优先，缺省时回退环境变量 CYBER_FACTORY_API_KEY，都没有时保持报错。
 * 用假的 ModelRuntime 验证 setRuntimeApiKey 的调用，不加载真实凭据、不触网。
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { API_KEY_ENV, prepareModelRuntime, resolveApiKey, type ModelRuntimePort } from "../session_factory.ts";
import { ConfigError } from "../session_types.ts";
import { loadConfig } from "../agent_worker.ts";

interface FakeRuntime extends ModelRuntimePort {
  calls: Array<{ provider: string; key: string }>;
  disposed: number;
  authed: boolean;
}

function makeFake(opts: { authed?: boolean; modelIds?: string[] } = {}): FakeRuntime {
  const ids = opts.modelIds ?? ["auto/fake-model"];
  const runtime: FakeRuntime = {
    calls: [],
    disposed: 0,
    authed: opts.authed ?? false,
    async setRuntimeApiKey(provider, key) {
      runtime.calls.push({ provider, key });
      runtime.authed = true;
    },
    getModel(_provider, id) {
      return ids.includes(id) ? { provider: "fake", id } : undefined;
    },
    getModels() {
      return ids.map((id) => ({ id }));
    },
    getProviders() {
      return [{ id: "fake" }];
    },
    hasConfiguredAuth() {
      return runtime.authed;
    },
    async dispose() {
      runtime.disposed += 1;
    },
  };
  return runtime;
}

function prepare(fake: FakeRuntime, config: Record<string, unknown>, env: NodeJS.ProcessEnv) {
  return prepareModelRuntime(
    { provider: "fake", model: "fake-model", prompts_dir: "agents", ...config },
    { env, createModelRuntime: async () => fake },
  );
}

test("resolveApiKey：config.api_key 优先，其次环境变量", () => {
  assert.equal(API_KEY_ENV, "CYBER_FACTORY_API_KEY");
  assert.equal(resolveApiKey({ api_key: "cfg" }, { [API_KEY_ENV]: "env" }), "cfg");
  assert.equal(resolveApiKey({}, { [API_KEY_ENV]: " env " }), "env");
  assert.equal(resolveApiKey({ api_key: "  " }, { [API_KEY_ENV]: "   " }), undefined);
  assert.equal(resolveApiKey({}, {}), undefined);
});

test("config 无 api_key、环境变量存在 → 调用 setRuntimeApiKey，并从环境移除该变量", async () => {
  const fake = makeFake();
  const env: NodeJS.ProcessEnv = { [API_KEY_ENV]: "env-key", PATH: "/usr/bin" };
  const prepared = await prepare(fake, {}, env);
  assert.deepEqual(fake.calls, [{ provider: "fake", key: "env-key" }]);
  assert.equal(prepared.apiKeySource, "env");
  assert.deepEqual({ provider: "fake", id: "auto/fake-model" }, prepared.model);
  // agent 的 bash 工具会继承 worker 环境：凭据不能留在里面
  assert.equal(API_KEY_ENV in env, false);
  assert.equal(env.PATH, "/usr/bin");
  assert.equal(fake.disposed, 0);
});

test("config.api_key 与环境变量同时存在 → config 优先，环境变量同样被移除", async () => {
  const fake = makeFake();
  const env: NodeJS.ProcessEnv = { [API_KEY_ENV]: "env-key" };
  const prepared = await prepare(fake, { api_key: "cfg-key" }, env);
  assert.deepEqual(fake.calls, [{ provider: "fake", key: "cfg-key" }]);
  assert.equal(prepared.apiKeySource, "config");
  assert.equal(API_KEY_ENV in env, false);
});

test("两者都没有 → 不调用 setRuntimeApiKey，无已存储凭据时抛 ConfigError 并释放运行时", async () => {
  const fake = makeFake();
  await assert.rejects(prepare(fake, {}, {}), (err: unknown) => {
    if (!(err instanceof ConfigError)) return false;
    assert.match(err.message, new RegExp(`未配置凭据.*${API_KEY_ENV}`));
    return true;
  });
  assert.deepEqual(fake.calls, []);
  assert.equal(fake.disposed, 1);
});

test("两者都没有但 pi 已存储凭据 → 正常返回，凭据来源记为 stored", async () => {
  const fake = makeFake({ authed: true });
  const prepared = await prepare(fake, {}, {});
  assert.deepEqual(fake.calls, []);
  assert.equal(prepared.apiKeySource, "stored");
  assert.equal(fake.disposed, 0);
});

test("环境变量存在但模型不存在 → 仍报找不到模型，并释放运行时", async () => {
  const fake = makeFake({ modelIds: ["auto/other"] });
  await assert.rejects(prepare(fake, { model: "nope" }, { [API_KEY_ENV]: "k" }), /找不到模型 fake\/nope.*auto\/other/);
  assert.equal(fake.disposed, 1);
});

test("loadConfig：解析 allowed_outside_paths，忽略非字符串项", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cf-cfg-"));
  const file = path.join(dir, "config.json");
  fs.writeFileSync(
    file,
    JSON.stringify({ provider: "p", model: "m", prompts_dir: "/agents", allowed_outside_paths: ["/repo/templates", "", 3, "C:/x/y"] }),
    "utf8",
  );
  const config = loadConfig(file);
  assert.deepEqual(config.allowed_outside_paths, ["/repo/templates", "C:/x/y"]);
  fs.rmSync(dir, { recursive: true, force: true });
});
