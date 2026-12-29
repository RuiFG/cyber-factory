/**
 * 代理设置：config.proxy 存在时，把它写入 HTTP_PROXY / HTTPS_PROXY，并给全局 fetch 装上
 * undici 的 EnvHttpProxyAgent（同时覆盖模型 API 调用与 analyzer 的 web 工具）。
 *
 * 做法与 pi CLI 的 dist/core/http-dispatcher.js 相同（该文件未从包入口导出，故在此复刻精简版）：
 * EnvHttpProxyAgent + setGlobalDispatcher + undici.install()（让全局 fetch 与 dispatcher 使用同一份 undici，
 * 避免 Node 自带 fetch 与 npm undici 混用导致的解压问题）。
 */

import { EventEmitter } from "node:events";
import * as undici from "undici";

const ignoreDispatcherError = (): void => {};

export interface ProxySetupResult {
  enabled: boolean;
  source: "config" | "env" | "none";
  proxy?: string;
}

let installed = false;

export function setupHttpProxy(proxy?: string): ProxySetupResult {
  const trimmed = proxy?.trim();
  if (trimmed) {
    process.env.HTTP_PROXY ??= trimmed;
    process.env.HTTPS_PROXY ??= trimmed;
  }
  const effective = process.env.HTTPS_PROXY || process.env.HTTP_PROXY || process.env.https_proxy || process.env.http_proxy;
  const result: ProxySetupResult = trimmed
    ? { enabled: true, source: "config", proxy: trimmed }
    : effective
      ? { enabled: true, source: "env", proxy: effective }
      : { enabled: false, source: "none" };
  if (!result.enabled) return result;
  if (installed) return result;
  installed = true;
  const dispatcher = new undici.EnvHttpProxyAgent({ proxyTunnel: true });
  EventEmitter.prototype.on.call(dispatcher, "error", ignoreDispatcherError);
  undici.setGlobalDispatcher(dispatcher);
  // 让全局 fetch 与 dispatcher 使用同一份 undici（与 pi CLI 的做法一致）
  undici.install?.();
  return result;
}
