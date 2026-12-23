/**
 * The real backend behind the Gate: child processes and fetch. Nothing else in
 * the tool starts a process or opens a connection.
 */

import { spawn } from "node:child_process";
import type { Backend, ExecResult, HttpInit, HttpResult } from "./gate";

const SPAWN_TIMEOUT_MS = 10 * 60_000;
const READ_TIMEOUT_MS = 20_000;
const MIGRATE_TIMEOUT_MS = 120_000;
const MAX_BODY = 1_000_000;

export function createBackend(options: { cwd: string; concurrency?: number }): Backend {
  const limit = options.concurrency ?? 4;
  let running = 0;
  const waiting: Array<() => void> = [];
  const acquire = async (): Promise<void> => {
    if (running >= limit) await new Promise<void>((resolve) => waiting.push(resolve));
    running += 1;
  };
  const release = (): void => {
    running -= 1;
    waiting.shift()?.();
  };

  return {
    async spawn(argv: string[], spawnOptions: { stdin?: string }): Promise<ExecResult> {
      await acquire();
      try {
        return await new Promise<ExecResult>((resolve) => {
          const child = spawn(argv[0]!, argv.slice(1), {
            cwd: options.cwd,
            env: { ...process.env, CI: "1", NO_COLOR: "1", FORCE_COLOR: "0" },
            stdio: [spawnOptions.stdin === undefined ? "ignore" : "pipe", "pipe", "pipe"],
            timeout: SPAWN_TIMEOUT_MS,
          });
          let stdout = "";
          let stderr = "";
          child.stdout!.on("data", (chunk: Buffer) => (stdout += chunk.toString("utf8")));
          child.stderr!.on("data", (chunk: Buffer) => (stderr += chunk.toString("utf8")));
          child.on("error", (error) => resolve({ code: 127, stdout, stderr: `${stderr}${error.message}` }));
          child.on("close", (code) => resolve({ code: code ?? 1, stdout, stderr }));
          if (spawnOptions.stdin !== undefined) {
            child.stdin!.on("error", () => {});
            child.stdin!.end(spawnOptions.stdin);
          }
        });
      } finally {
        release();
      }
    },

    async fetch(url: string, init: HttpInit): Promise<HttpResult> {
      const authorized = Object.keys(init.headers ?? {}).some((name) => name.toLowerCase() === "authorization");
      const response = await fetch(url, {
        method: init.method ?? "GET",
        headers: init.headers,
        body: init.body,
        redirect: "manual",
        signal: AbortSignal.timeout(authorized ? MIGRATE_TIMEOUT_MS : READ_TIMEOUT_MS),
      });
      const body = (await response.text()).slice(0, MAX_BODY);
      return { status: response.status, body };
    },
  };
}
