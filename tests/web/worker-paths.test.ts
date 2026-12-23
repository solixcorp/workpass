import { describe, expect, test } from "bun:test";
import { Hono } from "hono";

/**
 * A path the Worker serves but the deploy configuration does not name never reaches it: the static assets
 * answer with the web app's index.html. The same holds for the Vite proxy in development.
 */
type Routed = { routes: Array<{ path: string }> };

/** Every path of the Worker outside /api, an `x` in place of each parameter and wildcard. */
async function workerPaths(): Promise<string[]> {
  // src/index.ts exports only its handlers, so its router is caught while it is put together.
  const mounted = new Set<Routed>();
  const route = Hono.prototype.route;
  Hono.prototype.route = function (this: Routed, ...args: unknown[]) {
    mounted.add(this);
    return (route as (...args: unknown[]) => unknown).apply(this, args);
  } as typeof route;
  try {
    // The query makes it a module of its own, whatever other tests have loaded before.
    const entry = "../../src/index.ts?worker-paths";
    await import(entry);
  } finally {
    Hono.prototype.route = route;
  }
  const app = [...mounted].find((candidate) => candidate.routes.some(({ path }) => path === "/health"))!;
  const paths = app.routes.map(({ path }) => path.replace(/:\w+(?:\{[^}]*\})?\??/g, "x").replace(/\*/g, "x"));
  // `/` is the web app's own; `/x` is the middleware on every request.
  return [...new Set(paths)].filter((path) => path !== "/" && path !== "/x" && !path.startsWith("/api/")).sort();
}

type Config = { assets?: { run_worker_first?: string[] }; env?: Record<string, Config> };
const glob = (pattern: string) => new RegExp(`^${pattern.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`);
function reachesWorker(patterns: string[], path: string): boolean {
  const matches = (list: string[]) => list.some((pattern) => glob(pattern).test(path));
  return matches(patterns.filter((pattern) => !pattern.startsWith("!"))) && !matches(patterns.filter((pattern) => pattern.startsWith("!")).map((pattern) => pattern.slice(1)));
}

describe("paths the Worker serves outside /api", async () => {
  const paths = await workerPaths();
  const root = new URL("../../", import.meta.url).pathname;

  test("are found", () => {
    for (const path of ["/health", "/posture/ingest/x", "/saml/metadata", "/auth/login"]) expect(paths).toContain(path);
  });

  test("reach it when deployed, by every wrangler configuration", async () => {
    const files = [...new Bun.Glob("wrangler*.{json,jsonc}").scanSync(root)];
    expect(files).toContain("wrangler.jsonc");
    for (const file of files) {
      const config = (await import(`${root}${file}`)).default as Config;
      for (const { assets } of [config, ...Object.values(config.env ?? {})]) {
        if (assets) expect({ file, missing: paths.filter((path) => !reachesWorker(assets.run_worker_first ?? [], path)) }).toEqual({ file, missing: [] });
      }
    }
  });

  test("reach it in development, through the Vite proxy", async () => {
    const config = (await import(`${root}web/vite.config.ts`)).default as { server: { proxy: Record<string, unknown> } };
    const proxied = Object.keys(config.server.proxy).map((pattern) => new RegExp(pattern));
    expect(paths.filter((path) => !proxied.some((pattern) => pattern.test(path)))).toEqual([]);
  });
});
