/**
 * Shared target guard for the operator smokes (scripts/*-smoke.ts and
 * scripts/run-all-smokes.ts).
 *
 * The smokes create users, register OAuth clients, change access policies and
 * re-register credentials, and they carry throwaway credentials that are only
 * meant for a disposable local database. So a smoke refuses any --base that is
 * not a loopback address unless the operator passes --allow-remote, and a
 * remote run must name every credential explicitly: the built-in defaults are
 * never sent anywhere but a local dev worker.
 *
 * Options are read from `--key value` first and then from the environment as
 * SMOKE_KEY (dashes become underscores), so a password does not have to sit in
 * the process list or the shell history.
 */

export const DEFAULT_SMOKE_BASE = "http://127.0.0.1:8787";
export const ALLOW_REMOTE_FLAG = "--allow-remote";

type Environment = Record<string, string | undefined>;

export class SmokeGuardError extends Error {}

/** The SMOKE_* variable that stands in for `--key`. */
export function smokeEnvName(key: string): string {
  return `SMOKE_${key.toUpperCase().replace(/-/g, "_")}`;
}

/** `--key value` from the arguments, else SMOKE_KEY from the environment, else null. */
export function smokeOption(args: readonly string[], key: string, env: Environment = process.env): string | null {
  const index = args.indexOf(`--${key}`);
  if (index >= 0 && index + 1 < args.length) return args[index + 1]!;
  const value = env[smokeEnvName(key)];
  return value ? value : null;
}

/**
 * 127.0.0.0/8, ::1 and localhost. Anything else, 0.0.0.0 and private LAN
 * addresses included, may be a shared instance and counts as remote.
 */
export function isLoopbackUrl(url: URL): boolean {
  const host = url.hostname.toLowerCase();
  if (host === "localhost" || host.endsWith(".localhost")) return true;
  if (host === "[::1]") return true;
  return /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);
}

export type SmokeGuardOptions = {
  /**
   * Options (without the leading dashes) that fall back to a built-in
   * development value. A remote run must give each of them explicitly.
   */
  credentials?: readonly string[];
  /** The smoke depends on something only a local worker has (a loopback mock target), so it never runs remotely. */
  localOnly?: boolean;
  env?: Environment;
};

export type SmokeTarget = { base: string; remote: boolean };

/** Decide the smoke's target origin, or throw SmokeGuardError explaining why it may not run. */
export function resolveSmokeTarget(args: readonly string[], options: SmokeGuardOptions = {}): SmokeTarget {
  const env = options.env ?? process.env;
  const raw = smokeOption(args, "base", env) ?? DEFAULT_SMOKE_BASE;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new SmokeGuardError(`--base is not a URL: ${raw}`);
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new SmokeGuardError(`--base must be an http(s) origin: ${raw}`);
  }
  const base = url.origin;
  if (isLoopbackUrl(url)) return { base, remote: false };

  if (options.localOnly) {
    throw new SmokeGuardError(`refusing ${base}: this smoke only runs against a local worker on a loopback address.`);
  }
  if (!args.includes(ALLOW_REMOTE_FLAG)) {
    throw new SmokeGuardError(
      `refusing ${base}: it is not a loopback address. The smokes create users, register clients and change policies; ` +
        `pass ${ALLOW_REMOTE_FLAG} to run against a shared instance on purpose.`,
    );
  }
  const missing = (options.credentials ?? []).filter((key) => smokeOption(args, key, env) === null);
  if (missing.length > 0) {
    const names = missing.map((key) => `--${key} (or ${smokeEnvName(key)})`).join(", ");
    throw new SmokeGuardError(
      `refusing ${base}: a remote run needs ${names}. The built-in defaults are for a disposable local database only.`,
    );
  }
  return { base, remote: true };
}

/** What the smokes call themselves: they walk a person's sign-in, which a client without a browser's name may not start. */
export const SMOKE_USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";

/** Every request of this process names a browser unless it names something itself (src/security/unidentified-client.ts). */
function speakAsBrowser(): void {
  const send = globalThis.fetch;
  globalThis.fetch = Object.assign((input: RequestInfo | URL, init?: RequestInit) => {
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    if (!headers.has("user-agent")) headers.set("User-Agent", SMOKE_USER_AGENT);
    return send(input, { ...init, headers });
  }, send);
}

/** resolveSmokeTarget for a script's entry point: prints the refusal and exits 2. */
export function guardSmoke(args: readonly string[], options: SmokeGuardOptions = {}): SmokeTarget {
  try {
    const target = resolveSmokeTarget(args, options);
    speakAsBrowser();
    return target;
  } catch (error) {
    if (!(error instanceof SmokeGuardError)) throw error;
    console.error(error.message);
    process.exit(2);
  }
}
