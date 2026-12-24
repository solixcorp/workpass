/**
 * One file for the production secrets: `.env.prod` (git ignores it; copy `.env.prod.example`).
 *
 *   bun run env:check   what is filled in, what is live, what is missing. Reads only.
 *   bun run env:push    sends what is filled in to the production Worker, in one request
 *
 * Values are never printed. An empty line is left alone, so it cannot blank a secret that is live.
 * Settings that are no secrets stay in `wrangler.jsonc`.
 */
import { chmodSync, readFileSync, statSync } from "node:fs";
import { parseEnv } from "node:util";
import { parseRolloutConfig } from "./rollout/config";
import { extractJson, stripAnsi } from "./rollout/wrangler";

const FILE = ".env.prod";

/** What is stored or sealed with these cannot be read again with another value, so a live one is never replaced. */
const KEEP = ["AUTH_SECRET", "AUDIT_CHAIN_SECRET", "OPAQUE_MASTER_KEY", "AEAD_SEALING_KEY"];
/** Only for the deployment window; `bun run rollout run` makes its own. */
const WINDOW = ["MIGRATION_TOKEN", "ADMIN_BOOTSTRAP_TOKEN"];

const MAIL: Record<string, string[]> = {
  resend: ["MAIL_RESEND_API_KEY"],
  maileroo: ["MAIL_MAILEROO_API_KEY"],
  ses: ["MAIL_SES_ACCESS_KEY_ID", "MAIL_SES_SECRET_ACCESS_KEY"],
  smtp: ["MAIL_SMTP_HOST"],
};
const SMS: Record<string, string[]> = {
  solapi: ["SMS_SOLAPI_API_KEY", "SMS_SOLAPI_API_SECRET", "SMS_FROM"],
  twilio: ["SMS_TWILIO_ACCOUNT_SID", "SMS_TWILIO_AUTH_TOKEN", "SMS_FROM"],
};

/** The secrets this configuration cannot do without. */
export function needed(vars: Record<string, string>): string[] {
  return [
    "AUTH_SECRET", "OPAQUE_MASTER_KEY", "AEAD_SEALING_KEY",
    "SAML_IDP_ENTITY_ID", "SAML_IDP_SIGNING_CERTIFICATE", "SAML_IDP_SIGNING_PRIVATE_KEY",
    "FINGERPRINT_PUBLIC_API_KEY", "FINGERPRINT_SERVER_API_KEY",
    ...(MAIL[vars.MAIL_PROVIDER ?? ""] ?? []),
    ...(SMS[vars.SMS_PROVIDER ?? ""] ?? []),
    ...(vars.SMS_OTP_PROVIDER === "koreaaitel" ? ["KAT_API_KEY"] : []),
  ];
}

export type EnvPlan = { send: Record<string, string>; kept: string[]; missing: string[]; problems: string[] };

/** What to do with the file's text. `known` are the names the Worker reads, `live` the secrets it has. */
export function planEnv(text: string, { vars, known, live }: { vars: Record<string, string>; known: ReadonlySet<string>; live: ReadonlySet<string> }): EnvPlan {
  const plan: EnvPlan = { send: {}, kept: [], missing: [], problems: [] };
  for (const [name, raw] of Object.entries(parseEnv(text))) {
    const value = (raw ?? "").trim();
    if (!value) continue;
    if (name in vars) plan.problems.push(`${name} is a setting in wrangler.jsonc; change it there`);
    else if (WINDOW.includes(name)) plan.problems.push(`${name} is only for the deployment window; the rollout tool makes its own`);
    else if (!known.has(name)) plan.problems.push(`${name} is not a name the Worker reads (src/env.ts)`);
    else if (KEEP.includes(name) && live.has(name)) plan.kept.push(name);
    else plan.send[name] = value;
  }
  plan.missing = needed(vars).filter((name) => !live.has(name) && !(name in plan.send));
  return plan;
}

/** The names declared in src/env.ts. */
export const workerNames = (source: string) => new Set([...source.matchAll(/^ {2}([A-Z][A-Z0-9_]+)\??:/gm)].map((match) => match[1]!));

async function wrangler(args: string[], stdin?: string): Promise<string> {
  // Only the target in wrangler.jsonc: neither a local .env nor an inherited name may point this elsewhere.
  const env = Object.fromEntries(Object.entries(process.env).filter(([name]) => !/^(WRANGLER_(?!LOG|HOME)|CLOUDFLARE_ENV$)/.test(name)));
  const child = Bun.spawn(["bunx", "wrangler", ...args, "--config", "wrangler.jsonc", "--env-file", "/dev/null"], {
    env: { ...env, BUN_OPTIONS: "--no-env-file" }, stdin: stdin === undefined ? "ignore" : new Blob([stdin]), stdout: "pipe", stderr: "pipe",
  });
  const [out, error, code] = await Promise.all([new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited]);
  if (code !== 0) throw new Error(`wrangler ${args.slice(0, 2).join(" ")} failed: ${stripAnsi(error || out).trim().slice(0, 300)}`);
  return out;
}

async function main(command: string | undefined): Promise<number> {
  if (command !== "check" && command !== "push") {
    console.error("usage: bun run env:check | bun run env:push");
    return 2;
  }
  let text: string;
  try {
    if (statSync(FILE).mode & 0o077) chmodSync(FILE, 0o600);
    text = readFileSync(FILE, "utf8");
  } catch {
    console.error(`${FILE} is not there. Start with: cp .env.prod.example ${FILE}`);
    return 1;
  }
  const config = parseRolloutConfig(readFileSync("wrangler.jsonc", "utf8"));
  const live = new Set((extractJson(await wrangler(["secret", "list", "--format", "json"])) as Array<{ name: string }>).map((entry) => entry.name));
  const plan = planEnv(text, { vars: config.vars, known: workerNames(readFileSync("src/env.ts", "utf8")), live });

  console.log(`Worker ${config.workerName} (${config.origin})`);
  for (const name of Object.keys(plan.send)) console.log(`  ${live.has(name) ? "replace" : "add    "}  ${name}`);
  for (const name of plan.kept) console.log(`  keep     ${name} (live; replacing it would make stored data unreadable)`);
  for (const name of [...live].filter((entry) => !(entry in plan.send) && !plan.kept.includes(entry)).sort()) console.log(`  live     ${name}`);
  for (const name of plan.missing) console.log(`  MISSING  ${name}`);
  for (const problem of plan.problems) console.log(`  WRONG    ${problem}`);
  if (command === "check") return plan.missing.length || plan.problems.length ? 1 : 0;

  if (plan.problems.length) return 1;
  const names = Object.keys(plan.send);
  if (!names.length) {
    console.log("Nothing to send.");
    return 0;
  }
  await wrangler(["secret", "bulk"], JSON.stringify(plan.send));
  console.log(`Sent ${names.length}: ${names.join(", ")}`);
  return 0;
}

if (import.meta.main) process.exit(await main(process.argv[2]).catch((error: unknown) => (console.error(error instanceof Error ? error.message : "failed"), 1)));
