import type { Gate } from "./gate";
import type { RolloutConfig } from "./config";
import type { SchemaShape } from "./schema";
import type { SourceFile } from "./live-data";

export interface Timing {
  /** consecutive identical tokenless answers that count as "observed" */
  flagConsecutive: number;
  flagIntervalMs: number;
  flagTimeoutMs: number;
  /** wait between migrate attempts that answered 404 */
  migrateRetryMs: number;
  migrateMaxAttempts: number;
  /** extra wait after the flag-off deploy was observed, before the after-snapshot */
  settleMs: number;
}

export const DEFAULT_TIMING: Timing = {
  flagConsecutive: 5,
  flagIntervalMs: 4_000,
  flagTimeoutMs: 240_000,
  migrateRetryMs: 5_000,
  migrateMaxAttempts: 12,
  settleMs: 20_000,
};

/** Everything the commands depend on, so tests can replace it. */
export interface Context {
  gate: Gate;
  config: RolloutConfig;
  cwd: string;
  now: () => Date;
  /** Rejects with an AbortError when the signal fires. */
  sleep: (ms: number, signal?: AbortSignal) => Promise<void>;
  /** A fresh random token each call, at least 32 bytes of entropy, header-safe. */
  randomToken: () => string;
  expectedSchema: () => Promise<SchemaShape>;
  /** The statements that bring a database with these definitions to the schema of HEAD. */
  additions: (definitions: readonly string[]) => Promise<string[]>;
  /** The TypeScript files of src/, to tell tables made by this code from tables made by something else. */
  readSourceFiles: () => SourceFile[];
  /** The text of scripts/rollout/acknowledged-live-data.txt. */
  readAcknowledged: () => string;
  out: (line: string) => void;
  timing: Timing;
  /** Fires on SIGINT, SIGTERM or SIGHUP. */
  signal?: AbortSignal;
}

export class Interrupted extends Error {
  constructor() {
    super("interrupted by a signal");
    this.name = "Interrupted";
  }
}

export function throwIfInterrupted(signal: AbortSignal | undefined): void {
  if (signal?.aborted) throw new Interrupted();
}
