/**
 * Lineage: which commit built the code that is serving production.
 *
 * Every deploy the tool makes carries `rollout commit=<40 hex> flag=on|off` as
 * its version message, which wrangler stores as the version's
 * `workers/message` annotation. To read the mark of the code now serving, the
 * active version is not enough: a `wrangler secret put` makes a new version
 * (annotation `workers/triggered_by` = `secret`) whose code is that of the
 * deployment before it, and it carries no message. The walk back therefore
 * follows the deployment history, not version numbers, and gives up
 * whenever the history cannot answer reliably.
 */

/** The fixed form of the mark. Anchored: nothing before or after it. */
export const MARK_PATTERN = /^rollout commit=([0-9a-f]{40}) flag=(on|off)$/;
const FULL_SHA = /^[0-9a-f]{40}$/;
const MAX_HOPS = 20;

export function rolloutMessage(commit: string, flagOn: boolean): string {
  if (!FULL_SHA.test(commit)) throw new Error("the lineage mark needs the full 40-character commit id");
  return `rollout commit=${commit} flag=${flagOn ? "on" : "off"}`;
}

export interface VersionFacts {
  id: string;
  number: number | null;
  createdAt: string | null;
  author: string | null;
  /** `workers/triggered_by`: "secret" for a secret change, "version_upload" for code */
  trigger: string;
  /** `workers/message` */
  message: string | null;
}

export interface DeploymentFacts {
  id: string;
  createdAt: string;
  versions: Array<{ versionId: string; percentage: number }>;
}

export interface Lineage {
  activeVersionId: string;
  /** the version whose code is serving; null when the history cannot say */
  codeVersionId: string | null;
  code: VersionFacts | null;
  /** the 40-character commit in the code version's message, or null */
  mark: string | null;
  /** one phrase on how this was found, or why it could not be */
  how: string;
}

export async function resolveLineage(
  activeVersionId: string,
  deployments: DeploymentFacts[],
  getVersion: (id: string) => Promise<VersionFacts | null>,
): Promise<Lineage> {
  const history = [...deployments].sort((a, b) => a.createdAt.localeCompare(b.createdAt));
  const unreliable = (how: string): Lineage => ({ activeVersionId, codeVersionId: null, code: null, mark: null, how });
  let current = activeVersionId;
  for (let hops = 0; hops <= MAX_HOPS; hops += 1) {
    const version = await getVersion(current);
    if (!version) return unreliable(`wrangler reports nothing about version ${current}`);
    const mark = MARK_PATTERN.exec(version.message ?? "")?.[1] ?? null;
    if (mark || version.trigger !== "secret") {
      return {
        activeVersionId,
        codeVersionId: version.id,
        code: version,
        mark,
        how: hops === 0 ? (version.trigger === "secret" ? "the active secret version carries its own mark" : "the active version is a code upload") : `walked back over ${hops} secret change${hops === 1 ? "" : "s"}`,
      };
    }
    // A secret change keeps the code of the deployment before the one that first served it.
    const first = history.findIndex((deployment) => deployment.versions.some((entry) => entry.versionId === current));
    if (first < 0) return unreliable(`no deployment in the history lists the secret version ${current}`);
    const served = history[first]!;
    if (served.versions.length !== 1 || served.versions[0]!.percentage !== 100) {
      return unreliable(`the deployment that first served secret version ${current} was split between versions`);
    }
    const before = history[first - 1];
    if (!before) return unreliable(`the deployment history ends at secret version ${current}, so its code version is not listed`);
    if (before.versions.length !== 1 || before.versions[0]!.percentage !== 100) {
      return unreliable(`the deployment before secret version ${current} was split between versions`);
    }
    current = before.versions[0]!.versionId;
  }
  return unreliable(`gave up after ${MAX_HOPS} secret changes in a row`);
}
