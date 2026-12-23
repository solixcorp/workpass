import { describe, expect, test } from "bun:test";
import { MARK_PATTERN, resolveLineage, rolloutMessage, type DeploymentFacts, type VersionFacts } from "../../scripts/rollout/lineage";

const SHA_A = "a".repeat(40);
const SHA_B = "b".repeat(40);

function version(id: string, trigger: string, message: string | null = null, at = "2026-11-20T02:00:00Z"): VersionFacts {
  return { id, number: null, createdAt: at, author: "ops@example.test", trigger, message };
}
const deployment = (id: string, at: string, ...versions: Array<[string, number]>): DeploymentFacts => ({
  id,
  createdAt: at,
  versions: versions.map(([versionId, percentage]) => ({ versionId, percentage })),
});
const facts = (...all: VersionFacts[]) => async (id: string): Promise<VersionFacts | null> => all.find((entry) => entry.id === id) ?? null;

describe("the mark", () => {
  test("is a fixed, parseable message with the full 40-character commit", () => {
    expect(rolloutMessage(SHA_A, true)).toBe(`rollout commit=${SHA_A} flag=on`);
    expect(rolloutMessage(SHA_A, false)).toBe(`rollout commit=${SHA_A} flag=off`);
    expect(MARK_PATTERN.exec(rolloutMessage(SHA_B, false))![1]).toBe(SHA_B);
  });

  test("a short or altered commit is not a mark", () => {
    expect(() => rolloutMessage("9751052", false)).toThrow(/40/);
    for (const text of ["rollout commit=9751052 flag=off", `rollout commit=${SHA_A.toUpperCase()} flag=off`, `rollout commit=${SHA_A} flag=maybe`, `deploy ${SHA_A}`, ` rollout commit=${SHA_A} flag=off`]) {
      expect(MARK_PATTERN.test(text), text).toBe(false);
    }
  });
});

describe("which version holds the code that serves production", () => {
  test("the active version itself, when it came from an upload", async () => {
    const v = version("v1", "version_upload", rolloutMessage(SHA_A, false));
    const lineage = await resolveLineage("v1", [deployment("d1", "2026-11-20T02:00:00Z", ["v1", 100])], facts(v));
    expect(lineage.codeVersionId).toBe("v1");
    expect(lineage.mark).toBe(SHA_A);
  });

  test("a version made by a secret change resolves to the code version deployed before it", async () => {
    const code = version("code", "version_upload", rolloutMessage(SHA_A, false));
    const secret = version("secret", "secret", null, "2026-11-20T03:00:00Z");
    const lineage = await resolveLineage("secret", [
      deployment("d1", "2026-11-20T02:00:00Z", ["code", 100]),
      deployment("d2", "2026-11-20T03:00:00Z", ["secret", 100]),
    ], facts(code, secret));
    expect(lineage.activeVersionId).toBe("secret");
    expect(lineage.codeVersionId).toBe("code");
    expect(lineage.mark).toBe(SHA_A);
    expect(lineage.how).toContain("secret");
  });

  test("several secret changes in a row resolve to the code version before all of them", async () => {
    const code = version("code", "version_upload", rolloutMessage(SHA_A, false));
    const s1 = version("s1", "secret");
    const s2 = version("s2", "secret");
    const lineage = await resolveLineage("s2", [
      deployment("d1", "2026-11-20T02:00:00Z", ["code", 100]),
      deployment("d2", "2026-11-20T03:00:00Z", ["s1", 100]),
      deployment("d3", "2026-11-20T04:00:00Z", ["s2", 100]),
    ], facts(code, s1, s2));
    expect(lineage.codeVersionId).toBe("code");
  });

  test("a secret version brought back by a rollback keeps the code it was made from, not the code deployed in between", async () => {
    const one = version("one", "version_upload", rolloutMessage(SHA_A, false));
    const secret = version("secret", "secret");
    const two = version("two", "version_upload", rolloutMessage(SHA_B, false));
    const lineage = await resolveLineage("secret", [
      deployment("d1", "2026-11-20T02:00:00Z", ["one", 100]),
      deployment("d2", "2026-11-20T03:00:00Z", ["secret", 100]),
      deployment("d3", "2026-11-20T04:00:00Z", ["two", 100]),
      deployment("d4", "2026-11-20T05:00:00Z", ["secret", 100]),
    ], facts(one, secret, two));
    expect(lineage.codeVersionId).toBe("one");
    expect(lineage.mark).toBe(SHA_A);
  });

  test("a rolled-back code version is itself the code version, whatever is newer", async () => {
    const old = version("old", "version_upload", rolloutMessage(SHA_A, false), "2026-11-01T00:00:00Z");
    const newer = version("newer", "version_upload", rolloutMessage(SHA_B, false), "2026-11-20T00:00:00Z");
    const lineage = await resolveLineage("old", [
      deployment("d1", "2026-11-01T00:00:00Z", ["old", 100]),
      deployment("d2", "2026-11-20T00:00:00Z", ["newer", 100]),
      deployment("d3", "2026-11-21T00:00:00Z", ["old", 100]),
    ], facts(old, newer));
    expect(lineage.codeVersionId).toBe("old");
    expect(lineage.mark).toBe(SHA_A);
  });

  test("a code version without a mark has no mark, and is still named", async () => {
    const v = version("v1", "version_upload", null);
    const lineage = await resolveLineage("v1", [deployment("d1", "2026-11-20T02:00:00Z", ["v1", 100])], facts(v));
    expect(lineage.codeVersionId).toBe("v1");
    expect(lineage.mark).toBeNull();
  });

  test("a message that is not the fixed form is not a mark", async () => {
    const v = version("v1", "version_upload", "deploy by hand 9751052");
    const lineage = await resolveLineage("v1", [deployment("d1", "2026-11-20T02:00:00Z", ["v1", 100])], facts(v));
    expect(lineage.mark).toBeNull();
  });

  const unreliable: Array<[string, string, DeploymentFacts[], VersionFacts[], string]> = [
    ["the history ends at the secret version", "secret", [deployment("d2", "2026-11-20T03:00:00Z", ["secret", 100])], [version("secret", "secret")], "history"],
    ["the secret version was never deployed on its own", "secret", [deployment("d1", "2026-11-20T02:00:00Z", ["code", 100])], [version("code", "version_upload", rolloutMessage(SHA_A, false)), version("secret", "secret")], "no deployment"],
    ["the deployment before the secret version was split", "secret", [
      deployment("d1", "2026-11-20T02:00:00Z", ["code", 60], ["other", 40]),
      deployment("d2", "2026-11-20T03:00:00Z", ["secret", 100]),
    ], [version("code", "version_upload", rolloutMessage(SHA_A, false)), version("secret", "secret")], "split"],
    ["wrangler cannot say anything about a version", "ghost", [deployment("d1", "2026-11-20T02:00:00Z", ["ghost", 100])], [], "ghost"],
  ];
  for (const [name, active, deployments, versions, word] of unreliable) {
    test(`is not guessed when ${name}`, async () => {
      const lineage = await resolveLineage(active, deployments, facts(...versions));
      expect(lineage.codeVersionId).toBeNull();
      expect(lineage.mark).toBeNull();
      expect(lineage.how).toContain(word);
    });
  }

  test("a chain of secret versions that never reaches code is given up on", async () => {
    const deployments: DeploymentFacts[] = [];
    const all: VersionFacts[] = [];
    for (let index = 0; index < 40; index += 1) {
      all.push(version(`s${index}`, "secret"));
      deployments.push(deployment(`d${index}`, `2026-11-20T02:${String(index).padStart(2, "0")}:00Z`, [`s${index}`, 100]));
    }
    const lineage = await resolveLineage("s39", deployments, facts(...all));
    expect(lineage.codeVersionId).toBeNull();
  });
});
