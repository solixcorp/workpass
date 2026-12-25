import { afterAll, describe, expect, test } from "bun:test";
import { readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { HEAD, OTHER_BRANCH, PARENT, type FakeProduction } from "./fake-production";
import { ACKNOWLEDGED_TEXT, rolloutFiles, setup, type Setup } from "./harness";

const created: string[] = [];
async function make(options: Parameters<typeof setup>[0] = {}): Promise<Setup> {
  const s = await setup(options);
  created.push(s.cwd);
  return s;
}
afterAll(() => {
  for (const dir of created) rmSync(dir, { recursive: true, force: true });
});

const CODE_VERSION = "e36c9ddf-094d-49c0-a920-3ca2c7d6b2a0";
const text = (s: Setup): string => s.out.join("\n");

/** A refusal: exit 1, the reason in the output, and nothing at all changed. */
async function expectRefused(s: Setup, argv: string[], reason: string | RegExp): Promise<void> {
  const versionsBefore = s.fake.versions.length;
  expect(await s.run(argv)).toBe(1);
  if (typeof reason === "string") expect(text(s)).toContain(reason);
  else expect(text(s)).toMatch(reason);
  expect(s.fake.writes).toEqual([]);
  expect(s.fake.versions).toHaveLength(versionsBefore);
}

function addSecretChange(fake: FakeProduction): string {
  return fake.newVersion(false, "secret", "secret", null).id;
}

describe("lineage: the code now serving production", () => {
  test("a mark naming an ancestor of HEAD passes, and plan shows it", async () => {
    const s = await make();
    expect(await s.run(["plan"])).toBe(0);
    expect(text(s)).toContain(`plan: lineage: production runs ${PARENT.slice(0, 7)} (code version e36c9ddf, the active version is a code upload), an ancestor of HEAD`);
  });

  test("a mark naming HEAD itself passes", async () => {
    const s = await make();
    for (const version of s.fake.versions) version.message = `rollout commit=${HEAD} flag=off`;
    expect(await s.run(["run"])).toBe(0);
  });

  test("a mark naming a commit that is not in HEAD's history refuses, before any write", async () => {
    const s = await make();
    for (const version of s.fake.versions) version.message = `rollout commit=${OTHER_BRANCH} flag=off`;
    await expectRefused(s, ["run"], `production runs commit ${OTHER_BRANCH.slice(0, 7)} (code version ${CODE_VERSION}), which is not in HEAD's history`);
    const plan = await make();
    for (const version of plan.fake.versions) version.message = `rollout commit=${OTHER_BRANCH} flag=off`;
    await expectRefused(plan, ["plan"], "plan: WOULD REFUSE: production runs commit");
  });

  test("a mark naming a commit this repository does not have refuses, before any write", async () => {
    const s = await make();
    const unknown = "9".repeat(40);
    for (const version of s.fake.versions) version.message = `rollout commit=${unknown} flag=off`;
    await expectRefused(s, ["run"], `which is not in this repository (${unknown})`);
  });

  test("a message that is not the mark is no mark", async () => {
    const s = await make();
    for (const version of s.fake.versions) version.message = `hand deploy of ${PARENT}`;
    await expectRefused(s, ["run"], "no lineage mark");
  });

  describe("no mark", () => {
    test("refuses and names the version, its time and its author", async () => {
      const s = await make();
      s.fake.removeMarks();
      await expectRefused(s, ["run"], `code version ${CODE_VERSION}, created 2026-11-20T02:05:54.654450Z by ops@example.test`);
      expect(text(s)).toContain(`--accept-live-version ${CODE_VERSION}`);
      expect(text(s)).toContain("deployed outside this tool");
    });

    test("plan says the same", async () => {
      const s = await make();
      s.fake.removeMarks();
      await expectRefused(s, ["plan"], `plan: WOULD REFUSE: production runs a version with no lineage mark`);
    });

    test("--accept-live-version with another id refuses", async () => {
      const s = await make();
      s.fake.removeMarks();
      await expectRefused(s, ["run", "--accept-live-version", "d985ef6a-7891-4bb2-b270-4c1d9323adc1"], "does not match the version that would be replaced");
    });

    test("--accept-live-version with a longer or shorter id is not accepted", async () => {
      const s = await make();
      s.fake.removeMarks();
      expect(await s.run(["run", "--accept-live-version", "e36c9ddf"])).toBe(2);
      expect(s.fake.writes).toEqual([]);
    });

    test("--accept-live-version with the exact id lets the run go on, and the run records it", async () => {
      const s = await make();
      s.fake.removeMarks();
      expect(await s.run(["run", "--accept-live-version", CODE_VERSION])).toBe(0);
      expect(text(s)).toContain(`lineage: ACCEPTED live version ${CODE_VERSION} without a lineage mark`);
      expect(s.fake.notes[0]).toContain(`accepted live version ${CODE_VERSION}`);
      const summary = rolloutFiles(s.cwd).find((name) => name.startsWith("summary-"))!;
      expect(readFileSync(join(s.cwd, ".rollout", summary), "utf8")).toContain(`accepted live version ${CODE_VERSION}`);
      // the replacement carries the mark, so the next run needs no acceptance
      const deploys = s.fake.writes.filter((event) => event.what.includes("wrangler deploy"));
      expect(deploys.every((event) => event.what.includes(`rollout commit=${HEAD}`))).toBe(true);
    });

    test("an accepted id is good for that version only: the next production version needs its own", async () => {
      const s = await make();
      s.fake.removeMarks();
      s.fake.newVersion(false, "other-code", "version_upload", null);
      await expectRefused(s, ["run", "--accept-live-version", CODE_VERSION], /does not match the version that would be replaced/);
    });

    test("--accept-live-version is no override for a mark that fails the ancestry check", async () => {
      const s = await make();
      for (const version of s.fake.versions) version.message = `rollout commit=${OTHER_BRANCH} flag=off`;
      await expectRefused(s, ["run", "--accept-live-version", CODE_VERSION], "which is not in HEAD's history");
    });

    test("--accept-live-version where a good mark exists is said to be unnecessary", async () => {
      const s = await make();
      await s.run(["plan", "--accept-live-version", CODE_VERSION]);
      expect(text(s)).toContain("--accept-live-version is not needed");
    });

    test("the option needs a full version id and is for plan and run only", async () => {
      const s = await make();
      expect(await s.run(["run", "--accept-live-version"])).toBe(2);
      expect(await s.run(["plan", "--accept-live-version", "not-an-id"])).toBe(2);
      expect(await s.run(["snapshot", "--accept-live-version", CODE_VERSION])).toBe(2);
    });
  });

  describe("an active version made by a secret change", () => {
    test("resolves to the code version deployed before it, and reads the mark there", async () => {
      const s = await make();
      const secret = addSecretChange(s.fake);
      expect(s.fake.active.id).toBe(secret);
      expect(await s.run(["plan"])).toBe(0);
      expect(text(s)).toContain(`production runs ${PARENT.slice(0, 7)} (code version e36c9ddf, walked back over 1 secret change)`);
    });

    test("with no mark on that code version, the version to accept is the code version, not the secret one", async () => {
      const s = await make();
      s.fake.removeMarks();
      const secret = addSecretChange(s.fake);
      await expectRefused(s, ["run"], `code version ${CODE_VERSION}`);
      expect(text(s)).toContain(`--accept-live-version ${CODE_VERSION}`);
      const wrong = await make();
      wrong.fake.removeMarks();
      const wrongSecret = addSecretChange(wrong.fake);
      await expectRefused(wrong, ["run", "--accept-live-version", wrongSecret], "does not match");
      expect(secret).not.toBe(CODE_VERSION);
      const right = await make();
      right.fake.removeMarks();
      addSecretChange(right.fake);
      expect(await right.run(["run", "--accept-live-version", CODE_VERSION])).toBe(0);
    });

    test("when the history cannot identify the code, accepting the active version cannot override it", async () => {
      const s = await make();
      s.fake.removeMarks();
      const secret = addSecretChange(s.fake);
      s.fake.deployments.splice(0, s.fake.deployments.length - 1);
      await expectRefused(s, ["run", "--accept-live-version", secret], "cannot tell which version holds the code now serving");
      expect(text(s)).not.toContain(`--accept-live-version ${secret}`);
    });

    test("even a marked code version is not trusted when the history cannot reach it", async () => {
      const s = await make();
      addSecretChange(s.fake);
      s.fake.deployments.splice(0, s.fake.deployments.length - 1);
      await expectRefused(s, ["plan"], "cannot tell which version holds the code now serving");
    });

    test("an unreadable deployment history cannot be overridden", async () => {
      const s = await make();
      const secret = addSecretChange(s.fake);
      s.fake.deploymentsListFails = true;
      await expectRefused(s, ["run", "--accept-live-version", secret], "cannot read lineage");
    });
  });

  test("every deploy of a run carries the full commit, in the fixed form", async () => {
    const s = await make({ missing: [{ table: "saml_attribute_mappings" }] });
    expect(await s.run(["run"])).toBe(0);
    const deploys = s.fake.writes.filter((event) => event.what.includes("wrangler deploy"));
    expect(deploys).toHaveLength(2);
    expect(deploys[0]!.what).toBe(`bunx wrangler deploy --var ENABLE_MIGRATIONS:true --message rollout commit=${HEAD} flag=on --config wrangler.jsonc --env-file /dev/null`);
    expect(deploys[1]!.what).toBe(`bunx wrangler deploy --message rollout commit=${HEAD} flag=off --config wrangler.jsonc --env-file /dev/null`);
    // and production now reports the mark on the version it serves
    expect(s.fake.active.message).toBe(`rollout commit=${HEAD} flag=off`);
  });

  test("a version the tool deployed passes the check of the next run, also behind a secret change", async () => {
    const s = await make();
    await s.run(["run"]);
    expect(s.fake.active.message).toBe(`rollout commit=${HEAD} flag=off`);
    s.out.length = 0;
    expect(await s.run(["plan"])).toBe(0);
    expect(text(s)).toContain(`production runs ${HEAD.slice(0, 7)}`);
    addSecretChange(s.fake);
    s.out.length = 0;
    expect(await s.run(["plan"])).toBe(0);
    expect(text(s)).toContain(`production runs ${HEAD.slice(0, 7)}`);
  });
});

describe("live data this tree does not contain", () => {
  test("production as it is today, with the acknowledged list, passes and plan says so", async () => {
    const s = await make();
    expect(await s.run(["plan"])).toBe(0);
    expect(text(s)).toContain("plan: live data: no unknown tables or columns (11 tables and 3 columns acknowledged)");
  });

  test("a live-only table whose name occurs in src/ passes (and so do its columns)", async () => {
    const s = await make();
    expect(s.fake.schema.tables.oauth1_consumers).toBeDefined();
    s.fake.schema.tables.ssf_inbox = ["stream_id", "issuer", "jti", "token_hash", "token", "state", "received_at"];
    expect(await s.run(["run"])).toBe(0);
  });

  test("an unknown table with rows refuses, naming it and its rows", async () => {
    const s = await make();
    s.fake.schema.tables.mystery_a = ["id"];
    s.fake.rows.mystery_a = 12;
    await expectRefused(s, ["run"], "table mystery_a (12 rows)");
    expect(text(s)).toContain("production holds data written by code this tree does not contain");
    expect(text(s)).toContain("acknowledged-live-data.txt");
  });

  test("an unknown table without rows refuses as well", async () => {
    const s = await make();
    s.fake.schema.tables.mystery_b = ["id"];
    s.fake.rows.mystery_b = 0;
    await expectRefused(s, ["run"], "table mystery_b (0 rows)");
  });

  test("an unknown column refuses, naming it", async () => {
    const s = await make();
    s.fake.schema.tables.user!.push("avatar");
    await expectRefused(s, ["run"], "column user.avatar (5 rows in the table)");
  });

  test("a column that exists for another table in src/ is still unknown on this one", async () => {
    const s = await make();
    s.fake.schema.tables.user!.push("visitor_digest");
    await expectRefused(s, ["run"], "column user.visitor_digest");
  });

  test("all of them are named in one refusal, and plan shows the same", async () => {
    const s = await make();
    s.fake.schema.tables.mystery_a = ["id"];
    s.fake.rows.mystery_a = 12;
    s.fake.schema.tables.user!.push("avatar");
    await expectRefused(s, ["plan"], /WOULD REFUSE: production holds data written by code this tree does not contain: table mystery_a \(12 rows\), column user\.avatar/);
  });

  test("an acknowledged table and an acknowledged column pass", async () => {
    const extra = `${ACKNOWLEDGED_TEXT}\nmystery_a | reviewed by hand | 2026-12-19\nuser.avatar | reviewed by hand | 2026-12-19\n`;
    const s = await make({ acknowledged: extra });
    s.fake.schema.tables.mystery_a = ["id"];
    s.fake.rows.mystery_a = 12;
    s.fake.schema.tables.user!.push("avatar");
    expect(await s.run(["run"])).toBe(0);
  });

  test("dropping one entry from the list makes production unacknowledged again", async () => {
    const without = ACKNOWLEDGED_TEXT.split("\n").filter((line) => !line.startsWith("public_invitations ")).join("\n");
    const s = await make({ acknowledged: without });
    await expectRefused(s, ["run"], "table public_invitations (1 row)");
  });

  test("an unreadable acknowledged list refuses", async () => {
    const s = await make({ acknowledged: "login_method_limits | | 2026-12-19" });
    await expectRefused(s, ["run"], "cannot check live data against the code");
  });

  test("the lineage and the live data are both checked, and both reasons are given", async () => {
    const s = await make();
    s.fake.removeMarks();
    s.fake.schema.tables.mystery_a = ["id"];
    expect(await s.run(["run"])).toBe(1);
    expect(text(s)).toContain("no lineage mark");
    expect(text(s)).toContain("table mystery_a");
    expect(s.fake.writes).toEqual([]);
  });

  test("compare still protects acknowledged tables against loss", async () => {
    const s = await make();
    await s.run(["snapshot", "--out", "a.json"]);
    s.fake.rows.public_invitations = 0;
    delete s.fake.schema.tables.login_method_limits;
    await s.run(["snapshot", "--out", "b.json"]);
    s.out.length = 0;
    expect(await s.run(["compare", join(s.cwd, "a.json"), join(s.cwd, "b.json")])).toBe(1);
    expect(text(s)).toContain("FAIL rows-decreased: public_invitations");
    expect(text(s)).toContain("FAIL table-gone: login_method_limits");
  });
});

describe("before any write", () => {
  test("every refusal above happened with no write, and the before snapshot is on disk when one is taken", async () => {
    const s = await make();
    s.fake.removeMarks();
    expect(await s.run(["run"])).toBe(1);
    expect(s.fake.writes).toEqual([]);
    expect(readdirSync(join(s.cwd, ".rollout")).some((name) => name.startsWith("before-"))).toBe(true);
  });
});

describe("optional secrets that work only together", () => {
  test("half of the notification pair live refuses the rollout; neither, or both, pass", async () => {
    const s = await make();
    expect(await s.run(["plan"])).toBe(0);
    s.fake.secrets.add("WEB_PUSH_VAPID_PUBLIC_KEY");
    s.out.length = 0;
    await expectRefused(s, ["plan"], "secret WEB_PUSH_VAPID_PRIVATE_KEY is missing: WEB_PUSH_VAPID_PUBLIC_KEY and WEB_PUSH_VAPID_PRIVATE_KEY work only together");
    s.fake.secrets.add("WEB_PUSH_VAPID_PRIVATE_KEY");
    s.out.length = 0;
    expect(await s.run(["plan"])).toBe(0);
  });
});
