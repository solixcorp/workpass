import { expect, test } from "bun:test";

const EXACT = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

/** Packages that live in this repository (root `workspaces`), by name. */
async function workspaceNames(): Promise<Set<string>> {
  const root = await Bun.file("package.json").json();
  const names = new Set<string>();
  for (const dir of (root.workspaces ?? []) as string[]) {
    const manifest = Bun.file(`${dir}/package.json`);
    if (await manifest.exists()) names.add((await manifest.json()).name);
  }
  return names;
}

test("workspace dependencies use exact versions", async () => {
  // A `workspace:*` link to a package in this repository cannot float to a registry release, so it
  // counts as pinned; the same specifier for any other name is rejected.
  const local = await workspaceNames();
  for (const path of ["package.json", "web/package.json"]) {
    const manifest = await Bun.file(path).json();
    for (const [name, version] of Object.entries({ ...manifest.dependencies, ...manifest.devDependencies })) {
      if (version === "workspace:*" && local.has(name)) continue;
      expect(version).toMatch(EXACT);
    }
  }
});
