/**
 * The password policy's HIBP range lookup asks for padding with the
 * documented header and never counts a zero-count padding entry as exposure.
 *
 * `bun test tests/policies/hibp-padding.test.ts`
 */

import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { hibpExposureCount } from "../../src/policies/password";

async function suffixOf(password: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(password));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("").toUpperCase().slice(5);
}

describe("HIBP range lookup", () => {
  let spy: ReturnType<typeof spyOn> | null = null;
  afterEach(() => { spy?.mockRestore(); spy = null; });

  test("sends Add-Padding: true and reads the matching count", async () => {
    const suffix = await suffixOf("breached-password");
    let sent: Headers | null = null;
    spy = spyOn(globalThis, "fetch").mockImplementation((async (_input: unknown, init?: RequestInit) => {
      sent = new Headers(init?.headers);
      return new Response(`0000000000000000000000000000000000A:0\r\n${suffix}:42\r\n`);
    }) as typeof fetch);
    expect(await hibpExposureCount("breached-password")).toBe(42);
    expect(sent!.get("Add-Padding")).toBe("true");
  });

  test("a zero-count padding entry for the same suffix is not an exposure", async () => {
    const suffix = await suffixOf("padded-only");
    spy = spyOn(globalThis, "fetch").mockImplementation((async () =>
      new Response(`${suffix.toLowerCase()}:0\r\nFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:3\r\n`)) as typeof fetch);
    expect(await hibpExposureCount("padded-only")).toBe(0);
  });
});
