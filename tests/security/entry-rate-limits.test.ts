import { beforeAll, beforeEach, expect, test } from "bun:test";
import { harness } from "./hardening-harness";

const h = harness({ OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))) });
const from = (ip: string) => ({ "cf-connecting-ip": ip });
beforeAll(async () => { await h.setup(); });
beforeEach(async () => { await h.db.prepare("DELETE FROM fingerprint_lookup_limits").run(); });
/** As many requests as were counted for this address already. */
const spend = (count: number) => h.db.prepare("UPDATE fingerprint_lookup_limits SET request_count = ?").bind(count).run();

test("starting over shares the sign-in's limit per address", async () => {
  const cancel = (ip: string) => h.browser().call("/idp/idx/cancel", { method: "POST", body: {}, headers: from(ip) });
  expect((await cancel("198.51.100.1")).status).toBe(200);
  await spend(60);
  const over = await cancel("198.51.100.1");
  expect([over.status, Number(over.headers.get("retry-after")) > 0]).toEqual([429, true]);
  expect((await cancel("198.51.100.2")).status).toBe(200);
});

test("looking up who signs an address in is limited, over both kinds together", async () => {
  const look = (kind: string, ip: string) => h.browser().call(`/api/federation/${kind}lookup?email=a%40b.test`, { headers: from(ip) });
  for (const kind of ["", "saml/"]) expect((await look(kind, "198.51.100.1")).status).toBe(200);
  await spend(240);
  for (const kind of ["", "saml/"]) {
    const over = await look(kind, "198.51.100.1");
    expect([over.status, Number(over.headers.get("retry-after")) > 0]).toEqual([429, true]);
  }
  expect((await look("", "198.51.100.2")).status).toBe(200);
});
