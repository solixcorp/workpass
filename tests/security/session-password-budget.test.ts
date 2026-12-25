import { beforeAll, expect, test } from "bun:test";
import { KE2, OpaqueClient, RegistrationRequest, ScryptMemHardFn } from "@cloudflare/opaque-ts";
import { base64Decode, base64Encode, opaqueConfig, opaqueServer } from "../../src/auth/opaque";
import { PASSWORD_TRY_LIMIT, storeCredentialRecord } from "../../src/auth/opaque-routes";
import { harness, ORIGIN, PASSWORD } from "./hardening-harness";

/** Password proofs from a signed-in session share one per-account budget, apart from sign-in. */

const h = harness({ OPAQUE_MASTER_KEY: btoa(String.fromCharCode(...new Uint8Array(32).fill(5))) });
const config = opaqueConfig();
const EMAIL = "budget@company.test";
let userId = "";
const session = h.browser();

beforeAll(async () => {
  await h.setup("budgetadmin");
  const created = await h.admin.call("/api/auth/admin/create-user", {
    method: "POST", body: { email: EMAIL, name: "budget", password: PASSWORD, data: { username: "budgetmember" } },
  });
  expect(created.status).toBe(200);
  userId = ((await created.json()) as { user: { id: string } }).user.id;
  // Enrolling OPAQUE retires the bootstrap password, so sign in first.
  expect((await session.signIn("budgetmember")).status).toBe(200);
  const client = new OpaqueClient(config, ScryptMemHardFn);
  const request = await client.registerInit(PASSWORD);
  if (request instanceof Error) throw request;
  const { server } = await opaqueServer(h.env);
  const response = await server.registerInit(RegistrationRequest.deserialize(config, request.serialize()), EMAIL);
  if (response instanceof Error) throw response;
  const record = await client.registerFinish(response, ORIGIN, EMAIL);
  if (record instanceof Error) throw record;
  await storeCredentialRecord(h.env, userId, EMAIL, Uint8Array.from(record.record.serialize()));
});

async function ke1(password: string) {
  const client = new OpaqueClient(config, ScryptMemHardFn);
  const message = await client.authInit(password);
  if (message instanceof Error) throw message;
  return { client, wire: base64Encode(Uint8Array.from(message.serialize())) };
}

test("a session's password guesses across the gate and password change stop at the sign-in budget", async () => {
  const guess = async (path: string, i: number) => session.call(path, { method: "POST", body: { ke1: (await ke1(`guess-${i}`)).wire } });
  for (let i = 0; i < PASSWORD_TRY_LIMIT; i++) {
    expect((await guess(i % 2 ? "/api/me/password/verify-start" : "/api/mfa/gate/password/start", i)).status).toBe(200);
  }
  for (const path of ["/api/mfa/gate/password/start", "/api/me/password/verify-start"]) {
    const refused = await guess(path, 99);
    expect(refused.status).toBe(429);
    expect(Number(refused.headers.get("Retry-After"))).toBeGreaterThan(0);
    expect(await refused.json()).toMatchObject({ code: "password_tries_exceeded" });
  }

  // Anonymous sign-in keeps its own budgets: the owner still signs in.
  const owner = await ke1(PASSWORD);
  const anonymous = h.browser();
  const started = await anonymous.call("/api/opaque/auth/start", { method: "POST", body: { username: EMAIL, ke1: owner.wire } });
  expect(started.status).toBe(200);
  const login = await started.json() as { ke2: string; serverIdentity: string; transcriptId: string };
  const done = await owner.client.authFinish(KE2.deserialize(config, Array.from(base64Decode(login.ke2))), login.serverIdentity, EMAIL);
  if (done instanceof Error) throw done;
  expect((await anonymous.call("/api/opaque/auth/finish", { method: "POST", body: {
    username: EMAIL, transcriptId: login.transcriptId, ke3: base64Encode(Uint8Array.from(done.ke3.serialize())),
  } })).status).toBe(200);

  // Once the window has passed, the right password is accepted and clears the count.
  await h.db.prepare("UPDATE fingerprint_lookup_limits SET window_start = 0 WHERE budget_key LIKE 'session_password_try:%'").run();
  const proof = await ke1(PASSWORD);
  const start = await session.call("/api/mfa/gate/password/start", { method: "POST", body: { ke1: proof.wire } });
  expect(start.status).toBe(200);
  const gate = await start.json() as { ke2: string; serverIdentity: string; credentialIdentifier: string; transcriptId: string };
  const finished = await proof.client.authFinish(KE2.deserialize(config, Array.from(base64Decode(gate.ke2))), gate.serverIdentity, gate.credentialIdentifier);
  if (finished instanceof Error) throw finished;
  expect((await session.call("/api/mfa/gate/password/finish", { method: "POST", body: {
    transcriptId: gate.transcriptId, ke3: base64Encode(Uint8Array.from(finished.ke3.serialize())),
  } })).status).toBe(200);
  expect(await h.db.prepare("SELECT 1 FROM fingerprint_lookup_limits WHERE budget_key LIKE 'session_password_try:%'").first()).toBeNull();
}, 60_000);
