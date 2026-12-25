import { describe, expect, test } from "bun:test";
import {
  cleanupCibaRequests, consumeCibaRequest, createCibaRequest, decideCibaRequest,
  listPendingCibaRequests, loadCibaRequest, normalizeBindingMessage, numberChoices, sha256Hex,
} from "../../src/oauth/ciba";
import type { Env } from "../../src/env";
import { createTestD1 } from "../test-d1";
import { addApprovalDevice } from "./ciba-device";

/** Approving as the person on their approval device ("phone-<user>", added by env()). */
const by = (userId: string, number: string, sessionToken = `token-${userId}`) => ({ number, deviceId: `phone-${userId}`, sessionToken, answering: "phone" as const });

async function env(): Promise<Env> {
  const testD1 = createTestD1();
  const e = { DB: testD1.db, AUTH_BASE_URL: "https://auth.example.test" } as unknown as Env;
  const { ensureApplicationTables } = await import("../../src/db/schema");
  await ensureApplicationTables(e);
  for (const user of ["u1", "u2"]) await addApprovalDevice(e, user, `phone-${user}`);
  return e;
}

describe("ciba request store", () => {
  test("roundtrips the request and sanitizes the binding message", async () => {
    expect(normalizeBindingMessage("Transfer €10\u0007 to ops")).toBe("Transfer €10 to ops");
    expect(normalizeBindingMessage("x".repeat(300)).length).toBe(128);
    const e = await env();
    const issued = await createCibaRequest(e, {
      clientId: "cli-1", userId: "u1", scopes: ["openid"], bindingMessage: "login from CLI",
    });
    expect(issued.expiresInSeconds).toBe(300);
    const request = await loadCibaRequest(e, issued.authReqId);
    expect(request?.status).toBe("pending");
    expect(request?.bindingMessage).toBe("login from CLI");
    expect(request?.userId).toBe("u1");
    // The auth_req_id is stored hashed: a forged value resolves to nothing.
    expect(await loadCibaRequest(e, "forged-auth-req-id-value")).toBeNull();
  });

  test("approves once, consumes once; denied requests leave the pending list", async () => {
    const e = await env();
    const first = await createCibaRequest(e, { clientId: "cli-1", userId: "u1", scopes: ["openid", "email"], bindingMessage: "" });
    const pending = await listPendingCibaRequests(e, "u1");
    // The user surface only ever sees the hashed request id.
    expect(pending.map((request) => request.id)).toEqual([await sha256Hex(first.authReqId)]);
    expect(await decideCibaRequest(e, pending[0]!.id, "u1", by("u1", first.verificationNumber), "sess-1")).toBe("approved");
    expect((await listPendingCibaRequests(e, "u1")).length).toBe(0);
    expect(await consumeCibaRequest(e, first.authReqId)).toBe(true);
    expect(await consumeCibaRequest(e, first.authReqId)).toBe(false);
    const denied = await createCibaRequest(e, { clientId: "cli-1", userId: "u1", scopes: ["openid"], bindingMessage: "" });
    expect(await decideCibaRequest(e, await sha256Hex(denied.authReqId), "u1", null, "sess-1")).toBe("denied");
    expect(await consumeCibaRequest(e, denied.authReqId)).toBe(false);
    // Only the owning user decides; a decided row cannot be re-decided.
    expect(await decideCibaRequest(e, await sha256Hex(denied.authReqId), "u2", by("u2", denied.verificationNumber), "sess-2")).toBeNull();
    expect(await decideCibaRequest(e, await sha256Hex(denied.authReqId), "u1", by("u1", denied.verificationNumber), "sess-1")).toBeNull();
  });

  test("one wrong number ends the request, and a request without a number is only ever denied", async () => {
    const e = await env();
    const start = () => createCibaRequest(e, { clientId: "cli-1", userId: "u1", scopes: ["openid"], bindingMessage: "" });
    const request = await start();
    const id = await sha256Hex(request.authReqId);
    expect(request.verificationNumber).toMatch(/^[1-9][0-9]$/);
    // The page gets three numbers, the app's among them, and nothing that says which.
    const [listed] = await listPendingCibaRequests(e, "u1");
    expect(listed!.numberOptions).toContain(request.verificationNumber);
    expect(JSON.stringify(listed)).not.toContain("erification");
    const decoy = listed!.numberOptions!.find((number) => number !== request.verificationNumber)!;
    expect(await decideCibaRequest(e, id, "u1", by("u1", decoy), "sess-1")).toBe("denied");
    expect(await decideCibaRequest(e, id, "u1", by("u1", request.verificationNumber), "sess-1")).toBeNull();
    expect(await consumeCibaRequest(e, request.authReqId)).toBe(false);

    // Every choice sent at once: the first one decides.
    const raced = await start(), racedId = await sha256Hex(raced.authReqId);
    const options = (await listPendingCibaRequests(e, "u1")).find((item) => item.id === racedId)!.numberOptions!;
    const answers = await Promise.all([...options, ...options].map((number) => decideCibaRequest(e, racedId, "u1", by("u1", number), "sess-1")));
    expect(answers.filter((answer) => answer !== null)).toHaveLength(1);

    // A number that was not offered changes nothing.
    const offered = await start(), offeredId = await sha256Hex(offered.authReqId);
    const shown = (await listPendingCibaRequests(e, "u1")).find((item) => item.id === offeredId)!.numberOptions!;
    const outside = ["10", "11", "12", "13"].find((number) => !shown.includes(number))!;
    expect(await decideCibaRequest(e, offeredId, "u1", by("u1", outside), "sess-1")).toBeNull();
    expect((await loadCibaRequest(e, offered.authReqId))?.status).toBe("pending");

    // A request stored without the number, or without the choices (an older release), can only be denied.
    for (const column of ["verification_number", "number_options"]) {
      const old = await start(), oldId = await sha256Hex(old.authReqId);
      await e.DB.prepare(`UPDATE oauth_ciba_requests SET ${column} = NULL WHERE auth_req_id_hash = ?`).bind(oldId).run();
      expect(await decideCibaRequest(e, oldId, "u1", by("u1", old.verificationNumber), "sess-1")).toBeNull();
      expect((await loadCibaRequest(e, old.authReqId))?.status).toBe("pending");
      expect(await decideCibaRequest(e, oldId, "u1", null, "sess-1")).toBe("denied");
    }
  });

  test("the deciding statement itself requires the device and a session that owes no second factor", async () => {
    const e = await env();
    const start = async () => {
      const request = await createCibaRequest(e, { clientId: "cli-x", userId: "u1", scopes: ["openid"], bindingMessage: "" });
      return { request, id: await sha256Hex(request.authReqId) };
    };
    const pendingStatus = async (authReqId: string) => (await loadCibaRequest(e, authReqId))?.status;

    // Another user's device, and an unknown one.
    const foreign = await start();
    expect(await decideCibaRequest(e, foreign.id, "u1", { ...by("u1", foreign.request.verificationNumber), deviceId: "phone-u2" }, "sess-1")).toBeNull();
    expect(await decideCibaRequest(e, foreign.id, "u1", { ...by("u1", foreign.request.verificationNumber), deviceId: "nope" }, "sess-1")).toBeNull();
    expect(await pendingStatus(foreign.request.authReqId)).toBe("pending");

    // A session with an unanswered step-up.
    const owed = await start();
    await e.DB.prepare(`INSERT INTO session_step_up_requirements (session_token, user_id, reasons, request_path, created_at, challenge_expires_at)
      VALUES ('token-u1', 'u1', '[]', '/login', ?, ?)`).bind(new Date().toISOString(), new Date(Date.now() + 600_000).toISOString()).run();
    expect(await decideCibaRequest(e, owed.id, "u1", by("u1", owed.request.verificationNumber), "sess-1")).toBeNull();
    expect(await pendingStatus(owed.request.authReqId)).toBe("pending");
    await e.DB.prepare("UPDATE session_step_up_requirements SET satisfied_at = ? WHERE session_token = 'token-u1'").bind(new Date().toISOString()).run();
    expect(await decideCibaRequest(e, owed.id, "u1", by("u1", owed.request.verificationNumber), "sess-1")).toBe("approved");

    // A revoked device, also for a wrong number.
    const revoked = await start();
    await e.DB.prepare("UPDATE mfa_push_devices SET revoked_at = ? WHERE id = 'phone-u1'").bind(new Date().toISOString()).run();
    expect(await decideCibaRequest(e, revoked.id, "u1", by("u1", revoked.request.verificationNumber), "sess-1")).toBeNull();
    const decoy = (await listPendingCibaRequests(e, "u1")).find((item) => item.id === revoked.id)!.numberOptions!.find((n) => n !== revoked.request.verificationNumber)!;
    expect(await decideCibaRequest(e, revoked.id, "u1", by("u1", decoy), "sess-1")).toBeNull();
    expect(await pendingStatus(revoked.request.authReqId)).toBe("pending");
    // Turning it down needs none of it.
    expect(await decideCibaRequest(e, revoked.id, "u1", null, "sess-1")).toBe("denied");
  });

  test("three different numbers, the app's at any place, decoys and the app's alike in what they are", () => {
    const rounds = 30_000;
    const place = [0, 0, 0];
    const seen = new Map<string, number>();
    for (let round = 0; round < rounds; round += 1) {
      const correct = String(10 + (round % 90));
      const choices = numberChoices(correct);
      expect(choices).toHaveLength(3);
      expect(new Set(choices).size).toBe(3);
      for (const choice of choices) {
        expect(choice).toMatch(/^[1-9][0-9]$/);
        if (choice !== correct) seen.set(choice, (seen.get(choice) ?? 0) + 1);
      }
      place[choices.indexOf(correct)]! += 1;
    }
    // Each place a third of the time (5 standard deviations is about ±410 here).
    for (const count of place) expect(Math.abs(count - rounds / 3)).toBeLessThan(500);
    // Decoys cover the whole range evenly: 60,000 over 90 values, about 667 each.
    expect(seen.size).toBe(90);
    for (const count of seen.values()) expect(Math.abs(count - (rounds * 2) / 90)).toBeLessThan(150);
  });

  test("the choices are stored with the request and stay the same", async () => {
    const e = await env();
    const request = await createCibaRequest(e, { clientId: "cli-1", userId: "u1", scopes: ["openid"], bindingMessage: "" });
    const first = (await listPendingCibaRequests(e, "u1"))[0]!.numberOptions;
    const again = (await listPendingCibaRequests(e, "u1"))[0]!.numberOptions;
    expect(again).toEqual(first);
    expect((await loadCibaRequest(e, request.authReqId))?.numberOptions).toEqual(first);
    expect(first).toContain(request.verificationNumber);
  });

  test("caps pending requests per (client, user) and frees the slot after a decision", async () => {
    const e = await env();
    for (let index = 0; index < 5; index += 1) {
      await createCibaRequest(e, { clientId: "cli-1", userId: "u1", scopes: ["openid"], bindingMessage: "" });
    }
    await expect(createCibaRequest(e, { clientId: "cli-1", userId: "u1", scopes: ["openid"], bindingMessage: "" }))
      .rejects.toThrow("user_cap_reached");
    // One client filling its quota does not lock the user out of other apps.
    const elsewhere = await createCibaRequest(e, { clientId: "cli-x", userId: "u1", scopes: ["openid"], bindingMessage: "" });
    expect(await listPendingCibaRequests(e, "u1")).toHaveLength(6);
    expect(await decideCibaRequest(e, await sha256Hex(elsewhere.authReqId), "u1", by("u1", elsewhere.verificationNumber), "sess-1")).toBe("approved");
    const other = await createCibaRequest(e, { clientId: "cli-1", userId: "u2", scopes: ["openid"], bindingMessage: "" });
    expect(await decideCibaRequest(e, await sha256Hex(other.authReqId), "u2", by("u2", other.verificationNumber), "sess-2")).toBe("approved");
    // Denying one frees u1's slot with cli-1.
    const first = (await listPendingCibaRequests(e, "u1"))[0]!;
    expect(await decideCibaRequest(e, first.id, "u1", null, "sess-1")).toBe("denied");
    await expect(createCibaRequest(e, { clientId: "cli-1", userId: "u1", scopes: ["openid"], bindingMessage: "" }))
      .resolves.toBeDefined();
  });

  test("expired and decided requests are cleaned up", async () => {
    const e = await env();
    const now = Date.now();
    const expired = await createCibaRequest(e, { clientId: "cli-1", userId: "u1", scopes: ["openid"], bindingMessage: "" });
    await e.DB.prepare("UPDATE oauth_ciba_requests SET expires_at = ? WHERE auth_req_id_hash = ?")
      .bind(now - 1000, await sha256Hex(expired.authReqId)).run();
    const denied = await createCibaRequest(e, { clientId: "cli-1", userId: "u2", scopes: ["openid"], bindingMessage: "" });
    await decideCibaRequest(e, await sha256Hex(denied.authReqId), "u2", null, "sess-2");
    expect(await cleanupCibaRequests(e, new Date(now))).toBe(2);
    const remaining = await e.DB.prepare("SELECT COUNT(*) AS c FROM oauth_ciba_requests").first<{ c: number }>();
    expect(remaining?.c).toBe(0);
  });

  test("concurrent issuance atomically caps one user per client", async () => {
    const e = await env();
    const results = await Promise.allSettled(Array.from({ length: 10 }, () => createCibaRequest(e, {
      clientId: "cli-1", userId: "u1", scopes: ["openid"], bindingMessage: "",
    })));
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(5);
    expect(results.filter((r) => r.status === "rejected")).toHaveLength(5);
    expect(await e.DB.prepare("SELECT COUNT(*) AS c FROM oauth_ciba_requests").first("c")).toBe(5);
  });

  test("concurrent issuance atomically caps one client across users", async () => {
    const e = await env();
    const results = await Promise.allSettled(Array.from({ length: 30 }, (_, i) => createCibaRequest(e, {
      clientId: "cli-1", userId: `u-${i}`, scopes: ["openid"], bindingMessage: "",
    })));
    expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(20);
    expect(results.filter((r) => r.status === "rejected")).toHaveLength(10);
    await expect(createCibaRequest(e, { clientId: "cli-1", userId: "another-user", scopes: [], bindingMessage: "" }))
      .rejects.toThrow("ciba_client_cap_reached");
    expect(await e.DB.prepare("SELECT COUNT(*) AS c FROM oauth_ciba_requests").first("c")).toBe(20);
  });

  test("expired requests leave pending lists and free both quotas before cleanup", async () => {
    const e = await env();
    for (let i = 0; i < 20; i++) await createCibaRequest(e, {
      clientId: "cli-1", userId: `u-${Math.floor(i / 5)}`, scopes: [], bindingMessage: "",
    });
    await e.DB.prepare("UPDATE oauth_ciba_requests SET expires_at = ?").bind(Date.now() - 1000).run();
    expect(await listPendingCibaRequests(e, "u-0")).toEqual([]);
    await expect(createCibaRequest(e, { clientId: "cli-1", userId: "u-0", scopes: [], bindingMessage: "" }))
      .resolves.toBeDefined();
    expect(await listPendingCibaRequests(e, "u-0")).toHaveLength(1);
    expect(await e.DB.prepare("SELECT COUNT(*) AS c FROM oauth_ciba_requests").first("c")).toBe(21);
  });
});
