import { afterAll, expect, test } from "bun:test";
import { startApp } from "./oidc-harness";

const app = await startApp();
afterAll(() => app.sqlite.close());
const client = await app.makeApp("wiki", "https://wiki.example.com/callback");
const basic = (secret: string) => `Basic ${btoa(`${encodeURIComponent(client.clientId)}:${encodeURIComponent(secret)}`)}`;
const revoke = (form: Record<string, string>, secret = client.clientSecret!) =>
  app.call("/api/auth/oauth2/revoke", new URLSearchParams(form).toString(), { "Content-Type": "application/x-www-form-urlencoded", Authorization: basic(secret) });

test("a token that is not there any more is revoked as asked; a wrong request or client is still an error", async () => {
  for (const token of ["gone", "a.b.c"]) {
    for (const hint of [{}, { token_type_hint: "access_token" }, { token_type_hint: "refresh_token" }]) {
      expect((await revoke({ token, ...hint })).status).toBe(200);
    }
  }
  expect((await revoke({})).status).toBe(400);
  const stranger = await revoke({ token: "gone" }, "wrong");
  expect(stranger.status).toBe(401);
  expect(await stranger.json()).toMatchObject({ error: "invalid_client" });
});
