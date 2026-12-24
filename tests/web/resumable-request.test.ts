import { expect, test } from "bun:test";
import { resumableRequest } from "../../web/src/lib/authorize-url";

test("a check goes on with an authorization request of this site and nothing else", () => {
  for (const own of ["/api/auth/oauth2/authorize?client_id=a", "/oauth2/partner-api/authorize?client_id=a&x=%2F"]) expect(resumableRequest(own)).toBe(own);
  for (const other of [
    undefined, "", "/", "/api/auth/oauth2/authorize", "//evil.test/oauth2/a/authorize?x", "https://evil.test/oauth2/a/authorize?x",
    "/oauth2/../evil/authorize?x", "/oauth2/a/b/authorize?x", "/oauth2//evil.test/authorize?x", "/\\evil.test/authorize?x", "/api/auth/sign-out?x",
    `/oauth2/a/authorize?${"x".repeat(8192)}`,
  ]) expect(resumableRequest(other)).toBeNull();
});
