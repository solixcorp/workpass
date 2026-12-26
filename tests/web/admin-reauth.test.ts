import { afterEach, describe, expect, test } from "bun:test";
import { ADMIN_REAUTH_TEXT, adminReauth, clearAdminReauth, isAdminReauth, noticeAdminReauth, returnAfterReauth, returnPath } from "../../web/src/lib/admin-reauth";
import { ApiError, noticeRefusal } from "../../web/src/lib/api";
import { ADMIN_REAUTH_CODE, ADMIN_REAUTH_HOURS } from "../../src/security/session-trust-contract";

const at = (pathname: string, search = "", hash = "") => ({ pathname, search, hash });
const refusal = { error: "Recent sign-in required", code: ADMIN_REAUTH_CODE };

afterEach(() => clearAdminReauth());

describe("the admin screens asking for a newer sign-in", () => {
  test("only a 403 with the code is meant", () => {
    expect(isAdminReauth(403, refusal)).toBeTrue();
    for (const [status, body] of [[403, { code: "forbidden" }], [403, null], [401, refusal], [500, refusal], [403, "admin_reauth_required"]] as const) {
      expect(isAdminReauth(status, body)).toBeFalse();
    }
  });

  test("the text says the hours of the contract", () => {
    expect(ADMIN_REAUTH_TEXT).toBe(`관리자 화면은 로그인한 지 ${ADMIN_REAUTH_HOURS}시간이 지나면 다시 로그인해야 해요.`);
  });

  test("a page that fails with many requests raises one screen, for the page it was on", () => {
    expect(noticeAdminReauth(403, refusal, at("/admin/settings", "?section=sign-in", "#a"))).toBeTrue();
    const first = adminReauth();
    expect(first).toEqual({ path: "/admin/settings?section=sign-in#a" });
    noticeAdminReauth(403, refusal, at("/admin/users"));
    noticeAdminReauth(403, refusal, at("/admin/audit"));
    expect(adminReauth()).toBe(first);
    clearAdminReauth();
    expect(adminReauth()).toBeNull();
  });

  test("a request of the sidebar from a page that is no admin page raises nothing", () => {
    expect(noticeAdminReauth(403, refusal, at("/"))).toBeTrue();
    expect(noticeAdminReauth(403, refusal, at("/administrators"))).toBeTrue();
    expect(adminReauth()).toBeNull();
    expect(noticeAdminReauth(403, { code: "forbidden" }, at("/admin"))).toBeFalse();
    expect(adminReauth()).toBeNull();
  });

  test("only a path of this site is come back to", () => {
    expect(returnPath("/admin/users?x=1")).toBe("/admin/users?x=1");
    for (const bad of ["//evil.test/admin", "/\\evil.test", "https://evil.test/admin", "admin", "/admin\n", ""]) expect(returnPath(bad)).toBeNull();
    expect(returnAfterReauth(at("/admin"))).toBe("/admin");
    expect(returnAfterReauth(at("/security"))).toBeNull();
  });

  test("an answer that went through the api is noticed, and its message is Korean", () => {
    (globalThis as { window?: unknown }).window = { location: at("/admin/groups") };
    try {
      noticeRefusal(403, refusal);
      expect(adminReauth()).toEqual({ path: "/admin/groups" });
    } finally {
      delete (globalThis as { window?: unknown }).window;
    }
    expect(new ApiError(403, ADMIN_REAUTH_TEXT, refusal).message).not.toMatch(/[A-Za-z]/);
  });
});
