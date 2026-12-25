import { describe, expect, test } from "bun:test";
import { approvalMethodStatus, parseMethod, type Method } from "../../web/src/lib/integrations";
import { applicationProblems, clientTypeOf, createApplication, emptyApplication } from "../../web/src/lib/new-application";
import { oidcBody } from "../../web/src/lib/oidc-client";

describe("adding an app that is approved on another device", () => {
  test("a device app is public unless the administrator chooses to keep a secret", () => {
    const kind = clientTypeOf("device_code");
    expect(kind).toBe("native");
    const draft = emptyApplication(kind, "device_code");
    expect(oidcBody(kind, draft.oidc)).toMatchObject({
      grants: ["device_code"], redirectUris: [], scopes: ["openid", "profile", "email"], tokenEndpointAuthMethod: undefined,
    });
    const confidential = clientTypeOf("device_code", "web");
    expect(oidcBody(confidential, draft.oidc).tokenEndpointAuthMethod).toBe("client_secret_basic");
  });

  test("the actual creation request registers a device-only grant with optional refresh", async () => {
    const method: Method = "device_code";
    const type = clientTypeOf(method);
    const draft = { ...emptyApplication(type, method), slug: "cli", name: "터미널 도구" };
    draft.oidc.grants.push("refresh_token");
    expect(applicationProblems(method, type, draft)).toEqual([]);
    const calls: Record<string, unknown> = {};
    await createApplication(method, type, draft, {
      mayClearRules: true,
      call: async <T>(path: string, init?: RequestInit) => {
        if (typeof init?.body === "string") calls[path] = JSON.parse(init.body);
        return { client: { clientId: "cli" }, clientSecret: null } as T;
      },
    });
    expect(calls["/api/admin/oidc-clients"]).toMatchObject({ applicationType: "native", grants: ["device_code", "refresh_token"], redirectUris: [] });
    expect(calls["/api/admin/applications"]).toMatchObject({ protocol: "oidc", binding: "cli" });
  });

  test("phone approval requires a confidential app and no redirect", () => {
    const type = clientTypeOf("ciba", "native");
    expect(type).toBe("web");
    expect(oidcBody(type, emptyApplication(type, "ciba").oidc)).toMatchObject({
      grants: ["ciba"], redirectUris: [], tokenEndpointAuthMethod: "client_secret_basic",
    });
  });

  test("both method choices remain visible when discovery omits their endpoints", () => {
    const document = { issuer: "https://auth.example.test/api/auth" };
    expect(parseMethod("device_code")).toBe("device_code");
    expect(parseMethod("ciba")).toBe("ciba");
    expect(approvalMethodStatus("device_code", document)).toContain("꺼져 있어요");
    expect(approvalMethodStatus("ciba", document)).toContain("꺼져 있어요");
    expect(approvalMethodStatus("device_code", undefined)).toContain("확인 중");
    expect(approvalMethodStatus("device_code", document, true)).toContain("확인하지 못했어요");
    const enabled = { ...document, device_authorization_endpoint: `${document.issuer}/oauth2/device/authorize` };
    expect(approvalMethodStatus("device_code", enabled)).toBeNull();
    expect(approvalMethodStatus("ciba", enabled)).toContain("꺼져 있어요");
  });
});
