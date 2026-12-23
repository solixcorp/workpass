import { describe, expect, test } from "bun:test";
import { ApiError } from "../../web/src/lib/api";
import { ownVaultBody, ownVaultFailure, ownVaultForbidden, swaAppId, swaOpenAddress, swaSite } from "../../web/src/lib/swa-own";
import { SWA_DEFAULT_SELECTORS, swaVaultDraft } from "../../web/src/lib/swa-vault";

const stored = { configured: true, username: "kim", hasPassword: true, ...SWA_DEFAULT_SELECTORS, allowUserOverride: true, updatedAt: null };

describe("own sign-in data for a site", () => {
  test("only SWA apps with an address have a site", () => {
    expect(swaSite({ protocol: "swa", launchUrl: "https://shop.example.com/login?x=1" })).toBe("https://shop.example.com");
    expect(swaSite({ protocol: "saml", launchUrl: "https://shop.example.com/" })).toBeNull();
    expect(swaSite({ protocol: "swa", launchUrl: null })).toBeNull();
    expect(swaSite({ protocol: "swa", launchUrl: "/relative" })).toBeNull();
  });

  test("the app's id comes from a redeemed grant", async () => {
    const calls: unknown[] = [];
    const call = async (path: string, init?: RequestInit) => {
      calls.push([path, init?.method, JSON.parse(String(init?.body))]);
      return path.endsWith("grants") ? { nonce: "n1" } : { attestation: { application: { id: "app-1" } } };
    };
    expect(await swaAppId("https://shop.example.com", call as never)).toBe("app-1");
    expect(calls).toEqual([
      ["/api/swa/grants", "POST", { origin: "https://shop.example.com" }],
      ["/api/swa/exchange", "POST", { nonce: "n1" }],
    ]);
  });

  test("an unchanged password is left out, and so is what only an administrator sets", () => {
    expect(ownVaultBody(swaVaultDraft(stored), stored)).toEqual({ username: "kim" });
    expect(ownVaultBody({ ...swaVaultDraft(stored), password: "new" }, stored)).toEqual({ username: "kim", password: "new" });
    const empty = { ...stored, configured: false, username: "", hasPassword: false };
    expect(() => ownVaultBody({ ...swaVaultDraft(empty), username: "kim" }, empty)).toThrow("비밀번호");
  });

  test("the extension finds the grant in the address", () => {
    const address = swaOpenAddress("https://shop.example.com/login?x=1#old", "a/b+c");
    expect(address).toBe("https://shop.example.com/login?x=1#wp_swa_grant=a%2Fb%2Bc");
    // The pattern of src/swa/extension-bundle.ts.
    expect(decodeURIComponent(new URL(address).hash.match(/(?:^#|&)wp_swa_grant=([^&]*)/)![1]!)).toBe("a/b+c");
  });

  test("a refusal by the administrator is told apart from a fault", () => {
    expect(ownVaultForbidden(new ApiError(403, "", null))).toBeTrue();
    expect(ownVaultForbidden(new ApiError(404, "", null))).toBeFalse();
    expect(ownVaultFailure(new ApiError(403, "", null))).toContain("관리자");
    expect(ownVaultFailure(new Error("x"))).toContain("다시 시도");
  });
});
