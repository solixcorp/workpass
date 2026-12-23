import { describe, expect, test } from "bun:test";
import { ApiError } from "../../web/src/lib/api";
import { fileBase, issueRequest, needsSecondFactor, sshCommand, ttlMinutes } from "../../web/src/lib/pam-access";

const ssh = { slug: "web-1", protocol: "ssh" as const, hostname: "web-1.example.com", port: 22 };
const rdp = { slug: "win-1", protocol: "rdp" as const, hostname: "win-1.example.com", port: 3389 };

describe("server access", () => {
  test("what is asked for", () => {
    expect(issueRequest(ssh, "deploy", " ecdsa-sha2-nistp256 AAAA \n", 15)).toEqual({
      path: "/api/pam/ssh/certificates",
      body: { targetSlug: "web-1", publicKey: "ecdsa-sha2-nistp256 AAAA", principals: ["deploy"], ttlSeconds: 900 },
    });
    expect(issueRequest(rdp, "CORP\\kim", "", 1)).toEqual({ path: "/api/pam/rdp/tickets", body: { targetSlug: "win-1", principal: "CORP\\kim" } });
  });

  test("only whole minutes the server allows", () => {
    expect(ttlMinutes("30", 30)).toBe(30);
    for (const typed of ["", " ", "0", "31", "1.5", "x"]) expect(ttlMinutes(typed, 30)).toBeNull();
  });

  test("a missing second factor is told apart from a missing right", () => {
    expect(needsSecondFactor(new ApiError(403, "Additional verification is required", null))).toBeTrue();
    expect(needsSecondFactor(new ApiError(403, "Access to this target is forbidden", null))).toBeFalse();
    expect(needsSecondFactor(null)).toBeFalse();
  });

  test("the command to type", () => {
    const base = fileBase(ssh.slug, 7);
    expect(sshCommand(ssh, "deploy", base, true)).toBe("ssh -i web-1-7.pem -o CertificateFile=web-1-7-cert.pub -p 22 -l deploy web-1.example.com");
    expect(sshCommand({ ...ssh, hostname: "[2001:db8::1]" }, "a b$c", base, true)).toEndWith("-l 'a b$c' 2001:db8::1");
  });
});
