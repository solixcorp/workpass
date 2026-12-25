import { describe, expect, test } from "bun:test";
import { stepUpUi } from "../../src/security/step-up-ui";

describe("step-up screen definition", () => {
  test("offers exactly the methods the account can complete, plus backup codes", () => {
    const ui = stepUpUi(["totp"]);
    expect(ui.methods.map((method) => method.key)).toEqual(["totp", "backup_code"]);
    expect(ui.title).toBe("2단계 인증");
    expect(ui.submit.label).toBeTruthy();
    expect(ui.alternatives[0]?.action).toBe("cancel");
  });

  test("a code by text or email asks where it goes before it is sent, and shows nothing of it", () => {
    const [sms, email] = stepUpUi(["sms", "email"]).methods;
    expect(sms).toMatchObject({ input: "otp6", description: "문자로 6자리 코드를 보내요.", send: { confirm: { kind: "last4" } } });
    expect(email).toMatchObject({ input: "otp6", send: { confirm: { kind: "email" } } });
    expect(JSON.stringify([sms, email])).not.toMatch(/\*{2,}|•|@/);
  });

  test("every enrolled method is offered, backup codes only with an authenticator app", () => {
    const ui = stepUpUi(["totp", "backup_code", "duo_push", "hotp", "mystery"]);
    expect(ui.methods.map((method) => method.key)).toEqual(["totp", "backup_code", "duo_push", "hotp"]);
    expect(stepUpUi(["email"]).methods.map((method) => method.key)).toEqual(["email"]);
    expect(stepUpUi(["duo_push"]).methods[0]?.input).toBe("push");
  });

  test("a policy-required challenge says so instead of blaming a new device", () => {
    const risk = stepUpUi(["totp"], ["untrusted_device"]);
    const policy = stepUpUi(["totp"], ["mfa_required"]);
    expect(risk.description).toContain("새로운 기기");
    expect(policy.description).toContain("관리자가");
    expect(policy.description).not.toContain("새로운 기기");
    expect(policy.banner.description).toContain("관리자가");
  });

  test("a factor the person turned on is not called the administrator's requirement", () => {
    for (const reasons of [["mfa_enrolled"], ["mfa_enrolled", "vpn_detected"]]) {
      const { description, banner } = stepUpUi(["totp"], reasons);
      for (const text of [description, banner.description]) {
        expect(text).toStartWith("이 계정에는 2차 인증이 켜져 있어요.");
        expect(text).not.toMatch(/관리자|새로운/);
      }
    }
  });

  test("carries the banner and error copy the client renders", () => {
    const ui = stepUpUi(["totp"]);
    expect(ui.banner.title && ui.banner.expiredDescription && ui.banner.action).toBeTruthy();
    expect(ui.messages.invalid_code && ui.messages.rate_limited && ui.messages.record_failed).toBeTruthy();
  });
});
