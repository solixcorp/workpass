import { describe, expect, test } from "bun:test";
import { generateTraceId, normalizeTraceId } from "../../src/audit/trace-code";
import { requestFailureDetails } from "../../src/audit/request-context";
import { requestFailureOf, traceCodeIn } from "../../web/src/lib/trace-search";

describe("trace code search", () => {
  test("finds the code in every form an administrator may paste", () => {
    for (const text of ["WP-7K3Q-9FXM-2BTR", " wp-7k3q-9fxm-2btr ", "WP7K3Q9FXM2BTR", "WP 7K3Q 9FXM 2BTR",
      "server_error WP-7K3Q-9FXM-2BTR 2026-12-23 16:48", "추적 코드: WP-7K3Q-9FXM-2BTR"]) {
      expect(traceCodeIn(text)).toBe("WP-7K3Q-9FXM-2BTR");
    }
  });

  test("leaves ordinary searches alone", () => {
    for (const text of ["", "admin.setting", "WP-7K3Q-9FXM", "WP-7K3Q-9FXM-2BTRX", "XWP-7K3Q-9FXM-2BTR", "WP-ILOU-9FXM-2BTR", "203.0.113.9"]) {
      expect(traceCodeIn(text)).toBeNull();
    }
  });

  test("agrees with the codes the server issues", () => {
    for (let count = 0; count < 200; count++) {
      const code = generateTraceId();
      expect(traceCodeIn(code)).toBe(code);
      expect(normalizeTraceId(traceCodeIn(code.toLowerCase())!)).toBe(code);
    }
  });

  test("explains what the server recorded", () => {
    const failure = requestFailureDetails(new Error("D1_ERROR: no such table: hidden"), "opaque_auth_start");
    const shown = requestFailureOf(JSON.stringify({ ...failure, status: 500, method: "POST", cfRay: "ray" }));
    expect(shown).toMatchObject({ status: 500, method: "POST", cfRay: "ray", errorName: "Error" });
    expect(shown!.cause).toContain("비밀번호 확인 시작");
    expect(shown!.cause).toContain("마이그레이션");
    expect(requestFailureOf(JSON.stringify(requestFailureDetails(new TypeError("x"))))!.cause).toBe("서버가 요청을 처리하지 못했어요.");
    expect(requestFailureOf("not json")).toBeNull();
    expect(requestFailureOf(null)).toBeNull();
  });
});
