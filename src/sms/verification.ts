import type { Env } from "../env";
import { smsAvailable } from "./provider";

// A console setting for general SMS must never reroute Verify codes. Older
// installations without Verify configuration keep their local-code provider.
export function smsOtpProvider(env: Env): "koreaaitel" | "delivery" | null {
  const choice = env.SMS_OTP_PROVIDER?.trim();
  if (!choice) return env.KAT_API_KEY?.trim() ? "koreaaitel" : "delivery";
  return choice === "koreaaitel" || choice === "delivery" ? choice : null;
}

export function usesKoreaAiTel(env: Env): boolean {
  return smsOtpProvider(env) === "koreaaitel";
}

export function smsOtpAvailable(env: Env): boolean {
  const provider = smsOtpProvider(env);
  if (provider === "koreaaitel") return Boolean(env.KAT_API_KEY?.trim());
  return provider === "delivery" && smsAvailable(env);
}
