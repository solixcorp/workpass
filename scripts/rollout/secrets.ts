/** Which secrets the variables of wrangler.jsonc call for. Names only. */

const MAIL: Record<string, string[]> = {
  resend: ["MAIL_RESEND_API_KEY"],
  maileroo: ["MAIL_MAILEROO_API_KEY"],
  ses: ["MAIL_SES_ACCESS_KEY_ID", "MAIL_SES_SECRET_ACCESS_KEY"],
  smtp: ["MAIL_SMTP_HOST"],
};
const SMS: Record<string, string[]> = {
  solapi: ["SMS_SOLAPI_API_KEY", "SMS_SOLAPI_API_SECRET", "SMS_FROM"],
  twilio: ["SMS_TWILIO_ACCOUNT_SID", "SMS_TWILIO_AUTH_TOKEN", "SMS_FROM"],
};

/** A feature that is on without its token stops the whole Worker (src/auth/config.ts), or refuses every request. */
const FEATURES: Record<string, string> = {
  ENABLE_DYNAMIC_CLIENT_REGISTRATION: "CLIENT_REGISTRATION_TOKEN",
  ENABLE_OAUTH1: "OAUTH1_MANAGEMENT_TOKEN",
  ENABLE_INBOUND_SCIM: "INBOUND_SCIM_BEARER_TOKEN",
  ENABLE_SSF_SENDER: "SSF_MANAGEMENT_TOKEN",
  ENABLE_SSF_RECEIVER: "SSF_MANAGEMENT_TOKEN",
};

/** Tokens the Worker only takes with 32 bytes or more. */
export const LONG_TOKENS: ReadonlySet<string> = new Set(Object.values(FEATURES));

/** The secrets this configuration cannot do without. */
export function needed(vars: Record<string, string>): string[] {
  return [...new Set([
    "AUTH_SECRET", "OPAQUE_MASTER_KEY", "AEAD_SEALING_KEY",
    "SAML_IDP_ENTITY_ID", "SAML_IDP_SIGNING_CERTIFICATE", "SAML_IDP_SIGNING_PRIVATE_KEY",
    "FINGERPRINT_PUBLIC_API_KEY", "FINGERPRINT_SERVER_API_KEY",
    ...(MAIL[vars.MAIL_PROVIDER ?? ""] ?? []),
    ...(SMS[vars.SMS_PROVIDER ?? ""] ?? []),
    ...(vars.SMS_OTP_PROVIDER === "koreaaitel" ? ["KAT_API_KEY"] : []),
    ...Object.entries(FEATURES).filter(([flag]) => vars[flag] === "true").map(([, name]) => name),
  ])];
}
