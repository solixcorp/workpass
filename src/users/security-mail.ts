/** Tells the owner of an account by mail that its password, its factors or its devices changed. */

import { auditRequestContext } from "../audit/request-context";
import type { Env } from "../env";
import { mailTime, securityChangeMail, type SecurityChange } from "../mail/messages";
import { sendTransactionEmail, transactionEmailAvailable } from "../mail/send";
import { countryName } from "../security/risky-login-alert";
import { deviceName, networkLabel, oneLine, sessionVisitorDigest } from "./where";

export interface SecurityMail {
  change: SecurityChange;
  byAdmin?: boolean;
  /** Which second factor, in the owner's words. */
  factor?: string;
  /** Which device was added, when it need not be the one in use. */
  device?: string;
  /** The browser, when the caller knows it. Otherwise it is looked up from the request's session. */
  visitorDigest?: string | null;
}

/** Best effort: a mail that fails never fails the change it reports. */
export async function mailSecurityChange(env: Env, userId: string, mail: SecurityMail, at: Date): Promise<void> {
  try {
    if (!transactionEmailAvailable(env)) return;
    const user = await env.DB.prepare('SELECT email FROM "user" WHERE id = ?').bind(userId).first<{ email: string }>();
    if (!user) return;
    const facts: Array<[string, string]> = [];
    const what = oneLine(mail.factor ?? mail.device ?? "", 90);
    if (what) facts.push([mail.factor ? "인증 수단" : mail.change === "trusted_device_removed" ? "해제한 기기" : "추가한 기기", what]);
    facts.push(["시각", mailTime(at)]);
    // An administrator's address and device are not the owner's business.
    const requestState = auditRequestContext.getStore();
    const byAdmin = mail.byAdmin === true || !!requestState?.session?.impersonatedBy;
    const request = byAdmin ? undefined : requestState;
    if (request) {
      const network = networkLabel(request.ip, request.geo?.asn, request.geo?.asOrganization);
      if (network) facts.push(["IP", network]);
      const place = [request.geo?.city, countryName(request.geo?.country ?? null)].filter(Boolean).join(", ");
      if (place) facts.push(["위치", place]);
      const sessionToken = request.session?.userId === userId ? request.session.token : null;
      const digest = mail.visitorDigest === undefined ? await sessionVisitorDigest(env, userId, sessionToken) : mail.visitorDigest;
      const device = await deviceName(env, userId, digest, request.device ?? "");
      if (device) facts.push(["기기", device]);
    }
    await sendTransactionEmail(env, { to: user.email, ...securityChangeMail(env, mail.change, { byAdmin, what, facts }) });
  } catch (error) {
    console.error("security change email failed", { name: error instanceof Error ? error.name : "UnknownError" });
  }
}
