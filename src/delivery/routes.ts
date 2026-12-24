/** Administrator control of how e-mail and SMS are sent. Secrets are accepted, sealed, and never returned. */

import { Hono } from "hono";
import { auditStandaloneOperation } from "../audit/store";
import type { Env } from "../env";
import { isMailAddress } from "../mail/address";
import { selectedMailProviderId, usesCloudflareEmail } from "../mail/provider";
import { sendTransactionEmail, transactionEmailAvailable } from "../mail/send";
import { requireAdministrator } from "../security/authorization";
import { organizationName } from "../settings/registry";
import { deploymentEnv } from "../settings/store";
import { selectedSmsProvider, sendSms, smsAvailable } from "../sms/provider";
import { smsOtpAvailable, smsOtpProvider } from "../sms/verification";
import { allFields, CATALOG, COMMON_FIELDS, providerSpec, type DeliveryKind } from "./catalog";
import { OutboundDestinationError, outboundHttpsUrlProblem, SMTP_PORTS, smtpDestinationProblem } from "./outbound";
import { deliveryOverrides, loadDelivery, removeDelivery, saveDelivery } from "./store";

export const deliveryRoutes = new Hono<{ Bindings: Env }>();

deliveryRoutes.use("/delivery/*", async (context, next) => {
  context.header("Cache-Control", "no-store");
  await next();
});

const kindOf = (value: string): DeliveryKind | null => (value === "email" || value === "sms" ? value : null);
const CONTROL = /[\u0000-\u001f\u007f]/;

/** What the deployment itself (not the console) provides for a kind. */
function deploymentProvider(env: Env, kind: DeliveryKind): { provider: string | null; available: boolean } {
  try {
    if (kind === "email") {
      const id = selectedMailProviderId(env);
      return { provider: id, available: transactionEmailAvailable(env) };
    }
  } catch {
    return { provider: null, available: false };
  }
  return { provider: selectedSmsProvider(env), available: smsAvailable(env) };
}

async function view(env: Env, kind: DeliveryKind) {
  const stored = await loadDelivery(env, kind, true);
  if (stored) {
    const fields = allFields(kind, stored.provider);
    const effective = { ...env, ...(await deliveryOverrides(env)) } as Env;
    return {
      source: "console" as const,
      provider: stored.provider,
      values: stored.values,
      secretsSet: Object.fromEntries(fields.filter((f) => f.secret).map((f) => [f.key, Boolean(stored.secrets[f.key])])),
      available: deploymentProvider(effective, kind).available,
      updatedAt: stored.updatedAt,
    };
  }
  const deployment = deploymentProvider(env, kind);
  const values = kind === "email" && deployment.provider === "cloudflare"
    ? { from: env.INVITATION_EMAIL_FROM || env.MAIL_FROM || env.MFA_OTP_EMAIL_FROM || "", fromName: env.MAIL_FROM_NAME || "", replyTo: env.MAIL_REPLY_TO || "" }
    : {};
  return { source: deployment.provider ? ("deployment" as const) : ("none" as const), provider: deployment.provider, values, secretsSet: {}, available: deployment.available, updatedAt: null };
}

deliveryRoutes.get("/delivery", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const deployment = deploymentEnv(context.env);
  const email = usesCloudflareEmail(deployment) ? CATALOG.email.filter((p) => p.id === "cloudflare") : CATALOG.email;
  return context.json({
    email: await view(deployment, "email"),
    sms: await view(deployment, "sms"),
    smsOtp: { provider: smsOtpProvider(context.env), available: smsOtpAvailable(context.env) },
    catalog: { email, sms: CATALOG.sms, common: COMMON_FIELDS },
    canStoreSecrets: Boolean(context.env.AEAD_SEALING_KEY),
  });
});

deliveryRoutes.put("/delivery/:kind", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const kind = kindOf(context.req.param("kind"));
  if (!kind) return context.json({ error: "알 수 없는 종류입니다." }, 404);
  const body = (await context.req.json().catch(() => null)) as { provider?: unknown; values?: unknown; secrets?: unknown } | null;
  const provider = typeof body?.provider === "string" ? body.provider : "";
  const spec = providerSpec(kind, provider);
  if (!spec) return context.json({ error: "지원하지 않는 공급자입니다." }, 400);
  if (kind === "email" && usesCloudflareEmail(deploymentEnv(context.env)) && provider !== "cloudflare") {
    return context.json({ error: "이 배포에서는 Cloudflare Email Sending만 사용할 수 있어요." }, 409);
  }
  if (provider === "cloudflare" && typeof context.env.EMAIL?.send !== "function") {
    return context.json({ error: "Worker에 EMAIL 바인딩을 설정하세요." }, 409);
  }
  const fields = allFields(kind, provider);
  const input = (body?.values && typeof body.values === "object" ? body.values : {}) as Record<string, unknown>;
  const secretInput = (body?.secrets && typeof body.secrets === "object" ? body.secrets : {}) as Record<string, unknown>;
  const previous = await loadDelivery(context.env, kind, true);
  const keep = previous && previous.provider === provider ? previous : null;

  const values: Record<string, string> = {};
  const secrets: Record<string, string> = {};
  for (const field of fields) {
    if (field.secret) {
      const given = secretInput[field.key];
      // Omitted keeps what is stored; an empty string or null removes it.
      const next = given === undefined ? keep?.secrets[field.key] ?? "" : typeof given === "string" ? given.trim() : "";
      if (next.length > 1024 || CONTROL.test(next)) return context.json({ error: `${field.label} 값이 올바르지 않습니다.` }, 400);
      if (next) secrets[field.key] = next;
      else if (field.required) return context.json({ error: `${field.label}을(를) 입력하세요.` }, 400);
    } else {
      const raw = input[field.key];
      const next = typeof raw === "string" ? raw.trim() : typeof raw === "number" ? String(raw) : "";
      if (next.length > 512 || CONTROL.test(next)) return context.json({ error: `${field.label} 값이 올바르지 않습니다.` }, 400);
      if (!next && field.required) return context.json({ error: `${field.label}을(를) 입력하세요.` }, 400);
      if (field.type === "select" && next && !field.options?.some((o) => o.value === next)) return context.json({ error: `${field.label} 값이 올바르지 않습니다.` }, 400);
      if (next) values[field.key] = next;
    }
  }
  if (kind === "email") {
    if (!isMailAddress(values.from)) return context.json({ error: "보내는 주소 형식이 올바르지 않습니다." }, 400);
    if (values.replyTo && !isMailAddress(values.replyTo)) return context.json({ error: "회신 주소 형식이 올바르지 않습니다." }, 400);
    if (values.port && !(Number.isInteger(Number(values.port)) && Number(values.port) >= 1 && Number(values.port) <= 65535)) return context.json({ error: "포트는 1에서 65535 사이여야 합니다." }, 400);
    if (provider === "smtp") {
      // The relay is dialed from the IdP's own network: only public hosts on
      // a mail port. An unset port means the default (465).
      if (values.port && !SMTP_PORTS.includes(Number(values.port))) return context.json({ error: `포트는 ${SMTP_PORTS.join(", ")} 중 하나여야 해요.` }, 400);
      if (smtpDestinationProblem(values.host, values.port ? Number(values.port) : 465)) return context.json({ error: "서버 주소는 공개된 메일 서버여야 해요. 내부망, 루프백, 사설 주소는 쓸 수 없어요." }, 400);
    }
    if (values.region && !/^[a-z0-9-]{4,30}$/.test(values.region)) return context.json({ error: "리전 형식이 올바르지 않습니다." }, 400);
    if (values.endpoint && !/^https:\/\/[^\s]+$/.test(values.endpoint)) return context.json({ error: "엔드포인트는 https 주소여야 합니다." }, 400);
    if (values.endpoint && outboundHttpsUrlProblem(values.endpoint)) return context.json({ error: "엔드포인트는 공개된 https 주소여야 해요. 내부망, 루프백, 사설 주소는 쓸 수 없어요." }, 400);
  } else {
    if (provider === "webhook" && !/^https:\/\/[^\s]+$/.test(values.url ?? "")) return context.json({ error: "웹훅 주소는 https 주소여야 합니다." }, 400);
    if (provider === "webhook" && outboundHttpsUrlProblem(values.url)) return context.json({ error: "웹훅 주소는 공개된 https 주소여야 해요. 내부망, 루프백, 사설 주소는 쓸 수 없어요." }, 400);
    if (provider !== "webhook" && !/^[+0-9A-Za-z -]{3,40}$/.test(values.from ?? "")) return context.json({ error: "발신번호 형식이 올바르지 않습니다." }, 400);
  }
  if (Object.keys(secrets).length > 0 && !context.env.AEAD_SEALING_KEY) {
    return context.json({ error: "서버에 AEAD_SEALING_KEY가 설정되어 있지 않아 비밀값을 저장할 수 없습니다. 배포 설정에 키를 먼저 넣으세요." }, 409);
  }
  return auditStandaloneOperation(context.env, `delivery.${kind}.update`, context.req.path, async () => {
    await saveDelivery(context.env, { kind, provider, values, secrets, adminId: admin.userId });
    return { response: Response.json({ saved: true }), actorUserId: admin.userId, targetUserId: null };
  });
});

/** Go back to what the deployment itself provides. */
deliveryRoutes.delete("/delivery/:kind", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const kind = kindOf(context.req.param("kind"));
  if (!kind) return context.json({ error: "알 수 없는 종류입니다." }, 404);
  return auditStandaloneOperation(context.env, `delivery.${kind}.reset`, context.req.path, async () => {
    const removed = await removeDelivery(context.env, kind);
    return { response: removed ? Response.json({ reset: true }) : Response.json({ error: "저장된 설정이 없습니다." }, { status: 404 }), actorUserId: admin.userId, targetUserId: null };
  });
});

/**
 * What the console is told when a test send fails. Provider answers are never
 * passed on: their bodies can echo a credential, and with an administrator
 * choosing the destination they would make this button a way to read what an
 * arbitrary server says. Only the status (HTTP or SMTP reply code) survives;
 * the full cause stays in the Worker log.
 */
function testFailureMessage(error: unknown, secrets: string[]): string {
  if (error instanceof OutboundDestinationError) return "보낼 주소가 내부망, 루프백, 사설 주소라서 보내지 않았어요. 공개된 주소로 설정하세요.";
  const text = error instanceof Error ? error.message : "";
  if (/not configured|is not supported|sender address/i.test(text) && !/ — |: \d{3}\b/.test(text)) {
    return "발송 설정이 끝나지 않았어요. 공급자와 보내는 주소를 확인하세요.";
  }
  const status = /\b(?:status|responded)\s+(\d{3})\b/i.exec(text)?.[1] ?? /:\s*(\d{3})\b/.exec(text)?.[1] ?? /\((\d{3})\)/.exec(text)?.[1];
  let logged = text;
  for (const secret of secrets) if (secret.length >= 4) logged = logged.split(secret).join("•••");
  console.error("delivery test failed", logged.slice(0, 400));
  return status ? `발송하지 못했어요. 공급자가 ${status} 코드로 거절했어요.` : "발송하지 못했어요. 설정을 확인하세요.";
}

/** Send one real message with what is configured now, so a wrong key shows up here and not at someone's sign-in. */
deliveryRoutes.post("/delivery/:kind/test", async (context) => {
  const admin = await requireAdministrator(context);
  if (admin instanceof Response) return admin;
  const kind = kindOf(context.req.param("kind"));
  if (!kind) return context.json({ error: "알 수 없는 종류입니다." }, 404);
  const body = (await context.req.json().catch(() => null)) as { to?: unknown } | null;
  const to = typeof body?.to === "string" ? body.to.trim() : "";
  if (kind === "email" && !isMailAddress(to)) return context.json({ error: "받을 이메일 주소를 확인하세요." }, 400);
  if (kind === "sms" && !/^010\d{8}$/.test(to)) return context.json({ error: "받을 번호는 01012345678처럼 010으로 시작하는 숫자 11자리로 넣으세요." }, 400);

  const deployment = deploymentEnv(context.env);
  const stored = await loadDelivery(deployment, kind, true);
  const effective = { ...deployment, ...(await deliveryOverrides(deployment)) } as Env;
  let outcome: { ok: true } | { ok: false; error: string };
  try {
    if (kind === "email") {
      await sendTransactionEmail(effective, { to, subject: `[${organizationName(context.env)}] 테스트 메일`, text: "관리자가 보낸 테스트 메일입니다. 이 메일이 보인다면 메일 발송 설정이 올바른 것입니다." });
    } else {
      await sendSms(effective, { to, text: `[${organizationName(context.env)}] 테스트 문자입니다. 이 문자가 보인다면 SMS 설정이 올바른 것입니다.` });
    }
    outcome = { ok: true };
  } catch (error) {
    outcome = { ok: false, error: testFailureMessage(error, Object.values(stored?.secrets ?? {})) };
  }
  await auditStandaloneOperation(context.env, `delivery.${kind}.test`, context.req.path, async () => ({
    response: Response.json({}), actorUserId: admin.userId, targetUserId: null,
  })).catch(() => null);
  return context.json(outcome);
});
