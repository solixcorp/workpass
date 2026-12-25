/**
 * Transactional email dispatch on top of the provider registry. Every purpose
 * (invitation, OTP) goes through `deliverMessage`, which honors one
 * purpose-supplied dev/webhook override that records the message instead of
 * delivering it (headless local testing), then the selected provider. The
 * sender identity is resolved per purpose; delivery fails closed when no
 * provider is configured or the sender is unset — callers surface the error
 * instead of treating the message as sent.
 */

import type { Env } from "../env";
import { assertHeaderText, assertMailAddress, isMailAddress } from "./address";
import { MAIL_SENDER_NAME } from "./template";
import {
  isMailProviderEnabled,
  mailSender,
  resolveMailProvider,
  type MailMessage,
  providerNotConfiguredError,
  usesCloudflareEmail,
} from "./provider";

function useWebhook(env: Env, url?: string): url is string {
  return Boolean(url) && (!usesCloudflareEmail(env) || env.ENABLE_DEV_MOCKS === "true");
}

function transactionSender(env: Env) {
  return env.INVITATION_EMAIL_FROM || env.MAIL_FROM || env.MFA_OTP_EMAIL_FROM || "";
}

/** Is transactional email deliverable in this deployment (webhook or provider)? */
export function transactionEmailAvailable(env: Env): boolean {
  if (useWebhook(env, env.INVITATION_EMAIL_WEBHOOK_URL)) return true;
  return isMailProviderEnabled(env) && (!usesCloudflareEmail(env) || isMailAddress(transactionSender(env)));
}

/** OTP delivery has its own development receiver and sender override. */
export function otpEmailAvailable(env: Env): boolean {
  if (useWebhook(env, env.MFA_OTP_EMAIL_WEBHOOK_URL)) return true;
  return isMailProviderEnabled(env) && isMailAddress(mailSender(env, env.MFA_OTP_EMAIL_FROM).address);
}

/**
 * Dev/mock webhook override: record the message at a receiver URL instead of
 * delivering it. `webhookPayload` lets callers keep their established body
 * shape (the OTP path records the raw code alongside the message); without
 * one the standard message fields are recorded. When `webhookUrl` is absent
 * the message goes to the selected provider. Delivery fails closed when no
 * provider is configured or the sender is unset — callers surface the error
 * instead of treating the message as sent.
 */
export async function deliverMessage(
  env: Env,
  message: MailMessage,
  options: { purpose: string; webhookUrl?: string; webhookPayload?: Record<string, unknown> },
): Promise<void> {
  // Checked before any path, the recording webhook included, so a value that
  // could add recipients or headers never reaches a provider.
  assertMailAddress(message.to, "The recipient");
  if (message.from) assertMailAddress(message.from, "The sender");
  if (message.replyTo) assertMailAddress(message.replyTo, "The reply-to address");
  assertHeaderText(message.subject, "The subject");
  const fromName = message.fromName || env.MAIL_FROM_NAME || MAIL_SENDER_NAME;
  assertHeaderText(fromName, "The sender name");
  if (useWebhook(env, options.webhookUrl)) {
    const response = await fetch(options.webhookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        ...(options.webhookPayload ?? { to: message.to, subject: message.subject, text: message.text, from: message.from }),
        sentAt: new Date().toISOString(),
      }),
    });
    if (!response.ok) {
      throw new Error(`${options.purpose} email webhook delivery failed with status ${response.status}`);
    }
    return;
  }
  const provider = resolveMailProvider(env);
  if (!provider || !provider.isEnabled(env)) {
    if (provider && !provider.isEnabled(env)) {
      throw providerNotConfiguredError(provider);
    }
    console.error(`${options.purpose} email delivery is requested but no provider is configured`);
    throw new Error("Email delivery is not configured");
  }
  if (!message.from) {
    console.error(`${options.purpose} email delivery is requested but no sender address is configured`);
    throw new Error("Email sender address is not configured");
  }
  // Reply-To is a global concern (MAIL_REPLY_TO), applied centrally here.
  const replyTo = env.MAIL_REPLY_TO || undefined;
  if (replyTo) assertMailAddress(replyTo, "MAIL_REPLY_TO");
  await provider.send(env, { ...message, fromName, ...(replyTo ? { replyTo } : {}) });
}

export interface TransactionEmail {
  to: string;
  subject: string;
  text: string;
  html?: string;
}

export async function sendTransactionEmail(env: Env, email: TransactionEmail): Promise<void> {
  const from = transactionSender(env);
  await deliverMessage(env, { ...email, from }, {
    purpose: "Invitation",
    webhookUrl: env.INVITATION_EMAIL_WEBHOOK_URL,
  });
}
