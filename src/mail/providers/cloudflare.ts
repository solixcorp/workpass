import { type MailProvider, providerNotConfiguredError } from "../provider";

/** The Worker binding authenticates the send and handles MIME composition. */
export const cloudflareProvider: MailProvider = {
  id: "cloudflare",
  requiredEnv: ["EMAIL"],
  isEnabled(env) {
    return typeof env.EMAIL?.send === "function";
  },
  async send(env, message) {
    if (typeof env.EMAIL?.send !== "function") throw providerNotConfiguredError(cloudflareProvider);
    const name = message.fromName || env.MAIL_FROM_NAME;
    try {
      const result = await env.EMAIL.send({
        from: name ? { email: message.from, name } : message.from,
        to: message.to,
        subject: message.subject,
        text: message.text,
        ...(message.html ? { html: message.html } : {}),
        ...(message.replyTo ? { replyTo: message.replyTo } : {}),
      });
      if (result?.messageId?.trim()) return;
    } catch {
      // Binding errors may include private recipient or message details.
    }
    throw new Error("Cloudflare email delivery failed");
  },
};
