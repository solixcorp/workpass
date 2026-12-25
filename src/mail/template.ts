/**
 * The one layout of every mail WorkPass sends, as HTML and as plain text.
 * Mail programs drop style sheets, scripts, SVG and web fonts, so it is a table
 * with inline styles and one PNG. Every value is escaped here.
 */

import type { Env } from "../env";
import { organizationName } from "../settings/registry";

export const MAIL_SENDER_NAME = "WorkPass";

export interface MailButton {
  label: string;
  url: string;
}

export interface MailContent {
  title: string;
  /** Paragraphs under the title. */
  lines: string[];
  /** A code to type, shown large. */
  code?: string;
  facts?: Array<[label: string, value: string]>;
  /** One sentence right above the button. */
  lead?: string;
  button?: MailButton;
  /** A second way on, outlined beside the first. */
  second?: MailButton;
  /** Small print: what to do when it was not you, or when it was. */
  notes?: string[];
}

export interface RenderedMail {
  subject: string;
  text: string;
  html: string;
}

const escape = (value: string): string =>
  value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

const FONT = "-apple-system,BlinkMacSystemFont,'Apple SD Gothic Neo','Malgun Gothic','Segoe UI',Roboto,Arial,sans-serif";
const INK = "#0d0d0d";
const INK_2 = "#4f4f4f";
const INK_3 = "#6b6b6b";
const FILL = "#f4f4f4";

const row = (style: string, inner: string): string => `<tr><td style="${style}">${inner}</td></tr>`;
const paragraph = (value: string): string => escape(value).replace(/\n/g, "<br>");

/** Filled for the one thing to do, outlined for the other. */
const buttonTable = (button: MailButton, filled: boolean): string => {
  const [back, edge, ink] = filled ? [INK, INK, "#ffffff"] : ["#ffffff", "#d0d0d0", INK];
  return `<table role="presentation" cellpadding="0" cellspacing="0"><tr><td bgcolor="${back}" style="border-radius:999px;background:${back};border:1px solid ${edge}"><a href="${escape(button.url)}" target="_blank" style="display:inline-block;padding:12px 23px;font-size:15px;line-height:20px;font-weight:600;color:${ink};text-decoration:none;border-radius:999px">${escape(button.label)}</a></td></tr></table>`;
};

export function renderMail(env: Env, content: MailContent, subject = content.title): RenderedMail {
  const origin = new URL(env.AUTH_BASE_URL).origin;
  const sender = `${organizationName(env)}의 로그인 서비스 WorkPass에서 자동으로 보냈어요. 답장은 받지 않아요.`;
  const { title, lines, code, facts = [], lead, button, second, notes = [] } = content;
  const buttons = [button, second].filter((entry): entry is MailButton => entry !== undefined);

  const rows = [
    row("padding:0 0 32px", `<img src="${escape(origin)}/mail-logo.png" width="28" height="28" alt="" style="display:inline-block;vertical-align:middle;border:0"><span style="display:inline-block;vertical-align:middle;padding-left:9px;font-size:16px;line-height:28px;font-weight:600;color:${INK}">WorkPass</span>`),
    row(`padding:0 0 12px;font-size:22px;line-height:1.4;font-weight:700;letter-spacing:-0.01em;color:${INK}`, `<h1 style="margin:0;font:inherit;letter-spacing:inherit">${escape(title)}</h1>`),
    ...lines.map((line) => row(`padding:0 0 12px;font-size:15px;line-height:1.65;color:${INK_2}`, paragraph(line))),
    ...(code ? [row("padding:12px 0 16px", `<div style="background:${FILL};border-radius:12px;padding:20px 16px;text-align:center;font-size:32px;line-height:1.2;font-weight:700;letter-spacing:6px;text-indent:6px;color:${INK}">${escape(code)}</div>`)] : []),
    ...(facts.length ? [row("padding:8px 0 16px", `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="border-collapse:collapse">${facts.map(([label, value]) =>
      `<tr><td width="64" valign="top" style="padding:7px 16px 7px 0;font-size:14px;line-height:1.5;color:${INK_3};white-space:nowrap">${escape(label)}</td><td valign="top" style="padding:7px 0;font-size:14px;line-height:1.5;color:${INK};word-break:keep-all;overflow-wrap:anywhere">${escape(value)}</td></tr>`).join("")}</table>`)] : []),
    ...(lead ? [row(`padding:4px 0 8px;font-size:15px;line-height:1.65;color:${INK}`, paragraph(lead))] : []),
    ...buttons.map((entry, index) => row(`padding:${index === 0 ? "12px" : "0"} 0 ${index === buttons.length - 1 ? "20px" : "10px"}`, buttonTable(entry, index === 0))),
    ...notes.map((note) => row(`padding:0 0 8px;font-size:13px;line-height:1.6;color:${INK_3}`, paragraph(note))),
    row("padding:24px 0 0", `<div style="border-top:1px solid #e8e8e8;padding-top:16px;font-size:12px;line-height:1.6;color:${INK_3}">${buttons.length ? `버튼이 열리지 않으면 이 주소를 브라우저에 붙여 넣으세요.<br>${buttons.map((entry) => `${second ? `${escape(entry.label)}<br>` : ""}<span style="word-break:break-all">${escape(entry.url)}</span><br>`).join("")}<br>` : ""}${escape(sender)}</div>`),
  ];
  const html = `<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light"><title>${escape(subject)}</title></head><body style="margin:0;padding:0;background:#ffffff;-webkit-text-size-adjust:100%"><div style="display:none;max-height:0;overflow:hidden;mso-hide:all">${escape(lines[0] ?? title)}</div><table role="presentation" width="100%" cellpadding="0" cellspacing="0" bgcolor="#ffffff"><tr><td align="center" style="padding:40px 24px 48px"><table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:480px;text-align:left;font-family:${FONT};word-break:keep-all;overflow-wrap:anywhere">${rows.join("")}</table></td></tr></table></body></html>`;

  const blocks = [
    title,
    ...lines,
    ...(code ? [code] : []),
    ...(facts.length ? [facts.map(([label, value]) => `${label}: ${value}`).join("\n")] : []),
    ...(lead ? [lead] : []),
    ...buttons.map((entry) => `${entry.label}\n${entry.url}`),
    ...(notes.length ? [notes.join("\n")] : []),
    `--\n${sender}`,
  ];
  return { subject, text: blocks.join("\n\n"), html };
}
