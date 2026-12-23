/**
 * Header-safe mail values. Whatever a provider does with a message, the
 * recipient, sender and subject end up in an SMTP command or a message
 * header, so a CR/LF would start a new command or header and a comma or
 * angle bracket would smuggle a second recipient. Every message is checked
 * once in `deliverMessage`; the SMTP layer re-checks at the wire.
 */

const MAX_ADDRESS_LENGTH = 254;
const MAX_HEADER_TEXT_LENGTH = 998;
// One plain mailbox: no display name, no list, no quoting, no comments.
const MAILBOX = /^[^\s@<>,;:"()[\]\\]+@[^\s@<>,;:"()[\]\\]+\.[^\s@<>,;:"()[\]\\]+$/;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;

export class MailHeaderError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MailHeaderError";
  }
}

export function isMailAddress(value: unknown): value is string {
  return typeof value === "string" && value.length <= MAX_ADDRESS_LENGTH && !CONTROL.test(value) && MAILBOX.test(value);
}

export function assertMailAddress(value: unknown, label: string): string {
  if (!isMailAddress(value)) throw new MailHeaderError(`${label} must be a single plain mail address`);
  return value;
}

/** Subject lines and display names: any text except line breaks and other control characters. */
export function assertHeaderText(value: string, label: string): string {
  if (CONTROL.test(value) || value.length > MAX_HEADER_TEXT_LENGTH) {
    throw new MailHeaderError(`${label} must not contain line breaks or control characters`);
  }
  return value;
}
