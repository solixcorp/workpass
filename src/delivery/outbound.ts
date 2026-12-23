/**
 * Where outbound delivery may connect. Administrators type mail relays, SES
 * endpoints and webhook URLs into the console (and operators into the Worker
 * environment); every one of those becomes a request the IdP makes from its
 * own network position, so a value pointing at loopback, a private range or
 * an internal-only name would turn the delivery test button into a probe of
 * the IdP's surroundings. The same check runs when the value is saved and
 * again right before each send, because environment values never pass
 * through the console.
 *
 * Only literal addresses and reserved names can be judged here: a public
 * name that later resolves to a private address is left to the platform's
 * own egress rules (Workers fetch and sockets do not reach private ranges).
 */

export class OutboundDestinationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "OutboundDestinationError";
  }
}

/**
 * SMTP submission/relay ports a mail relay actually listens on. Anything else
 * (6379, 5432, 11211, ...) is far more likely an internal service than a
 * relay, and SMTP's line protocol would happily talk to some of them.
 */
export const SMTP_PORTS: readonly number[] = [25, 465, 587, 2525];

const INTERNAL_SUFFIXES = [".localhost", ".local", ".internal", ".lan", ".home.arpa", ".intranet", ".corp"];

function parseIPv4(host: string): number[] | null {
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return null;
  const parts = host.split(".").map(Number);
  return parts.every((part) => part <= 255) ? parts : null;
}

function ipv4Problem([a, b]: number[]): string | null {
  if (a === 0) return "an unspecified address";
  if (a === 10) return "a private address";
  if (a === 127) return "a loopback address";
  if (a === 169 && b === 254) return "a link-local address";
  if (a === 172 && b! >= 16 && b! <= 31) return "a private address";
  if (a === 192 && b === 168) return "a private address";
  if (a === 100 && b! >= 64 && b! <= 127) return "a shared (CGNAT) address";
  if (a === 192 && b === 0) return "a reserved address";
  if (a === 198 && (b === 18 || b === 19)) return "a reserved address";
  if (a! >= 224) return "a multicast or reserved address";
  return null;
}

/** Eight 16-bit words, or null when the text is not an IPv6 literal. */
function parseIPv6(host: string): number[] | null {
  if (!host.includes(":") || !/^[0-9a-f:.]+$/i.test(host)) return null;
  let text = host.toLowerCase();
  const lastColon = text.lastIndexOf(":");
  const last = text.slice(lastColon + 1);
  if (last.includes(".")) {
    // A dotted IPv4 tail stands for the last two words.
    const v4 = parseIPv4(last);
    if (!v4) return null;
    text = `${text.slice(0, lastColon + 1)}${((v4[0]! << 8) | v4[1]!).toString(16)}:${((v4[2]! << 8) | v4[3]!).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const parse = (part: string) => (part === "" ? [] : part.split(":"));
  const head = parse(halves[0]!);
  const rest = halves.length === 2 ? parse(halves[1]!) : [];
  if ([...head, ...rest].some((word) => !/^[0-9a-f]{1,4}$/.test(word))) return null;
  const missing = 8 - head.length - rest.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const words = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...rest].map((word) => parseInt(word, 16));
  return words.length === 8 ? words : null;
}

function ipv6Problem(words: number[]): string | null {
  const [w0, w1, w2, w3, w4, w5, w6, w7] = words as [number, number, number, number, number, number, number, number];
  const embedded = [w6 >> 8, w6 & 0xff, w7 >> 8, w7 & 0xff];
  if (words.every((word) => word === 0)) return "an unspecified address";
  if (w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0 && w6 === 0 && w7 === 1) return "a loopback address";
  // IPv4-mapped (::ffff:a.b.c.d) and the deprecated IPv4-compatible (::a.b.c.d)
  // forms reach the embedded IPv4 address; no real endpoint is written that way.
  if (w0 === 0 && w1 === 0 && w2 === 0 && w3 === 0 && w4 === 0 && (w5 === 0xffff || w5 === 0)) return "an IPv4-mapped address";
  // NAT64 (64:ff9b::/96) and 6to4 (2002::/16) carry an IPv4 address too.
  if (w0 === 0x64 && w1 === 0xff9b && w2 === 0 && w3 === 0 && w4 === 0 && w5 === 0) return ipv4Problem(embedded);
  if (w0 === 0x2002) return ipv4Problem([w1 >> 8, w1 & 0xff, w2 >> 8, w2 & 0xff]);
  if ((w0 & 0xfe00) === 0xfc00) return "a unique-local (private) address";
  if ((w0 & 0xffc0) === 0xfe80) return "a link-local address";
  if ((w0 & 0xffc0) === 0xfec0) return "a site-local address";
  if ((w0 & 0xff00) === 0xff00) return "a multicast address";
  if (w0 === 0x100 && w1 === 0 && w2 === 0 && w3 === 0) return "a discard-only address";
  return null;
}

/**
 * Why a host (a URL's hostname, already canonical) must not be dialed, or
 * null when it may be. IPv6 literals may come bracketed.
 */
export function outboundHostProblem(rawHost: string): string | null {
  let host = rawHost.trim().toLowerCase();
  if (host.startsWith("[") && host.endsWith("]")) host = host.slice(1, -1);
  if (host.endsWith(".")) host = host.slice(0, -1);
  if (host === "") return "an empty host";
  const v4 = parseIPv4(host);
  if (v4) return ipv4Problem(v4);
  if (host.includes(":")) {
    const v6 = parseIPv6(host);
    return v6 ? ipv6Problem(v6) : "an unparseable address";
  }
  if (!/^[a-z0-9-]+(?:\.[a-z0-9-]+)*$/.test(host)) return "an invalid host name";
  if (host === "localhost" || INTERNAL_SUFFIXES.some((suffix) => host.endsWith(suffix))) return "an internal host name";
  if (!host.includes(".")) return "a single-label (internal) host name";
  // The last label of a real name is never all digits; such a value is an
  // IPv4 form the URL parser did not normalize.
  if (/^\d+$/.test(host.slice(host.lastIndexOf(".") + 1))) return "an unparseable address";
  return null;
}

/** Parse an administrator- or operator-supplied HTTPS endpoint, refusing internal destinations. */
export function assertOutboundHttpsUrl(raw: string | undefined, label: string): URL {
  let url: URL;
  try {
    url = new URL((raw ?? "").trim());
  } catch {
    throw new OutboundDestinationError(`${label} is not a valid URL`);
  }
  if (url.protocol !== "https:") throw new OutboundDestinationError(`${label} must use https`);
  const problem = outboundHostProblem(url.hostname);
  if (problem) throw new OutboundDestinationError(`${label} points at ${problem}`);
  return url;
}

/** Non-throwing form for validators that report their own copy. */
export function outboundHttpsUrlProblem(raw: string | undefined): string | null {
  try {
    assertOutboundHttpsUrl(raw, "the URL");
    return null;
  } catch (error) {
    return error instanceof Error ? error.message : "the URL is not allowed";
  }
}

/**
 * Canonical form of an SMTP host (a name or an IP literal, never a URL),
 * normalized the way the WHATWG URL parser would so odd IPv4 spellings
 * (0x7f.1, 2130706433) are judged as the address they are.
 */
function canonicalSmtpHost(raw: string): string | null {
  const host = raw.trim();
  if (host === "" || host.length > 253) return null;
  const bare = host.startsWith("[") && host.endsWith("]") ? host.slice(1, -1) : host;
  if (bare.includes(":")) return /^[0-9a-fA-F:.]+$/.test(bare) ? `[${bare}]` : null;
  if (!/^[A-Za-z0-9.-]+$/.test(bare)) return null;
  try {
    return new URL(`https://${bare}/`).hostname;
  } catch {
    return null;
  }
}

export function smtpDestinationProblem(host: string | undefined, port: number): string | null {
  const canonical = canonicalSmtpHost(host ?? "");
  if (!canonical) return "the SMTP host must be a host name or an IP address";
  const problem = outboundHostProblem(canonical);
  if (problem) return `the SMTP host points at ${problem}`;
  if (!SMTP_PORTS.includes(port)) return `the SMTP port must be one of ${SMTP_PORTS.join(", ")}`;
  return null;
}

export function assertOutboundSmtpDestination(host: string | undefined, port: number): void {
  const problem = smtpDestinationProblem(host, port);
  if (problem) throw new OutboundDestinationError(problem);
}
