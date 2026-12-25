/** Verdicts that block a sign-in outright; the account owner is told about these. */
const BLOCKING_REASONS: ReadonlySet<string> = new Set([
  "bot_detected",
  "tampering_detected",
  "tor_network_detected",
  "ip_blocklisted",
  "datacenter_ip_detected",
  "impossible_travel",
]);

export const isBlockingRisk = (reasons: readonly string[]): boolean => reasons.some((reason) => BLOCKING_REASONS.has(reason));

/** The five reasons a challenge keeps: the one that words its screen, then what the owner must hear of, then the rest. */
export function keptReasons(reasons: readonly string[]): string[] {
  const [first, ...others] = new Set(reasons);
  if (first === undefined) return [];
  return [first, ...others.filter((reason) => BLOCKING_REASONS.has(reason)), ...others.filter((reason) => !BLOCKING_REASONS.has(reason))].slice(0, 5);
}
