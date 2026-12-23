const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const compactPattern = new RegExp(`^WP([${ALPHABET}]{4})([${ALPHABET}]{4})([${ALPHABET}]{4})$`, "i");

export function generateTraceId(): string {
  const symbols = Array.from(crypto.getRandomValues(new Uint8Array(12)), (byte) => ALPHABET[byte & 31]).join("");
  return `WP-${symbols.slice(0, 4)}-${symbols.slice(4, 8)}-${symbols.slice(8)}`;
}

export function normalizeTraceId(value: string): string | null {
  const match = compactPattern.exec(value.replace(/[- ]/g, ""));
  return match ? `WP-${match[1]}-${match[2]}-${match[3]}`.toUpperCase() : null;
}

export const INVALID_TRACE_ID = "추적 코드 형식을 확인해 주세요.";

// Shared with the expression index. Invalid JSON in an older row is safe to scan.
export const AUDIT_TRACE_SQL = "CASE WHEN json_valid(event_context) THEN json_extract(event_context, '$.traceId') END";

export function auditTraceId(raw: unknown): string | null {
  try {
    const context = typeof raw === "string" ? JSON.parse(raw) : raw;
    return typeof context?.traceId === "string" ? normalizeTraceId(context.traceId) : null;
  } catch {
    return null;
  }
}
