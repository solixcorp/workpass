/**
 * Notification-rule re-entrancy marker. An expression bound to a notification
 * rule can call `ak_create_event`; that event is an audit write, and audit
 * writes evaluate notification rules again. Events created while a rule is
 * being evaluated carry their depth in `event_context` (covered by the audit
 * hash like the rest of the context), and the enqueue step stops evaluating
 * rules once an event is itself rule-generated. Kept in its own module so the
 * helper side and the notification side share it without an import cycle.
 */

export const NOTIFICATION_DEPTH_KEY = "notification_depth";

/** Rule-generated events at or past this depth do not evaluate rules again. */
export const MAX_NOTIFICATION_DEPTH = 1;

export function notificationDepth(eventContext: unknown): number {
  if (!eventContext || typeof eventContext !== "object") return 0;
  const depth = (eventContext as Record<string, unknown>)[NOTIFICATION_DEPTH_KEY];
  return typeof depth === "number" && Number.isInteger(depth) && depth > 0 ? depth : 0;
}
