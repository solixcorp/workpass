/** Join class names, skipping falsy parts: `cx(s.row, done && s.done)`. */
export function cx(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(' ');
}
