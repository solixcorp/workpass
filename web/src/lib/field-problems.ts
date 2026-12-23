import type { FieldProblem } from './integrations'

/** What a form has to say about its fields, by field name. */
export type Problems = Readonly<Record<string, FieldProblem | undefined>>

/** The first problem of each field. */
export function byField(problems: readonly FieldProblem[]): Problems {
  const found: Record<string, FieldProblem> = {}
  for (const problem of problems) found[problem.field] ??= problem
  return found
}

/** The id of the message under a field, for `aria-describedby`. */
export const problemId = (field: string) => `${field}-problem`

/** For the control of a field that has a problem: marks it and ties it to the message `SettingRow` shows. */
export function marked(problems: Problems | undefined, field: string) {
  return problems?.[field] ? { 'aria-invalid': true, 'aria-describedby': problemId(field) } : {}
}

/** Moves to the control of a field that has to be fixed, clear of the bars at the top and bottom of the page. */
export function focusField(root: HTMLElement | null, problem: FieldProblem) {
  const row = root?.querySelector<HTMLElement>(`[data-field="${problem.field}"]`)
  const control =
    row?.querySelector<HTMLElement>('[aria-invalid=true]') ??
    row?.querySelector<HTMLElement>('input:not([type=file]), textarea, button[role=radio][data-state=checked], button')
  control?.focus({ preventScroll: true })
  row?.scrollIntoView({ block: 'center' })
}
