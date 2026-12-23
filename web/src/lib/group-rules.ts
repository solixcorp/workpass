import type { DelegatedRole } from './admin-roles'

/** Rules that put people into groups by themselves, as `/api/admin/group-rules` keeps them. */
export type RuleOperator = 'eq' | 'neq' | 'contains' | 'startsWith' | 'endsWith' | 'in'
export type RuleValue = string | number | boolean | string[]
export type RuleCondition = { field: string; operator: RuleOperator; value: RuleValue }
export type GroupRule = {
  id: string
  name: string
  conditions: RuleCondition[]
  matchMode: 'all' | 'any'
  targetGroupIds: string[]
  excludedUserIds: string[]
  removeWhenUnmatched: boolean
  enabled: boolean
  lastEvaluatedAt: string | null
}
export type RulePreview = { matchedCount: number; sampleUsers: Array<{ id: string; email: string; name: string }> }
export type ReconcileResult = { added: number; removed: number; evaluatedUsers: number }

/** One condition while it is being edited. `attribute` and `kind` only count for the attribute field, `role` for the role field. */
export type FieldKind = 'emailDomain' | 'email' | 'name' | 'role' | 'attribute'
export type ConditionForm = {
  field: FieldKind
  attribute: string
  operator: RuleOperator
  value: string
  kind: 'string' | 'number' | 'boolean'
}
export type RuleForm = {
  name: string
  conditions: ConditionForm[]
  matchMode: 'all' | 'any'
  targetGroupIds: string[]
  excludedUserIds: string[]
  removeWhenUnmatched: boolean
}

export const MAX_CONDITIONS = 20
const MAX_IN_VALUES = 50
const ATTRIBUTE_KEY = /^[A-Za-z0-9_.:-]{1,64}$/

export const FIELD_LABELS: Record<FieldKind, string> = {
  emailDomain: '이메일 도메인',
  email: '이메일',
  name: '이름',
  role: '관리자 역할',
  attribute: '사용자 속성',
}

export const OPERATOR_LABELS: Record<RuleOperator, string> = {
  eq: '일치',
  neq: '일치하지 않음',
  contains: '포함',
  startsWith: '이 값으로 시작',
  endsWith: '이 값으로 끝남',
  in: '여러 값 중 하나',
}

/**
 * The role field holds the whole list a person has ("user,helpdesk"), so a plain comparison would miss people.
 * These are the comparisons that find one role exactly; "admin" must not find "app_admin".
 */
const ROLE_CONDITIONS: Record<'none' | 'admin' | DelegatedRole, { label: string; operator: RuleOperator; value: string }> = {
  none: { label: '관리자 역할이 없는 사용자', operator: 'eq', value: 'user' },
  admin: { label: '최고 관리자', operator: 'startsWith', value: 'admin' },
  auditor: { label: '감사 전용 관리자', operator: 'contains', value: 'auditor' },
  helpdesk: { label: '사용자 지원 관리자', operator: 'contains', value: 'helpdesk' },
  app_admin: { label: '앱 관리자', operator: 'contains', value: 'app_admin' },
}
export const ROLE_CHOICES = Object.entries(ROLE_CONDITIONS).map(([key, entry]) => ({ key, label: entry.label }))

/** Which role a comparison finds, or null for one made elsewhere that has no plain name. */
export function roleChoice(condition: { operator: RuleOperator; value: RuleValue }): string | null {
  return Object.entries(ROLE_CONDITIONS).find(([, entry]) => entry.operator === condition.operator && entry.value === condition.value)?.[0] ?? null
}

export function withRole(condition: ConditionForm, key: string): ConditionForm {
  const entry = ROLE_CONDITIONS[key as keyof typeof ROLE_CONDITIONS]
  return entry ? { ...condition, operator: entry.operator, value: entry.value } : condition
}

export const emptyCondition = (): ConditionForm => ({ field: 'emailDomain', attribute: '', operator: 'eq', value: '', kind: 'string' })

/** Another field starts over: what was typed for one field means nothing for the next. */
export function changeField(field: FieldKind): ConditionForm {
  const blank = { ...emptyCondition(), field }
  return field === 'role' ? withRole(blank, 'none') : blank
}

const typed = (value: RuleValue): ConditionForm['kind'] => (typeof value === 'number' ? 'number' : typeof value === 'boolean' ? 'boolean' : 'string')

export function ruleToForm(rule: GroupRule | null): RuleForm {
  if (!rule) return { name: '', conditions: [emptyCondition()], matchMode: 'all', targetGroupIds: [], excludedUserIds: [], removeWhenUnmatched: true }
  return {
    name: rule.name,
    matchMode: rule.matchMode,
    targetGroupIds: rule.targetGroupIds,
    excludedUserIds: rule.excludedUserIds,
    removeWhenUnmatched: rule.removeWhenUnmatched,
    conditions: rule.conditions.map((condition) => ({
      field: condition.field.startsWith('attr:') ? 'attribute' : (condition.field as FieldKind),
      attribute: condition.field.startsWith('attr:') ? condition.field.slice(5) : '',
      operator: condition.operator,
      value: Array.isArray(condition.value) ? condition.value.join(', ') : String(condition.value),
      kind: typed(condition.value),
    })),
  }
}

/** Only an exact comparison of an attribute can be about a number or yes/no; the other operators work on text. */
export const hasValueKind = (condition: ConditionForm) => condition.field === 'attribute' && (condition.operator === 'eq' || condition.operator === 'neq')

/** Addresses are kept in lower case and the server compares letter by letter. */
function cleanText(field: FieldKind, value: string): string {
  const text = value.trim()
  if (field === 'email') return text.toLowerCase()
  if (field === 'emailDomain') return text.toLowerCase().replace(/^@/, '')
  return text
}

/** What is wrong with a condition, in words for under it; null when it can be sent. */
export function conditionProblem(condition: ConditionForm): string | null {
  if (condition.field === 'attribute' && !ATTRIBUTE_KEY.test(condition.attribute.trim())) {
    return condition.attribute.trim() ? '속성 이름은 영문, 숫자, 점, 콜론, 밑줄, 하이픈으로 64자까지 쓸 수 있어요.' : '속성 이름을 입력하세요.'
  }
  if (condition.operator === 'in') {
    const values = splitValues(condition)
    if (!values.length) return '값을 하나 이상 입력하세요.'
    return values.length > MAX_IN_VALUES ? `값은 ${MAX_IN_VALUES}개까지 넣을 수 있어요.` : null
  }
  if (hasValueKind(condition) && condition.kind === 'boolean') return condition.value === 'true' || condition.value === 'false' ? null : '참이나 거짓을 고르세요.'
  if (!cleanText(condition.field, condition.value)) return '값을 입력하세요.'
  if (hasValueKind(condition) && condition.kind === 'number' && !Number.isFinite(Number(condition.value))) return '숫자를 입력하세요.'
  return null
}

const splitValues = (condition: ConditionForm) => condition.value.split(',').map((part) => cleanText(condition.field, part)).filter(Boolean)

function toCondition(condition: ConditionForm): RuleCondition {
  const field = condition.field === 'attribute' ? `attr:${condition.attribute.trim()}` : condition.field
  if (condition.operator === 'in') return { field, operator: 'in', value: splitValues(condition) }
  if (hasValueKind(condition) && condition.kind === 'number') return { field, operator: condition.operator, value: Number(condition.value) }
  if (hasValueKind(condition) && condition.kind === 'boolean') return { field, operator: condition.operator, value: condition.value === 'true' }
  return { field, operator: condition.operator, value: cleanText(condition.field, condition.value) }
}

/**
 * The body for preview, create and update. The server replaces the whole rule, so everything it holds goes back:
 * the people left out of it too, and whether it is on.
 */
export function ruleBody(form: RuleForm, enabled: boolean) {
  return {
    name: form.name.trim(),
    conditions: form.conditions.map(toCondition),
    matchMode: form.matchMode,
    targetGroupIds: form.targetGroupIds,
    excludedUserIds: form.excludedUserIds,
    removeWhenUnmatched: form.removeWhenUnmatched,
    enabled,
  }
}

const SENTENCE_ENDS: Record<RuleOperator, string> = { eq: '일치', neq: '일치하지 않음', contains: '포함', startsWith: '(으)로 시작', endsWith: '(으)로 끝남', in: '중 하나' }

/** One condition as a short line: 이메일 도메인 ‘example.com’ 일치. */
export function describeCondition(condition: RuleCondition): string {
  if (condition.field === 'role') {
    const role = roleChoice(condition)
    if (role) return ROLE_CONDITIONS[role as keyof typeof ROLE_CONDITIONS].label
  }
  const field = condition.field.startsWith('attr:') ? `속성 ${condition.field.slice(5)}` : (FIELD_LABELS[condition.field as FieldKind] ?? condition.field)
  const value = Array.isArray(condition.value)
    ? condition.value.join(', ')
    : typeof condition.value === 'boolean' ? (condition.value ? '참' : '거짓') : String(condition.value)
  const end = SENTENCE_ENDS[condition.operator] ?? condition.operator
  return `${field} ‘${value}’${end.startsWith('(') ? '' : ' '}${end}`
}
