import type { Prepared } from '@/lib/governance'

// Self-service registration and profile questions (src/registration/routes.ts)

export type RegistrationField = { key: string; label: string; required: boolean; placeholder?: string }
export type RegistrationConfig = {
  enabled: boolean
  requireAdminApproval: boolean
  allowedEmailDomains: string[]
  defaultGroupIds: string[]
  fields: RegistrationField[]
}
export type PublicRegistrationConfig = Pick<RegistrationConfig, 'enabled' | 'fields' | 'requireAdminApproval'>
export type RegistrationRequest = {
  id: string
  email: string
  name: string
  status: 'pending_approval' | 'activated' | 'rejected'
  createdAt: string
  attributes: Record<string, unknown>
}
export type ProfilePrompt = {
  id: string
  attributeKey: string
  label: string
  description: string
  fieldType: 'text' | 'select'
  options: string[]
  minLoginCount: number
  targetGroupIds: string[]
  required: boolean
  position: number
  enabled: boolean
}
export type MissingField = Pick<ProfilePrompt, 'id' | 'attributeKey' | 'label' | 'description' | 'fieldType' | 'options' | 'required'>

const problem = (error: string) => ({ error })
const KEY = /^[A-Za-z0-9_.:-]{1,64}$/
const KEY_PROBLEM = '속성 이름은 영문, 숫자, _ . : - 만 64자까지 쓸 수 있어요.'
export const MAX_FIELDS = 32
export const MAX_OPTIONS = 50

/** One domain per comma, space or line, without a leading @; each once. */
export function prepareDomains(text: string): Prepared<string[]> {
  const domains = [...new Set(text.split(/[\s,]+/).map((entry) => entry.trim().toLowerCase().replace(/^@/, '')).filter(Boolean))]
  if (domains.length > 100) return problem('도메인은 100개까지 정할 수 있어요.')
  const wrong = domains.find((domain) => domain.length > 253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(domain))
  return wrong ? problem(`‘${wrong}’은(는) 메일 도메인이 아니에요. example.com처럼 입력하세요.`) : { error: null, body: domains }
}

/** `index` is the question being changed, or null for a new one. */
export function prepareField(draft: { key: string; label: string; placeholder: string; required: boolean }, fields: readonly RegistrationField[], index: number | null): Prepared<RegistrationField[]> {
  const key = draft.key.trim()
  const label = draft.label.trim()
  if (!label) return problem('질문을 입력하세요.')
  if (!KEY.test(key)) return problem(KEY_PROBLEM)
  if (fields.some((field, i) => i !== index && field.key === key)) return problem('같은 속성에 저장하는 질문이 이미 있어요.')
  const placeholder = draft.placeholder.trim()
  const field: RegistrationField = { key, label, required: draft.required, ...(placeholder ? { placeholder } : {}) }
  return { error: null, body: index === null ? [...fields, field] : fields.map((entry, i) => (i === index ? field : entry)) }
}

export function moved<T>(list: readonly T[], from: number, to: number): T[] {
  if (to < 0 || to >= list.length) return [...list]
  const next = [...list]
  next.splice(to, 0, ...next.splice(from, 1))
  return next
}

export type PromptDraft = Omit<ProfilePrompt, 'id' | 'minLoginCount'> & { minLoginCount: string }
export type PromptBody = Omit<ProfilePrompt, 'id'>

export function preparePrompt(draft: PromptDraft, others: readonly ProfilePrompt[]): Prepared<PromptBody> {
  const attributeKey = draft.attributeKey.trim()
  const label = draft.label.trim()
  if (!label) return problem('질문을 입력하세요.')
  if (!KEY.test(attributeKey)) return problem(KEY_PROBLEM)
  // The server keeps one question per attribute and answers a second one with a bare error.
  if (others.some((prompt) => prompt.attributeKey === attributeKey)) return problem('같은 속성에 저장하는 질문이 이미 있어요.')
  const options = [...new Set(draft.options.map((option) => option.trim()).filter(Boolean))]
  if (draft.fieldType === 'select' && options.length === 0) return problem('고를 수 있는 답을 하나 이상 입력하세요.')
  if (options.some((option) => option.length > 128)) return problem('답은 128자까지 쓸 수 있어요.')
  const minLoginCount = Number(draft.minLoginCount)
  if (draft.minLoginCount.trim() === '' || !Number.isInteger(minLoginCount) || minLoginCount < 1 || minLoginCount > 10_000) {
    return problem('로그인 수는 1에서 10,000 사이의 정수로 입력하세요.')
  }
  return {
    error: null,
    body: {
      attributeKey,
      label,
      description: draft.description.trim(),
      fieldType: draft.fieldType,
      options: draft.fieldType === 'select' ? options : [],
      minLoginCount,
      targetGroupIds: draft.targetGroupIds,
      required: draft.required,
      position: draft.position,
      enabled: draft.enabled,
    },
  }
}

export const promptBody = ({ id: _id, ...prompt }: ProfilePrompt): PromptBody => prompt

/** Only answers that say something are sent: the server refuses an empty choice, and an empty text would be stored. */
export function answered(fields: readonly Pick<MissingField, 'attributeKey'>[], values: Readonly<Record<string, string>>): Record<string, string> {
  return Object.fromEntries(fields.map((field) => [field.attributeKey, (values[field.attributeKey] ?? '').trim()]).filter(([, value]) => value))
}

export type RegistrationErrors = { name?: string; email?: string; fields: Record<string, string> }

/** What the sign-up form still needs; null when it can be sent. */
export function registrationProblems(input: { name: string; email: string; values: Readonly<Record<string, string>> }, fields: readonly RegistrationField[]): RegistrationErrors | null {
  const errors: RegistrationErrors = { fields: {} }
  if (!input.name.trim()) errors.name = '이름을 입력해 주세요.'
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(input.email.trim())) errors.email = '이메일 주소를 확인해 주세요.'
  for (const field of fields) {
    if (field.required && !input.values[field.key]?.trim()) errors.fields[field.key] = '이 항목은 꼭 입력해야 해요.'
  }
  return errors.name || errors.email || Object.keys(errors.fields).length ? errors : null
}
