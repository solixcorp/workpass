import { queryOptions } from '@tanstack/react-query'
import { apiFetch } from '../../lib/api'

export type DetailGroup = 'identity' | 'work' | 'contact' | 'locale'

export type MyDetails = {
  fields: Array<{ key: string; label: string; group: DetailGroup; value: string }>
  attributes: Array<{ key: string; value: string | number | boolean | null }>
}

/** What is kept about the person beyond 내 정보, read-only. */
export const myDetailsQuery = queryOptions({
  queryKey: ['me', 'details'],
  queryFn: () => apiFetch<MyDetails>('/api/me/details'),
})

export type DetailSection = {
  id: DetailGroup | 'attributes'
  title: string
  rows: Array<{ key: string; label: string; value: string }>
}

const GROUP_TITLES: Record<DetailGroup, string> = { identity: '이름과 호칭', work: '업무', contact: '연락처', locale: '언어와 지역' }

const attributeText = (value: string | number | boolean | null) => (value === null ? '—' : typeof value === 'boolean' ? (value ? '예' : '아니요') : String(value))

/** The sections that have something in them, the profile's groups first and the custom attributes last. */
export function detailSections({ fields, attributes }: MyDetails): DetailSection[] {
  const groups = (Object.keys(GROUP_TITLES) as DetailGroup[]).map((id) => ({
    id,
    title: GROUP_TITLES[id],
    rows: fields.filter((field) => field.group === id).map(({ key, label, value }) => ({ key, label, value })),
  }))
  const custom = { id: 'attributes' as const, title: '속성', rows: attributes.map(({ key, value }) => ({ key, label: key, value: attributeText(value) })) }
  return [...groups, custom].filter((section) => section.rows.length)
}
