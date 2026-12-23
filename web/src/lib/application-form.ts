import type { FieldProblem } from './integrations'

/** The fields every app has, checked as the server checks them (src/applications/store.ts). */

/** Pages of the console live at these addresses, so an app with such an identifier could never be opened. */
const TAKEN_SLUGS = ['new', 'wizard']
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000b-\u001f\u007f]/

export function nameProblem(name: string): string | null {
  const text = name.trim()
  return !text || text.length > 128 || CONTROL.test(text) ? '앱 이름을 1자에서 128자 사이로 넣으세요.' : null
}

export function slugProblem(slug: string): string | null {
  if (!slug) return '식별자를 넣으세요. 영문 소문자, 숫자, 하이픈(-)을 쓸 수 있어요.'
  if (!/^[a-z0-9][a-z0-9-]{0,63}$/.test(slug)) return '영문 소문자, 숫자, 하이픈(-)만 쓸 수 있고 글자나 숫자로 시작해야 해요.'
  return TAKEN_SLUGS.includes(slug) ? '이 화면에서 쓰는 이름이라 식별자로 쓸 수 없어요. 다른 값을 넣으세요.' : null
}

export function launchUrlProblem(value: string): string | null {
  const text = value.trim()
  if (!text) return null
  let url: URL | null = null
  try {
    url = new URL(text)
  } catch {
    // Reported below.
  }
  if (!url || url.protocol !== 'https:') return 'https://로 시작하는 주소를 넣으세요.'
  if (url.username || url.password || url.hash) return '주소에 #이나 계정 정보를 넣을 수 없어요.'
  return text.length > 2048 ? '주소가 너무 길어요.' : null
}

/** The WS-Fed address an app gets its answers at. */
export const replyUrlProblem = (value: string) => (value.trim() ? launchUrlProblem(value) : 'https://로 시작하는 주소를 넣으세요.')

/** The problems of the fields an app keeps whatever its sign-in method. */
export function detailProblems(draft: { description: string; categoryGroup: string }): FieldProblem[] {
  const problems: FieldProblem[] = []
  if (draft.description.length > 512 || CONTROL.test(draft.description)) problems.push({ field: 'description', message: '설명은 512자까지 쓸 수 있어요.' })
  if (draft.categoryGroup.trim().length > 64 || CONTROL.test(draft.categoryGroup)) problems.push({ field: 'categoryGroup', message: '분류는 64자까지 쓸 수 있어요.' })
  return problems
}
