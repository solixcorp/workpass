import type { PortalApplication } from '@/lib/queries'

/** From this many apps on, typing a name is quicker than looking for it. */
export const SEARCH_FROM = 9

const UNGROUPED = '기타'

/**
 * The apps by category, in the order they came, with the uncategorized ones last. The headings are only there
 * to tell groups apart, so a single group has none.
 */
export function groupApplications(applications: PortalApplication[]): Array<{ heading: string | null; items: PortalApplication[] }> {
  const groups = new Map<string, PortalApplication[]>()
  for (const application of applications) {
    const key = application.categoryGroup?.trim() || UNGROUPED
    const items = groups.get(key)
    if (items) items.push(application)
    else groups.set(key, [application])
  }
  const entries = [...groups].sort(([a], [b]) => Number(a === UNGROUPED) - Number(b === UNGROUPED))
  return entries.map(([heading, items]) => ({ heading: entries.length > 1 ? heading : null, items }))
}

const INITIALS = [...'ㄱㄲㄴㄷㄸㄹㅁㅂㅃㅅㅆㅇㅈㅉㅊㅋㅌㅍㅎ']
const VOWELS = 'ㅏ ㅐ ㅑ ㅒ ㅓ ㅔ ㅕ ㅖ ㅗ ㅗㅏ ㅗㅐ ㅗㅣ ㅛ ㅜ ㅜㅓ ㅜㅔ ㅜㅣ ㅠ ㅡ ㅡㅣ ㅣ'.split(' ')
const FINALS = ' ㄱ ㄲ ㄱㅅ ㄴ ㄴㅈ ㄴㅎ ㄷ ㄹ ㄹㄱ ㄹㅁ ㄹㅂ ㄹㅅ ㄹㅌ ㄹㅍ ㄹㅎ ㅁ ㅂ ㅂㅅ ㅅ ㅆ ㅇ ㅈ ㅊ ㅋ ㅌ ㅍ ㅎ'.split(' ')

/**
 * A name as the keys that type it, without case or spaces. A Hangul syllable changes while it is typed (구 → 국 →
 * 구그 → 구글), so comparing keys keeps "구글" in the list the whole way instead of losing it at "국".
 */
function keys(text: string): string {
  return text
    .normalize('NFC')
    .toLowerCase()
    .replace(/\s+/g, '')
    .replace(/[가-힣]/g, (syllable) => {
      const code = syllable.charCodeAt(0) - 0xac00
      return INITIALS[Math.floor(code / 588)]! + VOWELS[Math.floor((code % 588) / 28)]! + FINALS[code % 28]!
    })
}

/** The apps whose name holds the query, those that start with it first. */
export function findApplications(applications: PortalApplication[], query: string): PortalApplication[] {
  const wanted = keys(query)
  if (!wanted) return applications
  const found = applications.map((application) => ({ application, at: keys(application.name).indexOf(wanted) })).filter(({ at }) => at >= 0)
  return [...found.filter(({ at }) => at === 0), ...found.filter(({ at }) => at > 0)].map(({ application }) => application)
}

/** What stands in for a missing icon: the first letter or digit of the name. */
export function monogram(name: string): string {
  const letter = name.normalize('NFC').match(/[\p{L}\p{N}]/u)?.[0] ?? [...name.trim()][0] ?? '?'
  return letter.toUpperCase()
}
