import { describe, expect, test } from 'bun:test'
import { compileAuditQuery } from '../../src/audit/query'
import {
  auditFiltersFrom,
  auditParams,
  auditSearch,
  filterApps,
  HIDE_READS,
  matchesText,
  memberCount,
  NO_AUDIT_FILTERS,
  THREAT_SEARCH,
  userSearchFields,
  waitingFirst,
  withoutPasswordPath,
} from '../../web/src/features/admin/list-logic'
import { auditSummary, resourceText, type AuditEvent } from '../../web/src/features/audit/types'
import { eventLabel } from '../../web/src/lib/audit-labels'

const types = ['authentication', 'app']
const options = { page: 1, limit: 25, trace: null, now: Date.parse('2026-12-24T00:00:00Z') }
const params = (filters: Partial<typeof NO_AUDIT_FILTERS>, extra: Partial<Parameters<typeof auditParams>[1]> = {}) =>
  auditParams({ ...NO_AUDIT_FILTERS, ...filters }, { ...options, ...extra })

describe('the audit log filters', () => {
  test('plain browsing leaves reads out, in words the server understands', () => {
    expect(params({}).get('query')).toBe(HIDE_READS)
    expect(() => compileAuditQuery(HIDE_READS)).not.toThrow()
  })

  test('asking for reads, or searching, leaves nothing out', () => {
    expect(params({ reads: true }).has('query')).toBe(false)
    expect(params({ q: 'avery' }).get('q')).toBe('avery')
    expect(params({ q: 'avery' }).has('query')).toBe(false)
    expect(params({ q: 'type = "app.create"' }).get('query')).toBe('type = "app.create"')
  })

  test('the choices become the parameters of the list', () => {
    const sent = params({ result: 'failure', range: '24h', user: 'u1', role: 'target' }, { prefix: 'authentication.' })
    expect(sent.get('outcome')).toBe('failure')
    expect(sent.get('from')).toBe('2026-12-23T00:00:00.000Z')
    expect(sent.get('eventPrefix')).toBe('authentication.')
    expect(sent.get('targetUserId')).toBe('u1')
    // Inside one person's page that person is the only one asked about.
    expect(params({ user: 'u1' }, { userId: 'u2' }).get('userId')).toBe('u2')
  })

  test('the address holds only what differs, and reads back the same', () => {
    const filters = { ...NO_AUDIT_FILTERS, type: 'app', result: 'failure', user: 'u1', role: 'actor', reads: true, origin: 'impersonation' }
    expect(auditFiltersFrom(auditSearch(filters), types)).toEqual(filters)
    expect(Object.values(auditSearch(NO_AUDIT_FILTERS)).every((value) => value === undefined)).toBe(true)
    expect(params({ origin: 'impersonation' }).get('origin')).toBe('impersonation')
  })

  test('an address saying something unknown gives the defaults', () => {
    expect(auditFiltersFrom({ type: 'nope', result: 3, range: 'year', role: 'x', reads: 'yes', origin: 'browser' }, types)).toEqual(NO_AUDIT_FILTERS)
  })

  test("each signal of the overview opens a log the server can answer", () => {
    for (const search of Object.values(THREAT_SEARCH)) {
      const filters = auditFiltersFrom(search, types)
      expect(filters.range).toBe('30d')
      if (filters.q) expect(() => compileAuditQuery(filters.q)).not.toThrow()
      else expect([filters.type, filters.result]).toEqual(['authentication', 'failure'])
    }
  })
})

describe('the other lists', () => {
  test('requests that wait come first, the newest first within each part', () => {
    const rows = [
      { id: 'a', status: 'approved', createdAt: '2026-12-23' },
      { id: 'b', status: 'pending', createdAt: '2026-12-20' },
      { id: 'c', status: 'denied', createdAt: '2026-12-24' },
      { id: 'd', status: 'pending', createdAt: '2026-12-22' },
    ]
    expect(waitingFirst(rows).map((row) => row.id)).toEqual(['d', 'b', 'c', 'a'])
    expect(rows[0]!.id).toBe('a')
  })

  test('apps narrow by category, kind, state and text together', () => {
    const app = (name: string, extra: object = {}) => ({ name, slug: name.toLowerCase(), binding: null, protocol: 'oidc', categoryGroup: 'HR', enabled: true, ...extra })
    const apps = [app('Pay', { binding: 'client-77' }), app('Mail', { categoryGroup: null, protocol: 'bookmark' }), app('Old', { enabled: false })]
    const all = { term: '', category: 'all', kind: 'all', state: 'all' }
    const names = (filters: Partial<typeof all>) => filterApps(apps, { ...all, ...filters }).map((entry) => entry.name)
    expect(names({})).toEqual(['Pay', 'Mail', 'Old'])
    expect(names({ category: 'none' })).toEqual(['Mail'])
    expect(names({ category: 'HR', state: 'off' })).toEqual(['Old'])
    expect(names({ kind: 'oidc', term: 'CLIENT-7' })).toEqual(['Pay'])
  })

  test('text matches any of the fields, and nothing typed matches all', () => {
    expect(matchesText('  ', 'x')).toBe(true)
    expect(matchesText('TEAM', 'design', 'Design team', null)).toBe(true)
    expect(matchesText('sales', 'design', undefined)).toBe(false)
  })

  test('an address is searched by address, a Korean name by name, plain letters by both', () => {
    expect(userSearchFields('avery@')).toEqual(['email'])
    expect(userSearchFields('한 유찬')).toEqual(['name'])
    expect(userSearchFields('avery')).toEqual(['email', 'name'])
  })
})

describe('what the second round shows', () => {
  test('the summary describes the recorded action and never assigns an old event a new origin', () => {
    const event: AuditEvent = {
      id: 'event-25', occurred_at: '2026-12-25T00:00:00.000Z', event_type: 'app.access_granted', outcome: 'success', request_path: '/app',
      actor_user_id: 'u1', actor: { name: 'Avery Stone', email: 'avery@example.test' }, target_user_id: null, target: null, client_ip: null, event_context: null,
      resource: { id: 'deleted-app', kind: 'app', name: '계산대 (테스트)' }, client: { label: 'Linux PC · Chrome 143', browser: 'Chrome', os: 'Linux', kind: 'computer' },
    }
    expect(auditSummary(event, '수원시, 대한민국')).toBe('Avery Stone 님의 계정으로 Linux PC Chrome 143에서 ‘계산대 (테스트)’ 앱 접근이 처음 허용됐어요 · 수원시, 대한민국')
    expect(auditSummary({ ...event, event_type: 'authentication.opaque.login', resource: null }, null)).toMatch(/로그인했어요\.$/)
    expect(auditSummary({ ...event, origin: { kind: 'client', name: '동기화' } }, null)).toStartWith('앱 동기화의 요청으로')
  })
  test('a thing is said by name, and by kind and short id once the name is gone', () => {
    expect(resourceText({ kind: 'group', id: 'f689e01a-a31b-4493-88e5-14b5c6e266d2', name: 'Sales' })).toBe('Sales')
    expect(resourceText({ kind: 'group', id: 'f689e01a-a31b-4493-88e5-14b5c6e266d2', name: null })).toBe('그룹 f689e01a')
    // A key that reads is kept whole.
    expect(resourceText({ kind: 'app', id: 'hub-wiki', name: null })).toBe('앱 hub-wiki')
    expect(resourceText({ kind: 'policy', id: null, name: null })).toBe('정책')
  })

  test('the account.* events are told as what happens to an organization', () => {
    expect(['account.create', 'account.update', 'account.delete'].map(eventLabel)).toEqual(['조직 생성', '조직 수정', '조직 삭제'])
  })

  test('member counts and the request for people without a password', () => {
    expect([memberCount({ memberCount: 0 }), memberCount({ memberCount: 1200 }), memberCount({})]).toEqual(['0명', '1,200명', '—'])
    expect(withoutPasswordPath('', 25, 0)).toBe('/api/admin/users-without-password?limit=25&offset=0')
    expect(withoutPasswordPath('한 유찬&x', 25, 50)).toBe('/api/admin/users-without-password?limit=25&offset=50&q=%ED%95%9C+%EC%9C%A0%EC%B0%AC%26x')
  })
})
