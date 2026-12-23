import { describe, expect, test } from 'bun:test'
import { canCallAdminApi } from '../../web/src/lib/admin-roles'
import {
  gatewaySecretReason,
  prepareAllowlist,
  prepareGateway,
  prepareJob,
  prepareSiem,
  ruleConditions,
  ruleLetsIn,
  siemErrorText,
  slugProblem,
  suggestSlug,
  type GatewayApp,
  type GatewayDraft,
  type RuleDraft,
  type SiemDraft,
  type SiemStream,
} from '../../web/src/features/integrations/forms'
import { countItems, integrationSearch, openGroups, openTab, SECTION_GROUPS } from '../../web/src/features/integrations/sections'

type Session = Parameters<typeof canCallAdminApi>[0]
const groupsFor = (role: string) => openGroups((method, path) => canCallAdminApi({ user: { role } } as unknown as Session, method, path))
const values = (role: string) => groupsFor(role).flatMap((group) => group.sections.map((section) => section.value as string))

describe('the sections of the integrations page', () => {
  test('each section is there once and the address keeps only a known one', () => {
    const all = SECTION_GROUPS.flatMap((group) => group.sections.map((section) => section.value as string))
    expect(all).toHaveLength(16)
    expect(new Set(all).size).toBe(16)
    expect(integrationSearch({ tab: 'pam', other: 1 })).toEqual({ tab: 'pam' })
    for (const tab of ['overview', 'nope', '', 1, null, undefined, ['pam'], '__proto__']) expect(integrationSearch({ tab })).toEqual({})
  })

  test('a role sees the sections whose list the server would answer, and no empty group', () => {
    expect(values('admin')).toHaveLength(16)
    expect(values('user,auditor')).toEqual([])
    // The server's app_admin rule names `logout-approvals`; the route is `oidc-logout-approvals`, so it stays closed.
    expect(values('user,app_admin')).toEqual(['claims'])
    expect(groupsFor('user,app_admin')).toHaveLength(1)
  })

  test('a section the role may not open falls back to the overview', () => {
    expect(openTab('pam', groupsFor('admin'))).toBe('pam')
    expect(openTab('pam', groupsFor('user,app_admin'))).toBe('overview')
    expect(openTab('claims', groupsFor('user,app_admin'))).toBe('claims')
    expect(openTab('claims', groupsFor('user,auditor'))).toBe('overview')
    expect(openTab(undefined, groupsFor('admin'))).toBe('overview')
  })

  test('counts what is on across lists', () => {
    expect(countItems([{ hooks: [{ enabled: 1 }, { enabled: 0 }] }, { workflows: [{ enabled: true, last_error: 'x' }] }])).toEqual({ total: 3, on: 2, failing: 1 })
    expect(countItems([{ approvals: [{ uri: 'a' }] }])).toEqual({ total: 1, on: 1, failing: 0 })
    expect(countItems([{ providers: [] }, null])).toEqual({ total: 0, on: 0, failing: 0 })
  })
})

const stream = { slug: 'logs', provider: 'splunk_hec', endpoint_url: 'https://a.example.com/x' } as SiemStream
const siem: SiemDraft = { name: ' Logs ', slug: 'logs', provider: 'splunk_hec', endpointUrl: 'https://a.example.com/x', workspaceId: '', secret: '', eventTypes: 'a.b, c.d\na.b' }

describe('audit log streams', () => {
  test('an unchanged secret is left out, not sent empty', () => {
    const prepared = prepareSiem({ ...siem, endpointUrl: 'https://a.example.com/other' }, stream, ['logs'])
    expect(prepared).toEqual({ error: null, body: { name: 'Logs', provider: 'splunk_hec', endpointUrl: 'https://a.example.com/other', eventTypes: ['a.b', 'c.d'] } })
  })

  test('another server or another tool needs a new secret', () => {
    for (const change of [{ endpointUrl: 'https://b.example.com/x' }, { endpointUrl: 'https://a.example.com:8443/x' }, { provider: 'datadog' as const }]) {
      expect(prepareSiem({ ...siem, ...change }, stream, []).error).toContain('새 인증 키')
      expect(prepareSiem({ ...siem, ...change, secret: 'new' }, stream, [])).toMatchObject({ error: null, body: { secret: 'new' } })
    }
  })

  test('a new stream needs a free identifier, an https address and a secret', () => {
    expect(prepareSiem({ ...siem, secret: 's' }, null, ['logs']).error).toContain('이미')
    expect(prepareSiem(siem, null, []).error).toContain('인증 키')
    expect(prepareSiem({ ...siem, secret: 's', endpointUrl: 'http://a.example.com' }, null, []).error).toContain('https')
    expect(prepareSiem({ ...siem, secret: 's' }, null, [])).toMatchObject({ error: null, body: { slug: 'logs', secret: 's' } })
  })

  test('Sentinel needs a workspace and a Base64 key', () => {
    const sentinel = { ...siem, provider: 'sentinel' as const, secret: 'c2VjcmV0' }
    expect(prepareSiem(sentinel, null, []).error).toContain('워크스페이스')
    expect(prepareSiem({ ...sentinel, workspaceId: 'w', secret: 'not base64' }, null, []).error).toContain('Base64')
    expect(prepareSiem({ ...sentinel, workspaceId: ' w ' }, null, [])).toMatchObject({ error: null, body: { workspaceId: 'w' } })
  })

  test('delivery errors read in Korean', () => {
    expect(siemErrorText('Receiver returned HTTP 401')).toContain('인증 키')
    expect(siemErrorText('Receiver returned HTTP 500')).toContain('500')
    expect(siemErrorText('something else')).toBe('something else')
  })
})

const app = { slug: 'wiki', upstream_origin: 'https://wiki.example.com' } as GatewayApp
const gateway: GatewayDraft = {
  name: 'Wiki',
  slug: 'wiki',
  upstream: 'https://wiki.example.com/',
  access: 'everyone',
  groups: ['g1'],
  requireMfa: false,
  secret: '',
  headers: { header_user: 'X-Remote-User', header_email: 'X-Remote-Email', header_name: 'X-Remote-Name', header_groups: 'X-Remote-Groups' },
}

describe('apps behind the gateway', () => {
  test('chosen groups with none chosen is never sent, since the server reads that as everyone', () => {
    expect(prepareGateway({ ...gateway, access: 'groups', groups: [] }, app, []).error).toContain('그룹')
    expect(prepareGateway({ ...gateway, access: 'groups' }, app, [])).toMatchObject({ error: null, body: { allowed_group_ids: ['g1'] } })
    expect(prepareGateway(gateway, app, [])).toMatchObject({ error: null, body: { allowed_group_ids: [] } })
  })

  test('the key is left out when unchanged and asked for again when the origin changes', () => {
    const same = prepareGateway(gateway, app, [])
    expect(same.error === null && 'secret' in same.body).toBeFalse()
    expect(gatewaySecretReason('https://WIKI.example.com', app)).toBeNull()
    expect(prepareGateway({ ...gateway, upstream: 'https://other.example.com' }, app, []).error).toContain('새 서명 키')
    expect(prepareGateway({ ...gateway, upstream: 'https://other.example.com', secret: 'k'.repeat(32) }, app, []).error).toBeNull()
    expect(prepareGateway({ ...gateway, secret: 'short' }, app, []).error).toContain('32자')
  })

  test('refuses an address with a path and headers that clash', () => {
    expect(prepareGateway({ ...gateway, upstream: 'https://wiki.example.com/a' }, app, []).error).toContain('경로 없이')
    expect(prepareGateway({ ...gateway, headers: { ...gateway.headers, header_name: 'X-REMOTE-USER' } }, app, []).error).toContain('서로 달라야')
    expect(prepareGateway({ ...gateway, headers: { ...gateway.headers, header_name: 'X-WorkPass-Gateway-Token' } }, app, []).error).toContain('서명')
    expect(prepareGateway({ ...gateway, headers: { ...gateway.headers, header_name: 'Remote' } }, app, []).error).toContain('X-')
  })
})

describe('device rules', () => {
  const rule: RuleDraft = { requireManaged: true, requireDiskEncrypted: false, requireEdrHealthy: false, allowedOsFamilies: ['macos'], maxRiskScore: 50, enforcementMode: 'enforce' }
  const report = { user_email: 'Admin@example.com', os_family: 'macos', managed: 1, disk_encrypted: 0, edr_healthy: 0, risk_score: 50, reported_at: '2026-01-02T00:00:00Z', expires_at: '2026-01-03T00:00:00Z' }
  const now = Date.parse('2026-01-02T12:00:00Z')

  test('judges by the latest report that still counts', () => {
    expect(ruleLetsIn(rule, 'admin@example.com', [report], now)).toBeTrue()
    expect(ruleLetsIn(rule, 'admin@example.com', [], now)).toBeFalse()
    expect(ruleLetsIn({ ...rule, enforcementMode: 'observe' }, 'admin@example.com', [], now)).toBeTrue()
    expect(ruleLetsIn(rule, 'admin@example.com', [report], Date.parse(report.expires_at))).toBeFalse()
    expect(ruleLetsIn(rule, 'admin@example.com', [report, { ...report, managed: 0, reported_at: '2026-01-02T01:00:00Z' }], now)).toBeFalse()
    expect(ruleLetsIn({ ...rule, maxRiskScore: 49 }, 'admin@example.com', [report], now)).toBeFalse()
    expect(ruleLetsIn({ ...rule, allowedOsFamilies: ['windows'] }, 'admin@example.com', [report], now)).toBeFalse()
  })

  test('names the conditions that matter', () => {
    const stored = { require_managed: 1, require_disk_encrypted: 0, require_edr_healthy: 0, allowed_os_families: '["macos","ios"]', max_risk_score: 100, enforcement_mode: 'enforce' as const, updated_at: '' }
    expect(ruleConditions(stored)).toEqual(['회사가 관리하는 기기', 'macOS, iOS'])
    expect(ruleConditions({ ...stored, allowed_os_families: 'broken', max_risk_score: 30 })).toEqual(['회사가 관리하는 기기', '위험 점수 30 이하'])
  })
})

describe('small forms', () => {
  test('identifiers', () => {
    expect(suggestSlug(' HQ Server #1 ')).toBe('hq-server-1')
    expect(suggestSlug('본사')).toBe('')
    expect(slugProblem('a', [], 2)).not.toBeNull()
    expect(slugProblem('a-', [])).not.toBeNull()
    expect(slugProblem('hq', ['hq'])).toContain('이미')
    expect(slugProblem('hq', [])).toBeNull()
  })

  test('attribute names and job contents', () => {
    expect(prepareAllowlist(false, 'x y')).toEqual({ error: null, body: null })
    expect(prepareAllowlist(true, '')).toEqual({ error: null, body: [] })
    expect(prepareAllowlist(true, 'department\n부서').error).toContain('부서')
    expect(prepareAllowlist(true, Array.from({ length: 33 }, (_, i) => `a${i}`).join('\n')).error).toContain('32')
    expect(prepareJob('create_user', '', '[]').error).not.toBeNull()
    expect(prepareJob('create_user', '', '{').error).not.toBeNull()
    expect(prepareJob('update_user', ' 7 ', '{"a":1}')).toEqual({ error: null, body: { action: 'update_user', payload: { a: 1 }, targetExternalId: '7' } })
  })
})
