import { describe, expect, test } from 'bun:test'
import {
  accessRuleBody, anchorBody, authServerBody, connectorBody, crossAppBody, durationText, errorText, hookBody, isIpAddress, NEW_SECRET_NEEDED,
  oidcProviderBody, originChanged, radiusBody, samlProviderBody, serverTargetBody, stepDraft, syncSummaryText, workflowBody, type Draft,
} from '../../web/src/features/integrations/connection-rules'

const CERT = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'

/** What goes over the wire: undefined keys are gone. */
function sent(draft: Draft<object>): Record<string, unknown> {
  if (!draft.ok) throw new Error(`refused: ${draft.failure.message}`)
  return JSON.parse(JSON.stringify(draft.body)) as Record<string, unknown>
}
const refusedAt = (draft: Draft<object>) => (draft.ok ? null : draft.failure.field)

const oidc = {
  slug: 'partner', name: ' 협력사 ', kind: 'oidc' as const, issuer: 'https://idp.partner.com', clientId: 'workpass', clientSecret: 'top-secret',
  domains: 'Partner.com, sub.partner.com', scopes: 'openid email', autoLinkByEmail: true, jitProvisioning: false, enabled: true,
}
const hook = { slug: 'hr', name: '인사', hookType: 'token.pre_issue', endpointUrl: 'https://hooks.partner.com/a', secret: 'shh', timeout: '2500', failMode: 'fail_closed' }
const target = {
  name: '웹', slug: 'web', protocol: 'ssh' as const, hostname: 'web1.example.com', port: '22', principals: 'deploy, ubuntu', groupIds: ['g1'], ttl: '30', secret: '', requireMfa: true,
}

describe('stored secrets', () => {
  test('an unchanged secret is left out of the request, never sent empty', () => {
    expect(sent(oidcProviderBody({ ...oidc, clientSecret: '' }, { issuer: oidc.issuer }))).not.toHaveProperty('clientSecret')
    expect(sent(hookBody({ ...hook, secret: '' }, { endpointUrl: hook.endpointUrl }))).not.toHaveProperty('secret')
    expect(sent(radiusBody({ name: 'VPN', nas: 'vpn', secret: '', ips: '', groupIds: [] }))).not.toHaveProperty('sharedSecret')
    expect(sent(serverTargetBody({ ...target, protocol: 'rdp', port: '3389' }, { hasBastionSecret: true }))).not.toHaveProperty('bastionSecret')
  })

  test('another server needs its own secret, another path on the same server does not', () => {
    const moved = oidcProviderBody({ ...oidc, clientSecret: '', issuer: 'https://evil.partner.net' }, { issuer: oidc.issuer })
    expect(moved).toEqual({ ok: false, failure: { message: NEW_SECRET_NEEDED, field: 'idp-secret' } })
    expect(refusedAt(hookBody({ ...hook, secret: '', endpointUrl: 'https://other.partner.com/a' }, { endpointUrl: hook.endpointUrl }))).toBe('hook-secret')
    expect(hookBody({ ...hook, secret: '', endpointUrl: 'https://hooks.partner.com/b' }, { endpointUrl: hook.endpointUrl }).ok).toBe(true)
    expect(originChanged('https://a.example.com', 'https://a.example.com:8443')).toBe(true)
  })

  test('a new connection cannot be saved without its secret', () => {
    expect(refusedAt(oidcProviderBody({ ...oidc, clientSecret: ' ' }))).toBe('idp-secret')
    expect(refusedAt(hookBody({ ...hook, secret: '' }))).toBe('hook-secret')
    expect(refusedAt(serverTargetBody({ ...target, protocol: 'rdp' }))).toBe('pam-secret')
  })
})

describe('external sign-in', () => {
  test('domains are lowercased, and an edit does not touch on and off', () => {
    expect(sent(oidcProviderBody(oidc))).toMatchObject({ name: '협력사', emailDomains: ['partner.com', 'sub.partner.com'], enabled: true })
    expect(sent(oidcProviderBody(oidc, { issuer: oidc.issuer }))).not.toHaveProperty('enabled')
  })

  test('addresses the server would not call are refused on their field', () => {
    for (const issuer of ['http://idp.partner.com', 'https://127.0.0.1', 'https://localhost', 'https://idp.partner.com?x=1', 'idp']) {
      expect(refusedAt(oidcProviderBody({ ...oidc, issuer }))).toBe('idp-issuer')
    }
    expect(refusedAt(oidcProviderBody(oidc, undefined, ['partner']))).toBe('idp-slug')
  })

  test('a private key is never accepted where a certificate belongs', () => {
    const saml = { slug: 'p', name: 'P', entityId: 'e', ssoUrl: 'https://idp.partner.com/sso', certificate: CERT, domains: '', autoLinkByEmail: true, jitProvisioning: false, wantAssertionsSigned: true, enabled: false }
    expect(samlProviderBody(saml, false).ok).toBe(true)
    expect(refusedAt(samlProviderBody({ ...saml, certificate: `${CERT}\n-----BEGIN PRIVATE KEY-----` }, false))).toBe('saml-idp-cert')
  })

  test('serial numbers are written one way', () => {
    const anchor = { name: 'CA', certificate: CERT, domains: '', revoked: '0a:1b 2c\nFF, ff', enabled: false }
    expect(sent(anchorBody(anchor, false)).revokedSerials).toEqual(['0A1B2C', 'FF'])
    expect(refusedAt(anchorBody({ ...anchor, revoked: 'xyz' }, false))).toBe('x509-revoked')
  })
})

describe('tokens', () => {
  const server = { slug: 'pay', name: '결제', description: '', audiences: 'https://pay.example.com', scopes: 'openid pay:read', ttl: '3600', rules: [] }

  test('claims may not replace the token’s own, and need a known scope', () => {
    expect(refusedAt(authServerBody({ ...server, rules: [{ name: 'sub', source: 'email' }] }, false))).toBe('cas-claim-0')
    expect(refusedAt(authServerBody({ ...server, rules: [{ name: 'mail', source: 'email', scope: 'pay:write' }] }, false))).toBe('cas-scope-0')
    expect(sent(authServerBody({ ...server, rules: [{ name: 'mail', source: 'email', attribute: 'old', scope: '' }] }, false)).claimRules).toEqual([{ name: 'mail', source: 'email' }])
  })

  test('the default server’s name and lifetimes over a day are refused', () => {
    expect(refusedAt(authServerBody({ ...server, slug: 'v1' }, false))).toBe('cas-slug')
    expect(refusedAt(authServerBody({ ...server, ttl: '86401' }, false))).toBe('cas-ttl')
  })

  test('a server-to-server rule cannot be limited to groups', () => {
    expect(refusedAt(accessRuleBody({ name: 'r', clientIds: ['a'], groupIds: ['g'], grants: ['client_credentials'] }))).toBe('cas-policy-groups')
    expect(accessRuleBody({ name: 'r', clientIds: ['a'], groupIds: ['g'], grants: ['authorization_code'] }).ok).toBe(true)
  })

  test('cross-app access takes one public key, and a person only with delegation', () => {
    const jwk = { kty: 'EC', crv: 'P-256', alg: 'ES256', x: 'x', y: 'y' }
    const grant = { name: 'g', clientId: 'agent', issuer: 'https://agent.example.com', publicKey: JSON.stringify(jwk), resources: 'https://a.example.com', scopes: '', delegation: false, subject: 'user-1', ttl: '900' }
    expect(sent(crossAppBody(grant))).toMatchObject({ allowUserDelegation: false, allowedSubject: null, publicKeyJwk: jwk })
    expect(sent(crossAppBody({ ...grant, delegation: true })).allowedSubject).toBe('user-1')
    for (const wrong of [{ ...jwk, d: 'private' }, { keys: [jwk] }, { ...jwk, alg: undefined }]) {
      expect(refusedAt(crossAppBody({ ...grant, publicKey: JSON.stringify(wrong) }))).toBe('cross-app-key')
    }
  })
})

describe('directory and RADIUS', () => {
  test('an edit sends only what the server lets change', () => {
    const draft = { name: 'AD', slug: 'ad', kind: 'active_directory' as const, domains: 'example.com', syncGroups: true }
    expect(Object.keys(sent(connectorBody(draft, true))).sort()).toEqual(['allowedDomains', 'name', 'syncGroups'])
    expect(refusedAt(connectorBody(draft, false, ['ad']))).toBe('dir-slug')
  })

  test('only whole addresses: the server does not know ranges', () => {
    expect(['203.0.113.10', '2001:db8::1'].every(isIpAddress)).toBe(true)
    expect(['10.0.0.0/24', '300.1.1.1', 'vpn.example.com', '10.0.0'].some(isIpAddress)).toBe(false)
    expect(refusedAt(radiusBody({ name: 'VPN', nas: 'vpn', secret: '', ips: '10.0.0.0/24', groupIds: [] }))).toBe('radius-ips')
  })

  test('the code is not a choice: an edit says nothing about it', () => {
    expect(Object.keys(sent(radiusBody({ name: 'VPN', nas: 'vpn', secret: 's'.repeat(16), ips: '', groupIds: ['g1'] }))).sort()).toEqual(['allowedGroupIds', 'allowedIps', 'name', 'nasIdentifier', 'sharedSecret'])
  })

  test('the last run in words', () => {
    expect(syncSummaryText('{"created":2,"updated":0,"deactivated":1,"skipped":0,"groupsSynced":3}')).toBe('추가 2명 · 비활성화 1명 · 그룹 3개')
    expect(syncSummaryText('{"created":0}')).toBe('바뀐 내용 없음')
    expect(syncSummaryText(null)).toBeNull()
  })
})

describe('workflows', () => {
  test('a stored workflow survives opening and saving', () => {
    const steps = [
      { kind: 'add_to_group' as const, groupId: 'g1' },
      { kind: 'set_user_attribute' as const, key: 'active', value: false },
      { kind: 'set_user_attribute' as const, key: 'level', value: 3 },
      { kind: 'revoke_user_sessions' as const },
      { kind: 'send_webhook' as const, url: 'https://hooks.example.com/x' },
    ]
    const drafts = steps.map((step, index) => stepDraft(`s${index}`, step))
    expect(sent(workflowBody({ name: 'w', trigger: 'identity.user.create', outcome: 'any', steps: drafts }))).toEqual({
      name: 'w', triggerEventType: 'identity.user.create', conditionOutcome: null, steps,
    })
  })

  test('the problem points at the step it is in', () => {
    const steps = [stepDraft('a', { kind: 'revoke_user_sessions' }), stepDraft('b')]
    expect(refusedAt(workflowBody({ name: 'w', trigger: 'identity.user.create', outcome: 'any', steps }))).toBe('b-group')
  })
})

describe('servers', () => {
  test('minutes in the form, seconds to the server, none for RDP', () => {
    expect(sent(serverTargetBody(target))).toMatchObject({ maxTtlSeconds: 1800, allowedPrincipals: ['deploy', 'ubuntu'], port: 22 })
    expect(sent(serverTargetBody({ ...target, protocol: 'rdp', secret: 'x'.repeat(32) }))).not.toHaveProperty('maxTtlSeconds')
    expect(refusedAt(serverTargetBody({ ...target, ttl: '481' }))).toBe('pam-ttl')
  })

  test('a host, not an address, and at least one group', () => {
    expect(refusedAt(serverTargetBody({ ...target, hostname: 'https://web1.example.com' }))).toBe('pam-host')
    expect(refusedAt(serverTargetBody({ ...target, groupIds: [] }))).toBe('pam-groups')
  })
})

describe('words', () => {
  test('refusals to delete something that is on read the same everywhere', () => {
    for (const message of ['Disable first', 'Disable the workflow before deleting it', 'Disable the target before deleting it']) {
      expect(errorText(new Error(message), 'x')).toBe('먼저 꺼야 삭제할 수 있어요.')
    }
  })

  test('English answers are translated or replaced, Korean ones shown', () => {
    expect(errorText(new Error('Invalid step 2'), '못했어요.', (message) => (message === 'Invalid step 2' ? '2단계' : undefined))).toBe('2단계')
    expect(errorText(new Error('boom'), '못했어요.')).toBe('못했어요.')
    expect(errorText(new Error('이미 있어요.'), '못했어요.')).toBe('이미 있어요.')
  })

  test('durations', () => {
    expect([45, 900, 5400, 86_400].map(durationText)).toEqual(['45초', '15분', '1시간 30분', '24시간'])
  })
})
