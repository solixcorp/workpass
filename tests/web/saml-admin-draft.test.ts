import { describe, expect, test } from 'bun:test'
import {
  normalizeSamlDraft,
  normalizeSamlUrls,
  SamlDraftError,
  samlDraftFromMetadata,
  samlDraftFromProvider,
} from '../../web/src/lib/integrations'

const acs = 'https://app.example.com/saml/acs'
const slo = 'https://app.example.com/saml/slo'

describe('normalizeSamlUrls', () => {
  test('trims addresses, keeps the primary first and sends null for blank SLO', () => {
    expect(normalizeSamlUrls(` ${acs} `, ` ${acs}/2, ${acs}\r\n\n${acs}/3, ${acs}/2,`, '  ')).toEqual({
      acsUrl: acs,
      acsUrls: [acs, `${acs}/2`, `${acs}/3`],
      sloUrl: null,
    })
  })

  test('counts only distinct ACS URLs toward the limit of ten', () => {
    const extra = Array.from({ length: 9 }, (_, i) => `${acs}/${i}`)
    expect(normalizeSamlUrls(acs, [...extra, acs].join('\n'), ` ${slo} `)).toEqual({
      acsUrl: acs,
      acsUrls: [acs, ...extra],
      sloUrl: slo,
    })
    expect(() => normalizeSamlUrls(acs, [...extra, `${acs}/9`].join(','), '')).toThrow(SamlDraftError)
  })

  test('requires a primary address', () => {
    expect(() => normalizeSamlUrls(' ', acs, '')).toThrow(SamlDraftError)
  })

  for (const invalid of ['http://app.example.com', 'https://', 'https://host:bad', 'https://user:pass@host', 'https://@host', `${acs}#fragment`, `${acs}#`]) {
    test(`rejects ${invalid} in any endpoint`, () => {
      expect(() => normalizeSamlUrls(invalid, '', '')).toThrow(SamlDraftError)
      expect(() => normalizeSamlUrls(acs, invalid, '')).toThrow(SamlDraftError)
      expect(() => normalizeSamlUrls(acs, '', invalid)).toThrow(SamlDraftError)
    })
  }
})

describe('SAML provider drafts', () => {
  test('requires a certificate by default, including for legacy providers', () => {
    const draft = samlDraftFromProvider({ entityId: 'urn:app', acsUrl: acs, signingCertificate: '  ' })
    expect(draft.nameIdFormat).toBe('emailAddress')
    expect(draft.wantAuthnRequestsSigned).toBe(true)
    expect(() => normalizeSamlDraft(draft)).toThrow(SamlDraftError)
    expect(normalizeSamlDraft({ ...draft, certificate: '  PEM\n' }).signingCertificate).toBe('PEM')
  })

  test('preserves unsigned requests and an empty certificate when importing or editing', () => {
    const settings = {
      acsUrl: acs,
      acsUrls: [acs, `${acs}/2`],
      sloUrl: null,
      nameIdFormat: 'persistent' as const,
      wantAuthnRequestsSigned: false,
      signingCertificate: '',
    }
    const draft = samlDraftFromProvider({ entityId: 'urn:app', ...settings })
    expect(draft.extraAcsUrls).toBe(`${acs}/2`)
    expect(draft.sloUrl).toBe('')
    expect(normalizeSamlDraft({ ...draft, certificate: ' ' })).toEqual(settings)
  })

  test('sends assertion encryption only when the server or the administrator has set it', () => {
    const provider = { entityId: 'urn:app', acsUrl: acs, signingCertificate: 'PEM' }
    const untouched = normalizeSamlDraft(samlDraftFromProvider(provider))
    expect('encryptAssertions' in untouched || 'encryptionCertificate' in untouched).toBe(false)

    const known = samlDraftFromProvider({ ...provider, encryptAssertions: false, encryptionCertificate: '' })
    expect(normalizeSamlDraft(known)).toMatchObject({ encryptAssertions: false, encryptionCertificate: '' })
    expect(() => normalizeSamlDraft({ ...known, encryptAssertions: true, encryptionCertificate: ' ' })).toThrow(SamlDraftError)
    expect(normalizeSamlDraft({ ...known, encryptAssertions: true, encryptionCertificate: ' ENC\n' })).toMatchObject({
      encryptAssertions: true,
      encryptionCertificate: 'ENC',
    })
  })

  test('keeps the encryption settings when metadata says nothing about them', () => {
    const metadata = { entityId: 'urn:app', acsUrl: `${acs}/new`, signingCertificate: 'NEW' }
    const draft = { ...samlDraftFromProvider(), encryptAssertions: true, encryptionCertificate: 'ENC' }
    expect(samlDraftFromMetadata(metadata, draft)).toMatchObject({ acsUrl: `${acs}/new`, certificate: 'NEW', encryptAssertions: true, encryptionCertificate: 'ENC' })
    expect(samlDraftFromMetadata({ ...metadata, encryptionCertificate: 'OTHER' }, draft).encryptionCertificate).toBe('OTHER')
  })
})
