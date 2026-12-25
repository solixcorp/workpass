import { UploadIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { FilePicker } from '@/components/file-picker'
import { Button } from '@/components/ui/button'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { ApiError, apiFetch } from '@/lib/api'
import { marked, type Problems } from '@/lib/field-problems'
import {
  SAML_NAME_ID_FORMATS,
  SAML_NAME_ID_LABELS,
  samlDraftFromMetadata,
  type SamlDraft,
  type SamlNameIdFormat,
  type SamlProvider,
} from '@/lib/integrations'
import { CopyField, MoreSettings, SettingRow } from './parts'

const PEM_PLACEHOLDER = '-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----'
const ADVANCED = ['extraAcsUrls', 'sloUrl', 'encryptionCertificate'] as const

/** The registration of a SAML app, for a new app and an existing one alike: what every app needs, then the rest folded. */
export function SamlFields({
  draft,
  setDraft,
  pending,
  importing,
  setImporting,
  editing = false,
  problems,
}: {
  draft: SamlDraft
  setDraft: (draft: SamlDraft) => void
  pending: boolean
  importing: boolean
  setImporting: (importing: boolean) => void
  editing?: boolean
  problems?: Problems
}) {
  const [picked, setPicked] = useState<string | null>(null)
  const [xml, setXml] = useState('')
  const disabled = pending || importing

  async function importMetadata(source: string | File) {
    setImporting(true)
    try {
      const xml = typeof source === 'string' ? source : await source.text()
      const result = await apiFetch<SamlProvider>('/api/admin/saml/parse-metadata', {
        method: 'POST',
        body: JSON.stringify({ xml }),
      })
      if (editing && result.entityId !== draft.entityId) {
        toast.error('메타데이터의 엔티티 ID가 이 앱과 달라요. 앱의 메타데이터를 확인해 주세요.')
        return
      }
      setDraft(samlDraftFromMetadata(result, draft))
      setXml('')
      toast.success('메타데이터에서 설정을 불러왔어요.')
    } catch (error) {
      toast.error(error instanceof ApiError && error.status === 400 ? '이 앱의 SP 메타데이터 XML이 맞는지 확인하세요. 내용을 읽지 못했어요.' : '메타데이터를 읽지 못했어요.')
    } finally {
      setImporting(false)
    }
  }

  return (
    <>
      <SettingRow title="메타데이터로 채우기" description="앱에서 받은 SP 메타데이터 XML이 있으면 아래 값을 한 번에 채워요. 없으면 직접 입력하세요.">
        <Textarea
          aria-label="SP 메타데이터 XML"
          rows={2}
          spellCheck={false}
          className="max-h-48 font-mono text-xs"
          placeholder="<EntityDescriptor …>"
          value={xml}
          disabled={disabled}
          onChange={(event) => setXml(event.target.value)}
        />
        <div className="flex flex-wrap items-center gap-2">
          <FilePicker
            className="max-w-full"
            action={
              <>
                <span className="sr-only">SP 메타데이터 </span>XML 파일 고르기
              </>
            }
            icon={<UploadIcon data-icon="inline-start" />}
            accept=".xml,application/xml,text/xml"
            fileName={picked}
            disabled={disabled}
            onChange={(event) => {
              const file = event.target.files?.[0]
              event.target.value = ''
              if (!file) return
              setPicked(file.name)
              void importMetadata(file)
            }}
          />
          <Button type="button" variant="outline" size="sm" className="min-h-10" disabled={disabled || !xml.trim()} onClick={() => {
            setPicked(null)
            void importMetadata(xml)
          }}>
            붙여 넣은 XML 불러오기
          </Button>
          {importing ? <Spinner /> : null}
        </div>
      </SettingRow>
      <SettingRow title="엔티티 ID" description={editing ? '앱을 만든 뒤에는 바꿀 수 없어요.' : '앱이 자신을 부르는 이름이에요. 만든 뒤에는 바꿀 수 없어요.'} field="entityId" problems={problems}>
        {editing ? (
          <CopyField label="엔티티 ID" value={draft.entityId} />
        ) : (
          <Input
            id="saml-entity"
            aria-label="엔티티 ID"
            autoComplete="off"
            spellCheck={false}
            placeholder="https://app.example.com/saml/metadata"
            disabled={disabled}
            value={draft.entityId}
            {...marked(problems, 'entityId')}
            onChange={(event) => setDraft({ ...draft, entityId: event.target.value })}
          />
        )}
      </SettingRow>
      <SettingRow title="기본 ACS 주소" description="앱에서 로그인 결과(어서션)를 받는 HTTPS 주소예요." field="acsUrl" problems={problems}>
        <Input
          id="saml-acs"
          aria-label="기본 ACS 주소"
          type="url"
          autoComplete="off"
          spellCheck={false}
          placeholder="https://app.example.com/saml/acs"
          disabled={disabled}
          value={draft.acsUrl}
          {...marked(problems, 'acsUrl')}
          onChange={(event) => setDraft({ ...draft, acsUrl: event.target.value })}
        />
      </SettingRow>
      <SettingRow title="로그인 요청 서명 확인" description="켜면 앱이 서명한 로그인 요청만 받아요. 앱이 서명을 지원하지 않으면 끄세요.">
        <Switch
          aria-label="로그인 요청 서명 확인"
          disabled={disabled}
          checked={draft.wantAuthnRequestsSigned}
          onCheckedChange={(checked) => setDraft({ ...draft, wantAuthnRequestsSigned: checked })}
        />
      </SettingRow>
      {draft.wantAuthnRequestsSigned || draft.certificate.trim() ? (
        <SettingRow
          title="서명 인증서"
          description={draft.wantAuthnRequestsSigned ? '로그인 요청 서명을 확인하려면 앱의 RSA 인증서(PEM)가 필요해요.' : '앱의 RSA 인증서(PEM)예요. 선택 사항이에요.'}
          field="signingCertificate"
          problems={problems}
        >
          <Textarea
            id="saml-cert"
            aria-label="서명 인증서"
            required={draft.wantAuthnRequestsSigned}
            rows={4}
            spellCheck={false}
            className="max-h-64 font-mono text-xs"
            placeholder={PEM_PLACEHOLDER}
            disabled={disabled}
            value={draft.certificate}
            {...marked(problems, 'signingCertificate')}
            onChange={(event) => setDraft({ ...draft, certificate: event.target.value })}
          />
        </SettingRow>
      ) : null}
      <MoreSettings title="고급 설정: NameID, 로그아웃, 암호화" fields={ADVANCED} problems={problems}>
        <SettingRow title="NameID 형식" description="앱에 보내는 사용자 식별자의 형식이에요. 앱이 따로 정하지 않았다면 이메일 주소를 쓰세요.">
          <Select value={draft.nameIdFormat} disabled={disabled} onValueChange={(value) => setDraft({ ...draft, nameIdFormat: value as SamlNameIdFormat })}>
            <SelectTrigger aria-label="NameID 형식" className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                {SAML_NAME_ID_FORMATS.map((format) => (
                  <SelectItem key={format} value={format}>
                    {SAML_NAME_ID_LABELS[format]}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        </SettingRow>
        <SettingRow title="추가 ACS 주소" description="로그인 결과를 받는 다른 주소가 있으면 한 줄에 하나씩 최대 9개까지 넣으세요." field="extraAcsUrls" problems={problems}>
          <Textarea
            aria-label="추가 ACS 주소"
            rows={2}
            spellCheck={false}
            placeholder="https://app.example.com/saml/acs/2"
            disabled={disabled}
            value={draft.extraAcsUrls}
            {...marked(problems, 'extraAcsUrls')}
            onChange={(event) => setDraft({ ...draft, extraAcsUrls: event.target.value })}
          />
        </SettingRow>
        <SettingRow title="로그아웃 주소 (SLO)" description="WorkPass에서 로그아웃하면 이 주소로 알려 앱에서도 로그아웃해요." field="sloUrl" problems={problems}>
          <Input
            aria-label="로그아웃 주소"
            type="url"
            autoComplete="off"
            spellCheck={false}
            placeholder="https://app.example.com/saml/slo"
            disabled={disabled}
            value={draft.sloUrl}
            {...marked(problems, 'sloUrl')}
            onChange={(event) => setDraft({ ...draft, sloUrl: event.target.value })}
          />
        </SettingRow>
        {/* A server that cannot keep these settings does not send them for an existing app. */}
        {editing && draft.encryptAssertions === undefined ? null : (
          <SettingRow
            title="로그인 응답 암호화"
            description="응답(어서션)에 담긴 사용자 정보를 앱만 읽을 수 있게 암호화해요. 앱이 AES-256-GCM과 RSA-OAEP(SHA-256)로 암호화한 응답을 풀 수 있을 때만 켜세요."
            field="encryptionCertificate"
            problems={problems}
          >
            <Switch
              aria-label="로그인 응답 암호화"
              disabled={disabled}
              checked={draft.encryptAssertions === true}
              onCheckedChange={(checked) => setDraft({ ...draft, encryptAssertions: checked })}
            />
            {draft.encryptAssertions || draft.encryptionCertificate?.trim() ? (
              <Field>
                <FieldLabel htmlFor="saml-encryption-cert">암호화 인증서</FieldLabel>
                <Textarea
                  id="saml-encryption-cert"
                  required={draft.encryptAssertions === true}
                  rows={4}
                  spellCheck={false}
                  className="max-h-64 font-mono text-xs"
                  placeholder={PEM_PLACEHOLDER}
                  disabled={disabled}
                  value={draft.encryptionCertificate ?? ''}
                  {...marked(problems, 'encryptionCertificate')}
                  onChange={(event) => setDraft({ ...draft, encryptionCertificate: event.target.value })}
                />
                <FieldDescription>
                  앱이 암호화용으로 준 RSA 인증서(PEM)예요. 서명 인증서와 다를 수 있고, 메타데이터를 불러와도 자동으로 채워지지 않아요.
                </FieldDescription>
              </Field>
            ) : null}
          </SettingRow>
        )}
      </MoreSettings>
    </>
  )
}
