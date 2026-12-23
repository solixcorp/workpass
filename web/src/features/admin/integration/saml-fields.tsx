import { useMutation } from '@tanstack/react-query'
import { FileUpIcon } from 'lucide-react'
import { useRef, useState } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Field, FieldContent, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { ApiError, apiFetch } from '@/lib/api'
import {
  draftWithMetadata,
  METADATA_LIMIT,
  NAME_ID_FORMATS,
  NAME_ID_LABELS,
  type NameIdFormat,
  type SamlDraft,
  type SamlSettings,
} from '@/lib/saml-draft'
import { SettingRow, UriListField } from './parts'

/** The registration of a SAML app, for a new one and for an existing one alike. */
export function SamlFields({
  draft,
  onChange,
  registered,
}: {
  draft: SamlDraft
  onChange: (draft: SamlDraft) => void
  /** The entity id of an existing registration, which cannot change. */
  registered?: string
}) {
  const patch = (next: Partial<SamlDraft>) => onChange({ ...draft, ...next })
  return (
    <>
      <MetadataRow draft={draft} onChange={onChange} registered={registered} />
      {registered === undefined ? (
        <SettingRow title="엔티티 ID" description="서비스 제공자(앱)가 자신을 부르는 이름이에요.">
          <Input id="saml-entity" aria-label="엔티티 ID" autoComplete="off" spellCheck={false} placeholder="https://app.example.com/saml/metadata" value={draft.entityId} onChange={(event) => patch({ entityId: event.target.value })} />
        </SettingRow>
      ) : null}
      <SettingRow title="ACS 주소" description="로그인 결과(어서션)를 받는 주소예요. https여야 해요. 첫 번째 주소를 기본으로 써요.">
        <UriListField label="ACS 주소" placeholder="https://app.example.com/saml/acs" values={draft.acsUrls} onChange={(acsUrls) => patch({ acsUrls })} />
      </SettingRow>
      <SettingRow title="로그아웃 주소 (SLO)" description="한쪽에서 로그아웃하면 이 주소로 알려 앱에서도 로그아웃해요. 선택 사항이에요.">
        <Input id="saml-slo" aria-label="앱의 로그아웃 주소" autoComplete="off" spellCheck={false} placeholder="https://app.example.com/saml/slo" value={draft.sloUrl} onChange={(event) => patch({ sloUrl: event.target.value })} />
      </SettingRow>
      <SettingRow title="NameID 형식" description="앱에 사용자를 알려 주는 값의 형식이에요. 앱이 따로 정하지 않았다면 이메일 주소를 쓰세요.">
        <Select value={draft.nameIdFormat} onValueChange={(value) => patch({ nameIdFormat: value as NameIdFormat })}>
          <SelectTrigger aria-label="NameID 형식">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectGroup>
              {NAME_ID_FORMATS.map((format) => (
                <SelectItem key={format} value={format}>
                  {NAME_ID_LABELS[format]}
                </SelectItem>
              ))}
            </SelectGroup>
          </SelectContent>
        </Select>
      </SettingRow>
      <SettingRow title="로그인 요청 서명" description="앱이 보낸 로그인 요청이 진짜인지 서명으로 확인해요.">
        <Field orientation="horizontal">
          <Switch id="saml-signed" checked={draft.wantAuthnRequestsSigned} onCheckedChange={(wantAuthnRequestsSigned) => patch({ wantAuthnRequestsSigned })} />
          <FieldContent>
            <FieldLabel htmlFor="saml-signed">서명된 요청만 받기</FieldLabel>
            <FieldDescription>Slack, GitHub, Google Workspace처럼 요청에 서명하지 않는 앱이면 끄세요. 꺼도 로그인 결과는 등록한 ACS 주소로만 보내요.</FieldDescription>
          </FieldContent>
        </Field>
      </SettingRow>
      <SettingRow
        title="서명 인증서"
        description={draft.wantAuthnRequestsSigned ? '앱이 로그인 요청에 서명할 때 쓰는 RSA 인증서(PEM)예요.' : '앱이 서명할 때 쓰는 RSA 인증서(PEM)예요. 서명을 요구하지 않으면 비워 둘 수 있어요.'}
      >
        <Textarea id="saml-cert" aria-label="서명 인증서" rows={6} spellCheck={false} className="font-mono text-xs" placeholder={'-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----'} value={draft.signingCertificate} onChange={(event) => patch({ signingCertificate: event.target.value })} />
        {registered === undefined ? <FieldDescription>이 시스템의 메타데이터 주소와 로그인 주소는 앱을 만든 뒤 상세 화면에 나와요.</FieldDescription> : null}
      </SettingRow>
    </>
  )
}

/** Fills the form from the metadata file the app gives out. Nothing is saved: the person checks it first. */
function MetadataRow({ draft, onChange, registered }: { draft: SamlDraft; onChange: (draft: SamlDraft) => void; registered?: string }) {
  const file = useRef<HTMLInputElement>(null)
  const [xml, setXml] = useState('')
  const [result, setResult] = useState<{ ok: boolean; text: string } | null>(null)
  const read = useMutation({
    mutationFn: async (source: string | File) => {
      const text = typeof source === 'string' ? source : source.size > METADATA_LIMIT ? null : await source.text()
      if (text === null || new Blob([text]).size > METADATA_LIMIT) throw new Error('메타데이터는 256KB 이하여야 해요.')
      return apiFetch<SamlSettings>('/api/admin/saml/parse-metadata', { method: 'POST', body: JSON.stringify({ xml: text }) })
    },
    onSuccess: (metadata) => {
      const filled = draftWithMetadata(draft, metadata, registered)
      setResult({ ok: filled.draft !== null, text: filled.text })
      if (filled.draft) {
        onChange(filled.draft)
        setXml('')
      }
    },
    onError: (error) =>
      setResult({
        ok: false,
        text:
          error instanceof ApiError
            ? error.status === 400
              ? '메타데이터를 읽지 못했어요. 앱(서비스 제공자)의 메타데이터 XML이 맞는지 확인하세요.'
              : '메타데이터를 읽지 못했어요. 잠시 후 다시 시도하세요.'
            : /[가-힣]/.test(error.message) ? error.message : '메타데이터를 읽지 못했어요. 연결을 확인하고 다시 시도하세요.',
      }),
  })
  const start = (source: string | File) => {
    setResult(null)
    read.mutate(source)
  }
  return (
    <SettingRow title="메타데이터로 채우기" description="앱이 준 메타데이터 XML을 붙여넣거나 파일을 고르면 아래 값을 자동으로 채워요. 선택 사항이에요.">
      <Textarea aria-label="메타데이터 XML" rows={3} spellCheck={false} className="max-h-40 font-mono text-xs" placeholder="<EntityDescriptor …>" value={xml} disabled={read.isPending} onChange={(event) => setXml(event.target.value)} />
      <input
        ref={file}
        type="file"
        hidden
        accept=".xml,application/xml,text/xml,application/samlmetadata+xml"
        aria-label="메타데이터 파일"
        onChange={(event) => {
          const chosen = event.target.files?.[0]
          event.target.value = ''
          if (chosen) start(chosen)
        }}
      />
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" variant="outline" size="sm" disabled={read.isPending || !xml.trim()} onClick={() => start(xml)}>
          {read.isPending ? <Spinner data-icon="inline-start" /> : null}
          붙여넣은 내용으로 채우기
        </Button>
        <Button type="button" variant="outline" size="sm" disabled={read.isPending} onClick={() => file.current?.click()}>
          <FileUpIcon data-icon="inline-start" />
          XML 파일 고르기
        </Button>
      </div>
      {result ? (
        <Alert variant={result.ok ? 'success' : 'destructive'}>
          <AlertDescription className="wrap-anywhere">{result.text}</AlertDescription>
        </Alert>
      ) : null}
    </SettingRow>
  )
}
