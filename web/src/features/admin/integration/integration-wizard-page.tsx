import { CircleAlertIcon, LockIcon, RefreshCwIcon, ShieldCheckIcon, WorkflowIcon } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { Checkbox } from '@/components/ui/checkbox'
import { PageHeader } from '@/components/page'
import { Field, FieldContent, FieldDescription, FieldLabel, FieldTitle } from '@/components/ui/field'
import { Switch } from '@/components/ui/switch'
import type { Method } from '@/lib/integrations'
import { useAdminAccess } from '@/lib/use-admin-access'
import { CreateNotAllowed, Form } from './new-integration-page'

/** A capability an app integration can have: on or off, with choices inside. */
function Capability({
  title,
  description,
  checked,
  onChange,
  locked,
  note,
  children,
}: {
  title: string
  description: string
  checked?: boolean
  onChange?: (on: boolean) => void
  locked?: string
  note?: ReactNode
  children?: ReactNode
}) {
  return (
    <div className={`flex flex-col gap-4 rounded-lg border p-5 ${locked ? 'bg-tint' : 'bg-card'}`}>
      <div className="flex items-start justify-between gap-4">
        <div className="flex flex-col gap-1">
          <h3 className={`text-sm font-semibold ${locked ? 'text-ink-3' : 'text-ink'}`}>{title}</h3>
          <p className={`text-[13px] ${locked ? 'text-ink-3' : 'text-ink-2'}`}>{description}</p>
          {locked ? (
            <p className="flex items-center gap-1.5 pt-1 text-xs text-ink-3">
              <CircleAlertIcon className="size-3.5 shrink-0" />
              {locked}
            </p>
          ) : null}
          {note}
        </div>
        {locked ? (
          <LockIcon className="mt-0.5 size-4 shrink-0 text-ink-3" />
        ) : (
          onChange && <Switch aria-label={title} checked={checked} onCheckedChange={onChange} />
        )}
      </div>
      {checked && children ? <div className="flex flex-col gap-3 border-t pt-4">{children}</div> : null}
    </div>
  )
}

function Choice({
  id,
  title,
  description,
  checked,
  onChange,
}: {
  id: string
  title: string
  description: string
  checked: boolean
  onChange: (on: boolean) => void
}) {
  return (
    <FieldLabel htmlFor={id}>
      <Field orientation="horizontal">
        <Checkbox id={id} checked={checked} onCheckedChange={(on) => onChange(on === true)} />
        <FieldContent>
          <FieldTitle>{title}</FieldTitle>
          <FieldDescription>{description}</FieldDescription>
        </FieldContent>
      </Field>
    </FieldLabel>
  )
}

/**
 * The integration wizard: turn on what the app needs, then fill in its details.
 * An app has one sign-in protocol, so single sign-on takes OIDC or SAML, and an
 * API service is its own integration. Capabilities this system does not have are
 * shown locked, with the reason.
 */
export function IntegrationWizardPage() {
  const { can } = useAdminAccess()
  const [sso, setSso] = useState(false)
  const [ssoKind, setSsoKind] = useState<'oidc' | 'saml'>('oidc')
  const [api, setApi] = useState(false)

  if (!can('POST', '/api/admin/applications')) return <CreateNotAllowed />

  const method: Method | null = api ? 'api' : sso ? ssoKind : null

  const header = (
    <>
      <div className="rounded-lg border bg-card p-5">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">제목 없는 통합</h2>
        <p className="pt-1 text-xs text-ink-3">
          마지막 수정: <span className="font-medium text-ink-2">없음</span>
        </p>
      </div>
      <div className="flex flex-col gap-3">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">통합 기능 추가</h2>
        <div className="grid gap-4 md:grid-cols-2">
          <div className="flex flex-col gap-4">
            <div className="flex items-center gap-2 text-[13px] font-medium text-ink-2">
              <ShieldCheckIcon className="size-4" />
              세션 수명 주기 관리
            </div>
            <Capability
              title="SSO (싱글 사인온)"
              description="사용자가 이 시스템으로 앱에 로그인하게 해요."
              checked={sso}
              onChange={(on) => {
                setSso(on)
                if (on) setApi(false)
              }}
            >
              <Choice
                id="wizard-oidc"
                title="OpenID Connect (OIDC)"
                description="OAuth 2.0 위에서 로그인해요. 새로 연동하는 앱, 모바일·클라우드 앱에 권장해요."
                checked={ssoKind === 'oidc'}
                onChange={(on) => on && setSsoKind('oidc')}
              />
              <Choice
                id="wizard-saml"
                title="SAML 2.0"
                description="브라우저가 중개하는 표준 로그인이에요. OIDC를 쓸 수 없을 때 써요."
                checked={ssoKind === 'saml'}
                onChange={(on) => on && setSsoKind('saml')}
              />
              <p className="text-xs text-ink-3">한 앱은 로그인 방식 하나를 써요. 둘 다 필요하면 앱을 따로 만드세요.</p>
            </Capability>
            <Capability
              title="유니버설 로그아웃"
              description="위험이 바뀌면 사용자의 세션과 토큰을 앱에서도 끊어요."
              locked="이 시스템은 앱의 세션을 대신 끊을 수 없어요. 지금은 이 시스템의 세션과 토큰만 끊겨요."
            />
          </div>
          <div className="flex flex-col gap-4">
            <div className="flex items-center gap-2 text-[13px] font-medium text-ink-2">
              <WorkflowIcon className="size-4" />
              ID 수명 주기 관리
            </div>
            <Capability
              title="프로비저닝"
              description="앱을 만든 뒤 앱 상세 화면의 ‘프로비저닝’ 탭에서 사용자 계정 동기화를 설정할 수 있어요."
            />
            <Capability
              title="권한(엔타이틀먼트) 관리"
              description="앱을 만든 뒤 앱 상세 화면의 ‘권한’ 탭에서 사용자가 받을 권한을 설정할 수 있어요."
            />
          </div>
        </div>
        <div className="flex flex-col gap-4 pt-2">
          <div className="flex items-center gap-2 text-[13px] font-medium text-ink-2">
            <RefreshCwIcon className="size-4" />
            기타 연동
          </div>
          <div className="max-w-xl">
            <Capability
              title="API 서비스"
              description="사용자 없이 서버끼리 범위가 정해진 OAuth 2.0 토큰으로 API를 호출해요."
              checked={api}
              onChange={(on) => {
                setApi(on)
                if (on) setSso(false)
              }}
              note={<span className="pt-1 text-xs text-ink-3">켜면 SSO는 꺼져요.</span>}
            />
          </div>
        </div>
      </div>
      {/* the page stacks its parts 32px apart; the heading sits 12px above the form it names */}
      {method ? <h2 className="-mb-5 text-md font-semibold tracking-[-0.01em] text-ink">통합 세부 정보</h2> : null}
    </>
  )

  if (!method) {
    return (
      <div className="mx-auto flex w-full max-w-4xl flex-col gap-8">
        <PageHeader title="통합 마법사" />
        {header}
        <p className="text-sm text-ink-2">위에서 통합 기능을 하나 켜면 세부 정보와 설정 항목이 나와요.</p>
      </div>
    )
  }
  return <Form key={method} method={method} type="web" wizard header={header} />
}
