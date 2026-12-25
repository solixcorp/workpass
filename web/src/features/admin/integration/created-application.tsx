import { Link } from '@tanstack/react-router'
import { ChevronRightIcon } from 'lucide-react'
import { useEffect, useRef } from 'react'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Item, ItemActions, ItemContent, ItemDescription, ItemTitle } from '@/components/ui/item'
import { appCapabilities, isApprovalMethod, protocolForMethod } from '@/lib/integrations'
import type { CreatedApplication } from '@/lib/new-application'
import { WorkpassAddresses } from './addresses'
import { CreatedApprovalSetup } from './approval-setup'
import type { AppTab } from './application-page'
import { CopyField, Section, SettingRow } from './parts'

type Step = { tab: AppTab; title: string; description: string }

/** What is left to do for this app, only what the server can do for its kind. */
function nextSteps({ method, clientType, enabled, logoutSet }: CreatedApplication): Step[] {
  const can = appCapabilities(protocolForMethod(method), clientType)
  return [
    ...(enabled ? [] : [{ tab: 'assignments' as const, title: '사용할 사람 정하고 켜기', description: '지금은 꺼져 있어요. 할당을 정한 뒤 위쪽 스위치로 켜세요.' }]),
    ...(method === 'swa' ? [{ tab: 'sign-on' as const, title: '공유 계정 등록', description: '함께 쓰는 계정이 있으면 등록하세요. 없으면 각자 자기 계정을 등록해서 써요.' }] : []),
    ...(method === 'saml' ? [{ tab: 'sign-on' as const, title: '보내는 속성 정하기', description: '앱이 요구하는 이름으로 이메일, 이름, 그룹을 보내요.' }] : []),
    ...(can.logout && !logoutSet
      ? [{
          tab: 'sign-on' as const,
          title: '앱에서도 함께 로그아웃',
          description: method === 'saml' ? 'WorkPass에서 로그아웃할 때 알릴 앱의 로그아웃 주소(SLO)를 넣어요.' : '접근을 끊을 때 앱에 알리도록 백채널 로그아웃 주소를 넣어요.',
        }]
      : []),
    ...(can.provisioning ? [{ tab: 'provisioning' as const, title: '계정 자동으로 만들기', description: '앱에 SCIM 서버가 있으면 사용자를 만들고, 그만둔 사람을 비활성화해요.' }] : []),
    ...(can.entitlements ? [{ tab: 'entitlements' as const, title: '앱 안에서의 권한 나누기', description: '관리자, 편집자 같은 권한을 그룹에 주고 앱에 전달해요.' }] : []),
  ]
}

function outcome({ method, enabled }: CreatedApplication): string {
  if (!enabled) return '아직 꺼져 있어서 아무도 볼 수 없어요.'
  if (method === 'api') return '켜져 있어요. 아래 값으로 바로 토큰을 받을 수 있어요.'
  if (method === 'bookmark') return '켜져 있어요. 허용한 사람의 포털에 바로 보여요.'
  if (method === 'swa') return '켜져 있어요. 이제 로그인할 계정을 등록하세요.'
  return '켜져 있어요. 이제 앱 쪽에 아래 값을 입력하면 로그인할 수 있어요.'
}

/** The end of adding an app: what to carry over to the other side, and what to set up next. */
export function CreatedApplicationPage({ app }: { app: CreatedApplication }) {
  const heading = useRef<HTMLDivElement>(null)
  useEffect(() => {
    window.scrollTo(0, 0)
    heading.current?.focus({ preventScroll: true })
  }, [])
  const steps = nextSteps(app)
  const approval = isApprovalMethod(app.method) ? app.method : null
  return (
    <div className="mx-auto flex w-full max-w-4xl flex-col gap-6">
      <div ref={heading} tabIndex={-1} className="outline-none">
        <PageHeader
          title={`${app.name} 앱을 만들었어요`}
          description={outcome(app)}
          actions={
            <Button asChild>
              <Link to="/admin/applications/$slug" params={{ slug: app.slug }}>
                앱 열기
              </Link>
            </Button>
          }
        />
      </div>
      {app.iconFailed ? (
        <Alert>
          <AlertDescription>로고는 올리지 못했어요. 앱을 연 뒤 ‘정보 편집’에서 다시 올리세요.</AlertDescription>
        </Alert>
      ) : null}
      {app.clientId && (!approval || app.clientSecret) ? (
        <Section title="클라이언트 자격 증명">
          {approval ? null : <SettingRow title="클라이언트 ID" description="앱 설정에 넣는 값이에요. 언제든 다시 볼 수 있어요.">
            <CopyField label="클라이언트 ID" value={app.clientId} />
          </SettingRow>}
          {app.clientSecret ? (
            <SettingRow title="클라이언트 비밀키" description="지금만 볼 수 있어요. 이 화면을 떠나기 전에 앱의 설정에 넣어 두세요. 잃어버리면 새로 발급해야 해요.">
              <CopyField label="클라이언트 비밀키" value={app.clientSecret} />
            </SettingRow>
          ) : (
            <SettingRow title="클라이언트 비밀키">
              <span className="text-sm text-ink-2">이 유형의 앱은 비밀키를 안전하게 둘 곳이 없어서 PKCE로 보호해요.</span>
            </SettingRow>
          )}
        </Section>
      ) : null}
      {approval ? <CreatedApprovalSetup slug={app.slug} method={approval} /> : <WorkpassAddresses slug={app.slug} protocol={protocolForMethod(app.method)} service={app.method === 'api'} />}
      {steps.length ? (
        <section className="flex flex-col gap-3">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">이어서 할 수 있어요</h2>
          <ul className="grid gap-2.5 md:grid-cols-2">
            {steps.map((step) => (
              <li key={step.title} className="flex">
                <Item variant="outline" size="sm" className="flex-nowrap" asChild>
                  <Link to="/admin/applications/$slug" params={{ slug: app.slug }} hash={step.tab}>
                    <ItemContent className="gap-0.5">
                      <ItemTitle>{step.title}</ItemTitle>
                      <ItemDescription className="line-clamp-none text-[13px]">{step.description}</ItemDescription>
                    </ItemContent>
                    <ItemActions className="text-ink-3">
                      <ChevronRightIcon className="size-4" />
                    </ItemActions>
                  </Link>
                </Item>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </div>
  )
}
