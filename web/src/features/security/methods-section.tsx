import { useQuery } from '@tanstack/react-query'
import { BellRingIcon, ChevronDownIcon, KeyRoundIcon, MailIcon, MessageSquareIcon, MicrochipIcon, MonitorSmartphoneIcon, ShieldAlertIcon, ShieldCheckIcon, SmartphoneIcon, type LucideIcon } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { cn } from 'cn'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { DropdownMenuItem } from '@/components/ui/dropdown-menu'
import { Skeleton } from '@/components/ui/skeleton'
import { loginConfigQuery } from '@/lib/fingerprint'
import { enrollmentQuery, type EnrollmentView } from '@/lib/mfa'
import { BackupDialog, DisableDialog, EnrollmentDialogs, HotpTokenRow, VerificationDialog } from './mfa-section'
import { usePasskeys } from './passkeys'
import { protection, type NextStep } from './protection'
import { usePushDevices } from './push-devices-section'
import { Row, ROW_BUTTON, RowMenu, Rows } from './row'

type Flow = 'totp' | 'otp' | 'hotp' | 'backup' | 'disable' | null
type Method = EnrollmentView['methods'][number]

const ICON: Record<Method['key'], LucideIcon> = { totp: SmartphoneIcon, otp: MailIcon, hotp: MicrochipIcon, duo: BellRingIcon }

/** How one signs in and proves it: the account's state first, then what is used, then what could be added. */
export function MethodsSection() {
  const { data, isPending, error } = useQuery(enrollmentQuery)
  const { data: config } = useQuery(loginConfigQuery)
  const passkeyAllowed = Boolean(config?.login.passkey)
  const passkeys = usePasskeys(passkeyAllowed)
  const push = usePushDevices()
  const [flow, setFlow] = useState<Flow>(null)

  if (error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>로그인 방법을 불러오지 못했어요.</AlertDescription>
      </Alert>
    )
  }
  if (isPending) return <Skeleton className="h-64 rounded-lg" />

  const state = protection(data, passkeys.count)
  const byKey = Object.fromEntries(data.methods.map((method) => [method.key, method])) as Partial<Record<Method['key'], Method>>
  const texted = byKey.otp?.signIn?.icon === 'sms'
  const nextLabel: Record<NextStep, string> = { totp: '인증 앱 설정', otp: texted ? '문자 코드 설정' : '이메일 코드 설정', hotp: '보안 토큰 등록', passkey: '패스키 추가' }
  const start = (step: NextStep) => (step === 'passkey' ? passkeys.add() : setFlow(step))

  const used: ReactNode[] = []
  const addable: ReactNode[] = []
  const unavailable: Array<{ label: string; why: string }> = []

  const addButton = (label: string, onClick: () => void, disabled = false) => (
    <Button variant="outline" size="sm" className={ROW_BUTTON} disabled={disabled} onClick={onClick}>
      {label}
    </Button>
  )

  // Backup codes and turning the factor off belong to the authenticator app and the codes together.
  const manageable = data.backupCodes.available || data.disable.available || Boolean(data.disable.blockedReason)
  const manageOn = (['totp', 'otp'] as const).find((key) => byKey[key]?.state === 'enrolled')
  const manage = manageable ? (
    <RowMenu label="인증 앱과 일회용 코드">
      {data.backupCodes.available ? <DropdownMenuItem onSelect={() => setFlow('backup')}>백업 코드 새로 받기</DropdownMenuItem> : null}
      <DropdownMenuItem variant="destructive" disabled={!data.disable.available} onSelect={() => setFlow('disable')}>
        2차 인증 끄기
      </DropdownMenuItem>
    </RowMenu>
  ) : null
  const locked = data.disable.blockedReason ? ' 관리자가 필수로 정해서 끌 수 없어요.' : ''

  for (const key of ['totp', 'otp', 'hotp', 'duo'] as const) {
    const method = byKey[key]
    if (!method) continue
    const tokens = key === 'hotp' ? data.hotpTokens : []
    const hint = {
      totp: '휴대폰의 인증 앱에 나오는 6자리 코드로 확인해요.',
      otp: method.signIn?.description ?? '받은 코드로 확인해요.',
      hotp: '버튼을 누르면 코드를 보여주는 작은 기기예요.',
      duo: '회사 Duo에 같은 이메일로 등록돼 있으면 바로 쓸 수 있어요.',
    }[key]
    const icon = key === 'otp' && texted ? MessageSquareIcon : ICON[key]
    const add = method.actions.includes('enroll') || method.actions.includes('add')
    if (method.state === 'enrolled' || tokens.length > 0) {
      used.push(
        <Row
          key={key}
          icon={icon}
          title={method.label}
          hint={key === manageOn ? hint + locked : hint}
          actions={
            key === manageOn ? (
              manage
            ) : key === 'hotp' && add ? (
              addButton('토큰 추가', () => setFlow('hotp'))
            ) : null
          }
        >
          {tokens.length ? (
            <ul className="flex flex-col pb-1.5">
              {tokens.map((token) => (
                <HotpTokenRow key={token.id} view={data} id={token.id} label={token.label} createdAt={token.createdAt} verified={token.verified} />
              ))}
            </ul>
          ) : null}
        </Row>,
      )
    } else if (method.state === 'available') {
      addable.push(<Row key={key} icon={icon} title={method.label} hint={hint} actions={add ? addButton('설정', () => setFlow(key as 'totp' | 'otp' | 'hotp')) : null} />)
    } else {
      unavailable.push({ label: method.label, why: method.state === 'blocked' ? '관리자가 막았어요.' : '회사에서 아직 준비하지 않았어요.' })
    }
  }
  // Both switched off by the administrator while the account still has them: they can still be turned off.
  if (!manageOn && manageable) {
    used.push(<Row key="manage" icon={SmartphoneIcon} title="인증 앱과 일회용 코드" hint={`관리자가 막은 방법이에요.${locked}`} actions={manage} />)
  }

  if (passkeyAllowed) {
    const row = (
      <Row
        key="passkey"
        icon={KeyRoundIcon}
        title="패스키"
        hint={passkeys.failed ? '목록을 불러오지 못했어요.' : '지문, 얼굴, 화면 잠금으로 비밀번호 없이 로그인해요.'}
        actions={addButton('추가', passkeys.add, passkeys.adding)}
      >
        {passkeys.list}
      </Row>
    )
    if (passkeys.count === 0) addable.push(row)
    else used.push(row)
  }

  const pushRow = (
    <Row
      key="push"
      icon={MonitorSmartphoneIcon}
      title="승인 기기"
      hint={push.failed ? '목록을 불러오지 못했어요.' : '다른 곳에서 로그인할 때 이 기기에 뜨는 숫자를 눌러 확인해요.'}
      actions={push.canRegister ? addButton('이 브라우저 등록', push.register) : null}
    >
      {push.list}
    </Row>
  )
  if (push.count === 0) addable.push(pushRow)
  else used.push(pushRow)

  return (
    <section aria-labelledby="security-methods" className="flex flex-col gap-3">
      <h2 id="security-methods" className="sr-only">
        로그인 방법
      </h2>
      <div
        role="status"
        className={cn('flex flex-wrap items-center gap-x-3 gap-y-3 rounded-lg px-4 py-4', state.tone === 'warn' ? 'bg-warn-soft' : 'bg-tint')}
      >
        {state.tone === 'warn' ? <ShieldAlertIcon aria-hidden="true" className="size-5 shrink-0 text-warn-text" /> : <ShieldCheckIcon aria-hidden="true" className="size-5 shrink-0 text-ok-text" />}
        <div className="flex min-w-0 flex-1 basis-60 flex-col">
          <p className="text-md font-semibold tracking-[-0.01em] text-ink">{state.title}</p>
          <p className="text-[13px] break-keep text-ink-2">{state.text}</p>
        </div>
        {state.next ? (
          <Button variant={state.tone === 'warn' ? 'default' : 'outline'} className={ROW_BUTTON} disabled={state.next === 'passkey' && passkeys.adding} onClick={() => start(state.next!)}>
            {nextLabel[state.next]}
          </Button>
        ) : null}
      </div>

      {used.length ? (
        <>
          <h3 className="mt-2 text-sm font-semibold text-ink">쓰고 있는 방법</h3>
          <Rows>{used}</Rows>
        </>
      ) : null}
      {addable.length ? (
        <>
          <h3 className="mt-2 text-sm font-semibold text-ink">추가할 수 있는 방법</h3>
          <Rows>{addable}</Rows>
        </>
      ) : null}
      {unavailable.length ? (
        <details className="group">
          <summary className="flex min-h-8 w-fit cursor-pointer list-none items-center gap-1.5 text-[13px] text-ink-3 max-md:min-h-10 [&::-webkit-details-marker]:hidden">
            <ChevronDownIcon aria-hidden="true" className="size-3.5 -rotate-90 group-open:rotate-0" />
            지금 쓸 수 없는 방법 {unavailable.length}개
          </summary>
          <ul className="flex flex-col gap-1 pt-1 pl-5 text-[13px] text-ink-2">
            {unavailable.map((method) => (
              <li key={method.label}>
                <span className="text-ink">{method.label}</span> · {method.why}
              </li>
            ))}
          </ul>
        </details>
      ) : null}

      <EnrollmentDialogs view={data} kind={flow === 'totp' || flow === 'otp' || flow === 'hotp' ? flow : null} onClose={() => setFlow(null)} />
      {/* New backup codes and turning the factor off take the same reverification as adding one. */}
      <VerificationDialog view={data} open={(flow === 'backup' || flow === 'disable') && data.verification.required} onClose={() => setFlow(null)} />
      <BackupDialog view={data} open={flow === 'backup' && !data.verification.required} onClose={() => setFlow(null)} />
      <DisableDialog view={data} open={flow === 'disable' && !data.verification.required} onClose={() => setFlow(null)} />
      {passkeys.dialogs}
      {push.dialogs}
    </section>
  )
}
