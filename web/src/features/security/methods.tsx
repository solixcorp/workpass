import { useQuery } from '@tanstack/react-query'
import { BellRingIcon, ChevronDownIcon, KeyRoundIcon, MailIcon, MessageSquareIcon, MicrochipIcon, MonitorSmartphoneIcon, RectangleEllipsisIcon, SmartphoneIcon, type LucideIcon } from 'lucide-react'
import { Skeleton } from '@/components/ui/skeleton'
import { myProfileQuery, securityStateQuery } from '@/lib/me'
import { enrollmentQuery } from '@/lib/mfa'
import { pushDevicesQuery } from '@/lib/push-device'
import { CodesPage, DuoPage, PhoneCodesPage, TokensPage } from './factor-pages'
import { LoadError, NextLink, StateCard } from './method-page'
import { codesBy, methodLines, nextLabel, stepView } from './method-state'
import { usePasskeys } from './passkey-query'
import { PasskeysPage } from './passkeys'
import { PasswordPage } from './password-page'
import { protection } from './protection'
import { PushDevicesPage } from './push-devices-section'
import { LinkRow, Rows } from './row'
import type { MethodView } from './views'

const ICON: Record<MethodView, LucideIcon> = {
  passkey: KeyRoundIcon,
  password: RectangleEllipsisIcon,
  totp: SmartphoneIcon,
  sms: MessageSquareIcon,
  otp: MailIcon,
  hotp: MicrochipIcon,
  duo: BellRingIcon,
  push: MonitorSmartphoneIcon,
}

/** How well the account is protected, and the way to the one thing to do next. */
export function AccountState() {
  const { data, error } = useQuery(enrollmentQuery)
  const passkeys = usePasskeys()
  // That it could not be read is said once, by the methods below.
  if (!data) return error ? null : <Skeleton className="h-19 rounded-lg" />
  if (!data.mustEnroll && passkeys.loading) return <Skeleton className="h-19 rounded-lg" />
  const { tone, title, text, next } = protection(data, passkeys.list?.length ?? null)
  return <StateCard tone={tone} title={title} text={text} action={next ? <NextLink step={stepView(next, codesBy(data))} label={nextLabel(next, codesBy(data))} tone={tone} /> : null} />
}

/** Every way to sign in and how it stands, each opening its own page. */
export function MethodRows() {
  const enrollment = useQuery(enrollmentQuery)
  const passkeys = usePasskeys()
  const push = useQuery(pushDevicesQuery)
  const state = useQuery(securityStateQuery)
  const profile = useQuery(myProfileQuery)
  const view = enrollment.data ?? null
  const loading = enrollment.isPending || passkeys.loading || push.isPending || state.isPending || profile.isPending
  const { lines, unavailable } = methodLines(view, {
    passkeys: passkeys.off ? 'off' : (passkeys.list?.length ?? null),
    // Only phones and tablets approve; a computer enrolled before that rule is counted apart.
    devices: push.data ? push.data.devices.filter((device) => device.usable !== false).length : null,
    computers: push.data?.devices.filter((device) => device.usable === false).length ?? 0,
    passwordChangedAt: state.data?.passwordChangedAt ?? null,
    phone: profile.data ? { verified: profile.data.phoneVerified, smsAvailable: profile.data.smsAvailable } : null,
  })

  return (
    <section aria-labelledby="security-methods" className="flex flex-col gap-3">
      <h2 id="security-methods" className="text-md font-semibold tracking-[-0.01em] text-ink">
        로그인 방법
      </h2>
      {loading ? (
        <Skeleton className="h-96 rounded-lg" />
      ) : (
        <>
          {view ? null : <LoadError text="2차 인증 방법을 불러오지 못했어요." query={enrollment} />}
          <Rows>
            {lines.map((line) => (
              <LinkRow key={line.view} icon={line.view === 'otp' && view && !profile.data && codesBy(view) === 'sms' ? MessageSquareIcon : ICON[line.view]} title={line.label} hint={line.hint} search={{ view: line.view }} />
            ))}
          </Rows>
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
        </>
      )}
    </section>
  )
}

export function MethodPage({ view }: { view: MethodView }) {
  if (view === 'passkey') return <PasskeysPage />
  if (view === 'password') return <PasswordPage />
  if (view === 'push') return <PushDevicesPage />
  if (view === 'hotp') return <TokensPage />
  if (view === 'sms') return <PhoneCodesPage />
  return view === 'duo' ? <DuoPage /> : <CodesPage method={view} />
}
