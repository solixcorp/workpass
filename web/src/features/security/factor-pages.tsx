import { useQuery } from '@tanstack/react-query'
import { BanIcon, BellRingIcon, LifeBuoyIcon, MailIcon, MessageSquareIcon, ShieldOffIcon, SmartphoneIcon } from 'lucide-react'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { enrollmentQuery, type EnrollmentView } from '@/lib/mfa'
import { LoadError, MethodFrame, Registered } from './method-page'
import { codesBy, codesLabel, isOn, methodOf, NOT_SET, whyNot } from './method-state'
import { BackupDialog, DisableDialog, EnrollmentDialogs, HotpTokenRow, VerificationDialog } from './mfa-section'
import { Row, ROW_BUTTON, Rows } from './row'

/** Until the methods are read there is only the frame. */
function Reading({ query }: { query: { error: unknown; isFetching: boolean; refetch: () => unknown } }) {
  return query.error ? <LoadError text="이 방법의 상태를 불러오지 못했어요." query={query} /> : <Skeleton className="h-32 rounded-lg" />
}

function Unavailable({ why }: { why: string }) {
  return (
    <Rows>
      <Row icon={BanIcon} title="지금 쓸 수 없어요" hint={why} />
    </Rows>
  )
}

/** The authenticator app, or the codes by email or text. They are turned off together, so both pages can do it. */
export function CodesPage({ method }: { method: 'totp' | 'otp' }) {
  const query = useQuery(enrollmentQuery)
  const view = query.data
  const by = view ? codesBy(view) : null
  const text =
    method === 'totp'
      ? { title: '인증 앱', description: '휴대폰의 인증 앱에 나오는 6자리 코드로 확인해요.' }
      : {
          title: by ? codesLabel(by) : '이메일 또는 문자 코드',
          description: by === 'sms' ? '인증한 휴대전화에 문자로 온 코드로 확인해요.' : by === 'email' ? '이 계정의 이메일로 온 코드로 확인해요.' : '받은 코드로 확인해요.',
        }
  return (
    <MethodFrame view={method} {...text}>
      {view ? <Codes view={view} method={method} /> : <Reading query={query} />}
    </MethodFrame>
  )
}

function Codes({ view, method }: { view: EnrollmentView; method: 'totp' | 'otp' }) {
  const [flow, setFlow] = useState<'enroll' | 'backup' | 'disable' | null>(null)
  const why = whyNot(view, method)
  const on = isOn(view, method)
  const by = codesBy(view)
  const Icon = method === 'totp' ? SmartphoneIcon : by === 'sms' ? MessageSquareIcon : MailIcon
  const close = () => setFlow(null)

  return (
    <>
      {why && !on ? (
        <Unavailable why={why} />
      ) : (
        <Rows>
          {why ? (
            <Row icon={BanIcon} title="켜져 있지만 쓸 수 없어요" hint={why} />
          ) : on ? (
            <Row icon={Icon} title="사용 중" />
          ) : (
            <Row
              icon={Icon}
              title={NOT_SET}
              hint={method === 'totp' ? '백업 코드도 함께 받아요.' : null}
              actions={
                methodOf(view, method)?.actions.includes('enroll') ? (
                  <Button size="sm" className={ROW_BUTTON} onClick={() => setFlow('enroll')}>
                    설정
                  </Button>
                ) : null
              }
            />
          )}
          {on && view.backupCodes.available ? (
            <Row
              icon={LifeBuoyIcon}
              title="백업 코드"
              hint="휴대폰을 잃어버렸을 때 한 번씩 써요. 새로 받으면 이전 코드는 못 써요."
              actions={
                <Button variant="outline" size="sm" className={ROW_BUTTON} onClick={() => setFlow('backup')}>
                  새로 받기
                </Button>
              }
            />
          ) : null}
          {on && (view.disable.available || view.disable.blockedReason) ? (
            <Row
              icon={ShieldOffIcon}
              title="2차 인증 끄기"
              hint={view.disable.available ? `인증 앱, ${codesLabel(by)}, 백업 코드가 모두 꺼져요.` : '관리자가 필수로 정해서 끌 수 없어요.'}
              actions={
                view.disable.available ? (
                  <Button variant="destructive-ghost" size="sm" className={ROW_BUTTON} onClick={() => setFlow('disable')}>
                    끄기
                  </Button>
                ) : null
              }
            />
          ) : null}
        </Rows>
      )}

      {/* Always here: setting the app up ends with its backup codes, when the row above has changed already. */}
      <EnrollmentDialogs view={view} kind={flow === 'enroll' ? method : null} onClose={close} />
      {/* New backup codes and turning the factor off take the same reverification as adding one. */}
      <VerificationDialog view={view} open={(flow === 'backup' || flow === 'disable') && view.verification.required} onClose={close} />
      <BackupDialog view={view} open={flow === 'backup' && !view.verification.required} onClose={close} />
      <DisableDialog view={view} open={flow === 'disable' && !view.verification.required} onClose={close} />
    </>
  )
}

export function TokensPage() {
  const query = useQuery(enrollmentQuery)
  const view = query.data
  const [adding, setAdding] = useState(false)
  const why = view ? whyNot(view, 'hotp') : null
  const canAdd = view && methodOf(view, 'hotp')?.actions.includes('add')

  return (
    <MethodFrame
      view="hotp"
      title="보안 토큰"
      description="버튼을 누르면 6자리 코드를 보여주는 작은 기기예요."
      actions={
        canAdd ? (
          <Button className={ROW_BUTTON} onClick={() => setAdding(true)}>
            토큰 추가
          </Button>
        ) : null
      }
    >
      {view ? (
        <>
          {why ? <Unavailable why={why} /> : null}
          {why && !view.hotpTokens.length ? null : (
            <Registered title="등록한 토큰" empty={view.hotpTokens.length ? null : '아직 없어요.'}>
              <Rows>
                {view.hotpTokens.map((token) => (
                  <HotpTokenRow key={token.id} view={view} id={token.id} label={token.label} createdAt={token.createdAt} verified={token.verified} />
                ))}
              </Rows>
            </Registered>
          )}
          <EnrollmentDialogs view={view} kind={adding ? 'hotp' : null} onClose={() => setAdding(false)} />
        </>
      ) : (
        <Reading query={query} />
      )}
    </MethodFrame>
  )
}

export function DuoPage() {
  const query = useQuery(enrollmentQuery)
  const why = query.data ? whyNot(query.data, 'duo') : null
  return (
    <MethodFrame view="duo" title="Duo" description="휴대폰의 Duo 앱에 온 요청을 승인해서 확인해요.">
      {!query.data ? (
        <Reading query={query} />
      ) : why ? (
        <Unavailable why={why} />
      ) : (
        <Rows>
          <Row icon={BellRingIcon} title="따로 설정하지 않아도 돼요" hint="회사 Duo에 이 계정과 같은 이메일로 등록돼 있으면 바로 쓸 수 있어요." />
        </Rows>
      )}
    </MethodFrame>
  )
}
