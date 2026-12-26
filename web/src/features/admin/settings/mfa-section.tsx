import { useQuery } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { ChoiceList, ServerMark, SettingCard, SettingSection } from '@/components/setting-row'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { FieldError } from '@/components/ui/field'
import { isOn, type SettingEntry } from '@/lib/admin-settings'
import { apiFetch } from '@/lib/api'
import { enrollmentQuery } from '@/lib/mfa'
import type { Place } from '@/features/location/types'
import { OnOffSetting, SettingConfirm } from './setting-controls'
import { useDeliveryState, useSetting } from './use-settings'

const METHODS = [
  { key: 'mfa.allow_totp', hint: 'TOTP' },
  { key: 'mfa.allow_otp', hint: undefined },
  { key: 'mfa.allow_hotp', hint: 'HOTP' },
  { key: 'mfa.allow_duo', hint: undefined },
] as const

export function MfaSection({ settings }: { settings: ReadonlyMap<string, SettingEntry> }) {
  const require = settings.get('mfa.require')
  const methods = METHODS.flatMap(({ key, hint }) => {
    const entry = settings.get(key)
    return entry ? [{ entry, hint }] : []
  })
  const none = require && require.value !== 'off' && methods.length > 0 && methods.every(({ entry }) => !isOn(entry))
  return (
    <>
      {require ? <Requirement entry={require} /> : null}
      <SettingSection title="쓸 수 있는 방법">
        {none ? (
          <Alert variant="warning">
            <AlertDescription>켜진 방법이 없어서, 2차 인증을 해야 하는 사람이 등록할 수 없어요. 하나 이상 켜 주세요.</AlertDescription>
          </Alert>
        ) : null}
        <div role="group" aria-label="쓸 수 있는 방법" className="flex flex-col rounded-lg border px-4 py-1.5">
          {methods.map(({ entry, hint }) => (
            <Method key={entry.key} entry={entry} hint={hint} />
          ))}
        </div>
      </SettingSection>
      <PushPairing entry={settings.get('mfa.push_colour_check')} />
      <Exemptions settings={settings} />
    </>
  )
}

function PushPairing({ entry }: { entry?: SettingEntry }) {
  if (!entry) return null
  return (
    <SettingSection title="승인 기기 등록">
      <SettingCard>
        <OnOffSetting entry={entry} />
      </SettingCard>
    </SettingSection>
  )
}

function Requirement({ entry }: { entry: SettingEntry }) {
  const setting = useSetting(entry)
  return (
    <SettingSection title={entry.label} action={entry.source === 'env' ? <ServerMark /> : undefined}>
      <ChoiceList
        id={`setting-${entry.key}`}
        label={entry.label}
        value={setting.value}
        choices={entry.options ?? []}
        saving={setting.saving}
        onChange={(value) =>
          setting.change(
            value,
            value === 'everyone' ? '이제 모든 사용자가 2차 인증을 해야 해요.' : value === 'admins' ? '이제 관리자는 2차 인증을 해야 해요.' : '이제 2차 인증을 꼭 하지 않아도 돼요.',
          )
        }
      />
      {setting.error ? <FieldError>{setting.error}</FieldError> : null}
      <SettingConfirm setting={setting} />
    </SettingSection>
  )
}

function Method({ entry, hint }: { entry: SettingEntry; hint?: string }) {
  const delivery = useDeliveryState()
  const enrollment = useQuery(enrollmentQuery)
  const duoMissing = enrollment.data?.methods.some((method) => method.key === 'duo' && method.state === 'unconfigured') ?? false

  function note(on: boolean) {
    if (!on) return null
    if (entry.key === 'mfa.allow_duo' && duoMissing) return '서버에 Duo 키가 없어서 지금은 아무도 쓸 수 없어요.'
    if (entry.key !== 'mfa.allow_otp' || !delivery || (delivery.email && delivery.sms)) return null
    if (delivery.sms || delivery.email) {
      const missing = delivery.sms ? 'email' : 'sms'
      return (
        <>
          지금은 {delivery.sms ? '문자' : '메일'}로만 보낼 수 있어요.{' '}
          <Link to="/admin/delivery" search={missing === 'email' ? { setup: 'email' } : {}}>
            {missing === 'email' ? '메일' : '문자'} 발송 설정
          </Link>
        </>
      )
    }
    return (
      <>
        <span className="text-warn-text">메일도 문자도 보낼 수 없어서 지금은 쓸 수 없어요.</span> <Link to="/admin/delivery">메시지 발송 설정</Link>
      </>
    )
  }
  return <OnOffSetting as="check" entry={entry} hint={hint} note={note} />
}

function Exemptions({ settings }: { settings: ReadonlyMap<string, SettingEntry> }) {
  const network = settings.get('mfa.exempt_corporate_network')
  const device = settings.get('mfa.exempt_trusted_device')
  const { data } = useQuery({ queryKey: ['admin', 'location'], queryFn: () => apiFetch<{ places: Place[] }>('/api/admin/location') })
  const registered = data?.places.filter((place) => place.enabled && ((place.allowedCidrs?.length ?? 0) > 0 || (place.allowedAsns?.length ?? 0) > 0))
  if (!network && !device) return null
  return (
    <SettingSection title="묻지 않아도 되는 때" description="관리자에게는 언제나 물어봐요.">
      <SettingCard>
        {network ? (
          <OnOffSetting
            entry={network}
            name="회사 네트워크에서 건너뛰기"
            // The line below says it with the networks' names.
            description={registered && isOn(network) ? null : undefined}
            note={(on) =>
              !registered || !on ? null : registered.length ? (
                <>
                  {registered.map((place) => place.name).slice(0, 3).join(', ')}
                  {registered.length > 3 ? ` 외 ${registered.length - 3}곳` : ''}의 네트워크에서 묻지 않아요. <Link to="/admin/locations">로그인 위치에서 바꾸기</Link>
                </>
              ) : (
                <>
                  등록한 네트워크가 없어서 지금은 언제나 물어봐요. <Link to="/admin/locations">로그인 위치에서 등록하기</Link>
                </>
              )
            }
          />
        ) : null}
        {device ? <OnOffSetting entry={device} name="신뢰한 기기에서 건너뛰기" /> : null}
      </SettingCard>
    </SettingSection>
  )
}
