import { Link } from '@tanstack/react-router'
import { SettingCard, SettingRow, SettingSection } from '@/components/setting-row'
import { Button } from '@/components/ui/button'
import type { SettingEntry } from '@/lib/admin-settings'
import { ADMIN_REAUTH_HOURS } from '../../../../../src/security/session-trust-contract'
import { OnOffSetting, ValueSetting } from './setting-controls'
import { useDeliveryState } from './use-settings'

/** In the order they read: an ordinary browser's, then a trusted device's and the installed app's. */
const SESSION_KEYS = ['session.idle_days', 'session.max_days', 'session.trusted_idle_days', 'session.trusted_days']

const CODES = {
  'login.allow_email_code': { channel: 'email', name: '이메일 코드 로그인', blocked: '메일을 보낼 수 없어서 로그인 화면에 나타나지 않아요.', first: '먼저 메일을 보낼 수 있어야 해요.', setUp: '메일 발송 설정' },
  'login.allow_sms_code': { channel: 'sms', name: '문자 코드 로그인', blocked: '문자를 보낼 수 없어서 로그인 화면에 나타나지 않아요.', first: '먼저 문자를 보낼 수 있어야 해요.', setUp: '문자 발송 설정' },
} as const

export function SignInSection({ settings }: { settings: ReadonlyMap<string, SettingEntry> }) {
  const delivery = useDeliveryState()
  const passkey = settings.get('login.allow_passkey')
  const keep = settings.get('login.allow_keep_signed_in')
  const lengths = SESSION_KEYS.flatMap((key) => settings.get(key) ?? [])
  return (
    <>
      <SettingSection title="로그인 방법" description="로그인 화면에서 고를 수 있는 방법이에요.">
        <SettingCard>
          <SettingRow
            title="비밀번호"
            description={
              <>
                길이와 넣을 글자는{' '}
                <Link to="/admin/settings" search={{ section: 'password' }}>
                  비밀번호 규칙
                </Link>
                에서 정해요.
              </>
            }
          >
            <span className="text-[13px] whitespace-nowrap text-ink-3">항상 켜짐</span>
          </SettingRow>
          {passkey ? <OnOffSetting entry={passkey} name="패스키 로그인" /> : null}
          {(Object.keys(CODES) as Array<keyof typeof CODES>).map((key) => {
            const entry = settings.get(key)
            if (!entry) return null
            const code = CODES[key]
            const cannotSend = delivery ? !delivery[code.channel] : false
            return (
              <OnOffSetting
                key={key}
                entry={entry}
                name={code.name}
                note={(on) =>
                  cannotSend ? (
                    <>
                      <span className={on ? 'text-warn-text' : undefined}>{on ? code.blocked : code.first}</span>{' '}
                      <Link to="/admin/delivery" search={code.channel === 'email' ? { setup: 'email' } : {}}>
                        {code.setUp}
                      </Link>
                    </>
                  ) : on ? (
                    '관리자와 2차 인증 대상은 인증 앱 같은 다른 방법도 있어야 해요.'
                  ) : null
                }
              />
            )
          })}
          <SettingRow title="외부 계정" description="Google, Microsoft 같은 다른 서비스의 계정으로 로그인해요.">
            <Button variant="outline" size="sm" className="max-sm:min-h-10" asChild>
              <Link to="/admin/integrations" search={{ tab: 'identity-providers' }}>
                연동에서 관리
              </Link>
            </Button>
          </SettingRow>
        </SettingCard>
      </SettingSection>
      {lengths.length ? (
        <SettingSection title="로그인 기간" description={`쓰는 동안은 로그인이 이어져요. 안 쓴 기간이 길어지거나 로그인한 지 오래되면 다시 로그인해야 해요. 신뢰한 기기와 설치한 앱에는 신뢰한 기기의 두 기간이 적용돼요. 관리자 화면은 로그인한 지 ${ADMIN_REAUTH_HOURS}시간이 지나면 항상 다시 로그인해야 해요.`}>
          <SettingCard>
            {lengths.map((entry) => (
              <ValueSetting key={entry.key} entry={entry} />
            ))}
          </SettingCard>
        </SettingSection>
      ) : null}
      {keep ? (
        <SettingSection title="로그인한 뒤">
          <SettingCard>
            <OnOffSetting entry={keep} />
          </SettingCard>
        </SettingSection>
      ) : null}
    </>
  )
}
