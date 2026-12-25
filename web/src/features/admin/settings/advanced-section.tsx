import { useQuery } from '@tanstack/react-query'
import { SettingCard, SettingRow, SettingSection } from '@/components/setting-row'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { MoreSettings } from '@/features/admin/integration/parts'
import { onDay, sectionOf, settingText, type SettingEntry } from '@/lib/admin-settings'
import { loginConfigQuery } from '@/lib/fingerprint'
import { formatDateTime, formatDay } from '@/lib/format'
import { SettingConfirm, ValueSetting } from './setting-controls'
import { useSetting } from './use-settings'
import { DeviceCheckUsageSettings } from '../device-check-usage'
import { deviceCheckUsageQuery } from '@/lib/device-checks'

export function AdvancedSection({ settings }: { settings: ReadonlyMap<string, SettingEntry> }) {
  const { data: config } = useQuery(loginConfigQuery)
  const pick = (keys: readonly string[]) => keys.flatMap((key) => settings.get(key) ?? [])
  // Read from the User-Agent alone, so it applies whether or not the Fingerprint check is on.
  const client = pick(['login.block_unidentified_client'])
  const device = pick(['fingerprint.min_confidence', 'fingerprint.max_event_age_seconds', 'fingerprint.monthly_limit', 'fingerprint.billing_day'])
  const usage = useQuery(deviceCheckUsageQuery)
  const times = pick(['step_up.challenge_ttl_seconds', 'activation.token_ttl_minutes'])
  const addresses = pick(['network.ip_lookup'])
  // A setting the server has and this page has no place for yet.
  const others = [...settings.values()].filter((entry) => !sectionOf(entry.key))
  const changed = [...settings.values()].filter((entry) => entry.source === 'admin')
  return (
    <>
      <SettingSection title="시간 제한">
        <SettingCard fields>
          {times.map((entry) => (
            <ValueSetting key={entry.key} entry={entry} />
          ))}
        </SettingCard>
      </SettingSection>
      <SettingSection
        title="로그인할 때 기기 확인"
        description={config && !config.fingerprint ? '지금은 서버에서 기기 확인이 꺼져 있어서, 확인 결과를 쓰는 설정은 켜진 뒤부터 적용돼요.' : undefined}
      >
        {client.length ? (
          <SettingCard>
            {client.map((entry) => (
              <ValueSetting key={entry.key} entry={entry} />
            ))}
          </SettingCard>
        ) : null}
        {usage.data?.configured ? <DeviceCheckUsageSettings usage={usage.data} /> : null}
        <SettingCard fields>
          {device.map((entry) => (
            <ValueSetting key={entry.key} entry={entry} />
          ))}
        </SettingCard>
      </SettingSection>
      {addresses.length ? (
        <SettingSection title="IP 주소 정보">
          <SettingCard>
            {addresses.map((entry) => (
              <ValueSetting key={entry.key} entry={entry} />
            ))}
          </SettingCard>
        </SettingSection>
      ) : null}
      {others.length ? (
        <SettingSection title="그 밖의 설정">
          <SettingCard fields>
            {others.map((entry) => (
              <ValueSetting key={entry.key} entry={entry} />
            ))}
          </SettingCard>
        </SettingSection>
      ) : null}
      {changed.length ? (
        <MoreSettings title={`관리자가 바꾼 설정 ${changed.length}개`} fields={[]}>
          {changed.map((entry) => (
            <ChangedSetting key={entry.key} entry={entry} />
          ))}
        </MoreSettings>
      ) : null}
    </>
  )
}

/** What was stored here for a setting, and the way to let it go: then the server's own value applies, or the default. */
function ChangedSetting({ entry }: { entry: SettingEntry }) {
  const setting = useSetting(entry)
  const section = sectionOf(entry.key)
  return (
    <>
      <SettingRow
        title={entry.label}
        hint={section?.label}
        description={
          <>
            {settingText(entry)}, <span title={formatDateTime(entry.updatedAt)}>{onDay(formatDay(entry.updatedAt))} 바꿈</span>
          </>
        }
        error={setting.error}
      >
        <Button
          variant="outline"
          size="sm"
          className="max-sm:min-h-10"
          aria-label={`${section ? `${section.label} ` : ''}${entry.label} 기본값으로`}
          aria-disabled={setting.saving || undefined}
          onClick={() => !setting.saving && setting.reset('기본값으로 되돌렸어요.')}
        >
          {setting.saving ? <Spinner data-icon="inline-start" /> : null}
          기본값으로
        </Button>
      </SettingRow>
      <SettingConfirm setting={setting} />
    </>
  )
}
