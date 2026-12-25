import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from '@tanstack/react-router'
import { AppWindowIcon, UploadIcon } from 'lucide-react'
import { useState, type ChangeEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmAction } from '@/components/confirm-dialog'
import { FilePicker } from '@/components/file-picker'
import { OrganizationLogo } from '@/components/organization-logo'
import { SettingCard, SettingRow, SettingSection } from '@/components/setting-row'
import { Button } from '@/components/ui/button'
import { Spinner } from '@/components/ui/spinner'
import { withParticle, type SettingEntry } from '@/lib/admin-settings'
import { ApiError, apiFetch, noticeRefusal } from '@/lib/api'
import { loginConfigQuery } from '@/lib/fingerprint'
import { koreanText } from '@/lib/governance'
import { OnOffSetting, ValueSetting } from './setting-controls'

const PROFILE_ORDER = ['picture', 'name', 'email', 'username', 'phone_number', 'telegram_username']
const PROFILE_WHEN_ON: Record<string, string> = {
  'profile.self_edit_email': '사용자가 새 주소로 받은 코드를 확인하고 바꿔요.',
  'profile.self_edit_username': '사용자가 비밀번호를 다시 확인하고 바꿔요.',
  'profile.self_edit_phone_number': '사용자가 새 번호로 받은 코드를 확인하고 바꿔요.',
}
const PROFILE_WHEN_OFF: Record<string, string> = {
  'profile.self_edit_phone_number': '관리자만 바꿔요. 저장된 번호를 확인하는 일은 사용자도 할 수 있어요.',
}

export function GeneralSection({ settings }: { settings: ReadonlyMap<string, SettingEntry> }) {
  const name = settings.get('organization.name')
  // In the order a person finds them on 내 정보.
  const profile = PROFILE_ORDER.flatMap((key) => settings.get(`profile.self_edit_${key}`) ?? [])
  return (
    <>
      {name ? <Organization name={name} /> : null}
      {profile.length ? (
        <SettingSection title="사용자가 직접 바꿀 수 있는 정보" description="끈 항목은 관리자만 바꿀 수 있어요.">
          <SettingCard>
            {profile.map((entry) => (
              <OnOffSetting
                key={entry.key}
                entry={entry}
                description={null}
                note={(on) => (on ? PROFILE_WHEN_ON[entry.key] ?? '사용자가 직접 바꿔요.' : PROFILE_WHEN_OFF[entry.key] ?? '관리자만 바꿔요.')}
                done={(on) => (on ? `이제 사용자가 ${withParticle(entry.label, '을', '를')} 바꿀 수 있어요.` : `이제 ${withParticle(entry.label, '은', '는')} 관리자만 바꿀 수 있어요.`)}
              />
            ))}
          </SettingCard>
        </SettingSection>
      ) : null}
      {/* The sidebar has 조직 only once there is one, so this is where the first is made. */}
      <SettingSection title="협력사">
        <SettingCard>
          <SettingRow title="외부 조직" description="협력사 사람들이 정해 준 앱만 쓰게 해요.">
            <Button variant="outline" size="sm" className="max-sm:min-h-10" asChild>
              <Link to="/admin/accounts">조직 관리</Link>
            </Button>
          </SettingRow>
        </SettingCard>
      </SettingSection>
    </>
  )
}

/** The name and the logo, beside the sign-in as people will see it with them. */
function Organization({ name }: { name: SettingEntry }) {
  const { data } = useQuery(loginConfigQuery)
  const [draft, setDraft] = useState<string | null>(null)
  const logo = data?.organization.logo ?? null
  return (
    <SettingSection title="조직">
      <div className="@container rounded-lg border">
        <div className="grid @min-[560px]:grid-cols-[minmax(0,1fr)_15rem]">
          {/* One column of rows here: the preview has the right side. */}
          <div className="flex min-w-0 flex-col divide-y [&_form]:max-w-80 [&>div]:grid-cols-1! [&>div>div]:justify-start">
            <ValueSetting entry={name} onDraft={setDraft} />
            <LogoRow logo={logo} />
          </div>
          <SignInPreview name={draft?.trim() || name.value} logo={logo} title={data?.app.signInTitle ?? '앱에 로그인'} />
        </div>
      </div>
    </SettingSection>
  )
}

function SignInPreview({ name, logo, title }: { name: string; logo: string | null; title: string }) {
  return (
    <figure aria-label="로그인 화면 미리보기" className="flex min-w-0 flex-col items-center justify-center gap-3.5 rounded-b-lg border-t bg-tint px-4 py-6 text-center @min-[560px]:rounded-l-none @min-[560px]:rounded-r-lg @min-[560px]:border-t-0 @min-[560px]:border-l">
      <div aria-hidden="true" className="flex items-center gap-2">
        <span className="rounded-[14px] bg-background">
          <OrganizationLogo src={logo} />
        </span>
        <span className="tracking-[0.2em] text-ink-3">···</span>
        <span className="grid size-14 place-items-center rounded-[14px] bg-surface-2 text-ink">
          <AppWindowIcon className="size-6.5" strokeWidth={1.7} />
        </span>
      </div>
      <div className="flex max-w-full flex-col gap-1">
        <p className="text-md leading-tight font-semibold text-balance break-keep wrap-anywhere text-ink">{title}</p>
        <p className="text-[13px] text-balance break-keep wrap-anywhere text-ink-2">{name} 계정을 사용하세요</p>
      </div>
      <figcaption className="text-xs text-ink-3">로그인 화면 미리보기</figcaption>
    </figure>
  )
}

const LOGO_MAX_BYTES = 1024 * 1024
const LOGO_TYPES = ['image/png', 'image/jpeg', 'image/webp', 'image/svg+xml']
const LOGO_ENDPOINT = '/api/admin/organization/logo'

/** `apiFetch` forces JSON, so the multipart upload has its own request. Only an answer with the logo's address counts as saved. */
async function uploadLogo(file: File) {
  const form = new FormData()
  form.set('file', file)
  const response = await fetch(LOGO_ENDPOINT, {
    method: 'PUT',
    body: form,
    credentials: 'same-origin',
    headers: { Accept: 'application/json' },
  })
  const body = (await response.json().catch(() => null)) as { logo?: unknown; error?: unknown } | null
  if (response.ok && typeof body?.logo === 'string') return
  noticeRefusal(response.status, body)
  throw new ApiError(response.status, typeof body?.error === 'string' ? body.error : '', body)
}

function LogoRow({ logo }: { logo: string | null }) {
  const queryClient = useQueryClient()
  const [picked, setPicked] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const refresh = () => queryClient.invalidateQueries({ queryKey: loginConfigQuery.queryKey })

  const upload = useMutation({
    mutationFn: uploadLogo,
    onSuccess: async () => {
      toast.success('로고를 올렸어요.')
      await refresh()
    },
    onError: (cause: unknown) => setError(koreanText(cause, '로고를 올리지 못했어요. 잠시 후 다시 시도하세요.')),
  })
  const remove = useMutation({
    mutationFn: () => apiFetch(LOGO_ENDPOINT, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('로고를 지웠어요.')
      setPicked(null)
      await refresh()
    },
    onError: (cause: unknown) => setError(koreanText(cause, '로고를 지우지 못했어요. 잠시 후 다시 시도하세요.')),
  })
  const busy = upload.isPending || remove.isPending

  function pickFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    setPicked(file.name)
    if (!LOGO_TYPES.includes(file.type) && !/\.(png|jpe?g|webp|svg)$/i.test(file.name)) {
      setError('PNG, JPEG, WebP, SVG 파일만 올릴 수 있어요.')
      return
    }
    if (file.size > LOGO_MAX_BYTES) {
      setError('로고는 1MB 이하여야 해요.')
      return
    }
    setError(null)
    upload.mutate(file)
  }

  return (
    <SettingRow title="로고" description={<span id="logo-row-rule">PNG, JPEG, WebP, SVG 파일을 1MB까지 올릴 수 있어요.</span>} error={error} stacked>
      <div className="flex w-full min-w-0 items-center gap-1.5">
        <FilePicker
          action={logo ? '로고 바꾸기' : '로고 올리기'}
          icon={upload.isPending ? <Spinner data-icon="inline-start" /> : <UploadIcon data-icon="inline-start" />}
          accept={LOGO_TYPES.join(',')}
          fileName={picked}
          disabled={busy}
          invalid={Boolean(error)}
          describedBy="logo-row-rule"
          onChange={pickFile}
        />
        {logo ? (
          <ConfirmAction
            title="로고를 지울까요?"
            description="로그인 화면에 로고 대신 건물 그림이 보여요. 다시 쓰려면 파일을 새로 올려야 해요."
            confirmLabel="지우기"
            onConfirm={() => {
              setError(null)
              remove.mutate()
            }}
          >
            <Button type="button" variant="destructive-ghost" size="sm" className="min-h-10" disabled={busy}>
              {remove.isPending ? <Spinner data-icon="inline-start" /> : null}
              지우기
            </Button>
          </ConfirmAction>
        ) : null}
      </div>
    </SettingRow>
  )
}
