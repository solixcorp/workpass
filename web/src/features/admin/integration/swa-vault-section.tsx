import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronDownIcon, KeyRoundIcon, PencilIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { ApiError, apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import {
  hasOwnSelectors,
  SWA_DEFAULT_SELECTORS,
  swaVaultBody,
  swaVaultDraft,
  SwaVaultError,
  type SwaVault,
  type SwaVaultDraft,
} from '@/lib/swa-vault'
import { CopyField, Section, SettingRow } from './parts'

type SwaApplication = { id: string; name: string; origin: string; enabled: boolean }

const SELECTOR_FIELDS = [
  { key: 'usernameSelector', label: '사용자 이름 칸' },
  { key: 'passwordSelector', label: '비밀번호 칸' },
  { key: 'submitSelector', label: '로그인 버튼' },
] as const

function isSelector(value: string): boolean {
  try {
    document.createDocumentFragment().querySelector(value)
    return true
  } catch {
    return false
  }
}

function failureText(error: unknown): string {
  if (error instanceof SwaVaultError) return error.message
  if (error instanceof ApiError && error.status === 409) {
    return '서버에 비밀번호를 암호화할 키(AEAD_SEALING_KEY)가 없어서 저장할 수 없어요. 배포 설정에 키를 넣은 뒤 다시 저장해 주세요.'
  }
  if (error instanceof ApiError && error.status === 404) return '이 앱의 등록 정보를 찾을 수 없어요. 화면을 새로 고쳐 주세요.'
  return '저장하지 못했어요. 잠시 뒤 다시 시도해 주세요.'
}

/** The one account everybody who opens this site is signed in with, when the company shares one. */
export function SwaVaultSection({ slug, origin }: { slug: string; origin: string }) {
  const queryClient = useQueryClient()
  const [editing, setEditing] = useState(false)
  const [removing, setRemoving] = useState(false)
  const key = ['admin', 'application', slug, 'swa-vault']

  // The vault hangs on the site's own registration, which is found by its address.
  const query = useQuery({
    queryKey: key,
    queryFn: async () => {
      const { applications } = await apiFetch<{ applications: SwaApplication[] }>('/api/admin/swa-applications')
      const site = applications.find((entry) => entry.origin === origin)
      if (!site) return null
      return { path: `/api/admin/swa-applications/${site.id}/vault`, vault: await apiFetch<SwaVault>(`/api/admin/swa-applications/${site.id}/vault`) }
    },
  })
  const refresh = () => queryClient.invalidateQueries({ queryKey: key })

  const remove = useMutation({
    mutationFn: (path: string) => apiFetch(path, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('공유 계정을 지웠어요.')
      await refresh()
      setRemoving(false)
    },
    onError: () => {
      setRemoving(false)
      toast.error('공유 계정을 지우지 못했어요.')
    },
  })

  if (query.isPending) return <Skeleton className="h-48 rounded-lg" />
  if (query.error || !query.data) {
    return (
      <Section title="공유 계정">
        <div className="py-5">
          <Alert variant="destructive">
            <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
              {query.error ? '공유 계정을 불러오지 못했어요.' : '이 사이트의 등록 정보를 찾을 수 없어 공유 계정을 설정할 수 없어요.'}
              <Button variant="outline" size="sm" disabled={query.isFetching} onClick={() => void query.refetch()}>
                다시 불러오기
              </Button>
            </AlertDescription>
          </Alert>
        </div>
      </Section>
    )
  }

  const { path, vault } = query.data
  return (
    <Section title="공유 계정">
      {vault.configured ? (
        <>
          <SettingRow title="함께 쓰는 계정" description="이 앱을 열 수 있는 모든 사람이 이 계정으로 로그인해요. 사이트에서는 누가 썼는지 구분되지 않아요.">
            <CopyField label="공유 계정의 사용자 이름" value={vault.username} mono={false} />
            <p className="text-[13px] text-ink-2">비밀번호는 암호화해서 저장했어요. 다시 볼 수는 없고 바꿀 수만 있어요.</p>
            <div className="flex flex-wrap items-center gap-2">
              <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
                <PencilIcon data-icon="inline-start" />
                편집
              </Button>
              <Button variant="destructive-ghost" size="sm" onClick={() => setRemoving(true)}>
                지우기
              </Button>
            </div>
          </SettingRow>
          <SettingRow
            title="개인 계정"
            description={
              vault.allowUserOverride
                ? '자기 계정을 등록한 사람은 그 계정으로, 나머지는 공유 계정으로 로그인해요.'
                : '새로 등록하거나 바꿀 수 없어요. 이미 등록한 개인 계정이 있는 사람은 계속 그 계정으로 로그인해요.'
            }
          >
            <Badge variant="secondary">{vault.allowUserOverride ? '등록할 수 있음' : '등록할 수 없음'}</Badge>
          </SettingRow>
          {vault.updatedAt ? (
            <SettingRow title="마지막 변경">
              <span className="text-sm text-ink-2 tabular-nums">{formatDateTime(vault.updatedAt)}</span>
            </SettingRow>
          ) : null}
        </>
      ) : (
        <SettingRow
          title="함께 쓰는 계정"
          description="회사가 이 사이트의 계정을 하나만 쓴다면 여기에 등록하세요. 이 앱을 열 수 있는 모든 사람이 그 계정으로 로그인해요."
        >
          <p className="text-sm text-ink-2">등록한 공유 계정이 없어요. 지금은 각자 등록한 자기 계정으로만 로그인해요.</p>
          <div>
            <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
              <KeyRoundIcon data-icon="inline-start" />
              공유 계정 등록
            </Button>
          </div>
        </SettingRow>
      )}
      {editing ? <VaultDialog path={path} vault={vault} onClose={() => setEditing(false)} onSaved={refresh} /> : null}
      <ConfirmDialog
        open={removing}
        title="공유 계정을 지울까요?"
        description="저장된 비밀번호가 바로 지워지고 되돌릴 수 없어요. 자기 계정을 등록하지 않은 사람은 이 앱에 자동으로 로그인할 수 없게 돼요. 사이트의 계정은 그대로 남아요."
        details={[
          { label: '사이트', value: origin },
          { label: '사용자 이름', value: vault.username },
        ]}
        confirmLabel="지우기"
        pending={remove.isPending}
        onConfirm={() => remove.mutate(path)}
        onCancel={() => setRemoving(false)}
      />
    </Section>
  )
}

function VaultDialog({ path, vault, onClose, onSaved }: { path: string; vault: SwaVault; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [draft, setDraft] = useState(() => swaVaultDraft(vault))
  const [special, setSpecial] = useState(() => hasOwnSelectors(vault))
  const patch = (next: Partial<SwaVaultDraft>) => setDraft((current) => ({ ...current, ...next }))
  const save = useMutation({
    mutationFn: async () => apiFetch(path, { method: 'PUT', body: JSON.stringify(swaVaultBody(draft, vault, isSelector)) }),
    onSuccess: async () => {
      toast.success('공유 계정을 저장했어요.')
      await onSaved()
      onClose()
    },
  })

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent className="max-h-[90svh] overflow-y-auto sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{vault.configured ? '공유 계정 편집' : '공유 계정 등록'}</DialogTitle>
          <DialogDescription>
            로그인할 때 비밀번호가 사용자의 브라우저로 전달돼서, 이 앱을 쓰는 사람이 알아낼 수도 있어요. 알려져도 되는 권한의 계정을 쓰세요.
          </DialogDescription>
        </DialogHeader>
        <form
          id="swa-vault"
          noValidate
          onSubmit={(event) => {
            event.preventDefault()
            save.mutate()
          }}
        >
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="swa-vault-username">사용자 이름</FieldLabel>
              <Input
                id="swa-vault-username"
                autoComplete="off"
                spellCheck={false}
                maxLength={512}
                placeholder="team@example.com"
                disabled={save.isPending}
                value={draft.username}
                onChange={(event) => patch({ username: event.target.value })}
              />
              <FieldDescription>사이트의 로그인 화면에 넣는 이메일이나 아이디예요.</FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="swa-vault-password">비밀번호</FieldLabel>
              <Input
                id="swa-vault-password"
                type="password"
                autoComplete="new-password"
                disabled={save.isPending}
                placeholder={vault.hasPassword ? '저장되어 있어요' : undefined}
                value={draft.password}
                onChange={(event) => patch({ password: event.target.value })}
              />
              <FieldDescription>{vault.hasPassword ? '비워 두면 저장된 비밀번호를 그대로 써요.' : '암호화해서 저장하고 다시 보여 주지 않아요.'}</FieldDescription>
            </Field>
            <Field orientation="horizontal">
              <Switch
                id="swa-vault-override"
                disabled={save.isPending}
                checked={draft.allowUserOverride}
                onCheckedChange={(allowUserOverride) => patch({ allowUserOverride })}
              />
              <FieldContent>
                <FieldLabel htmlFor="swa-vault-override">개인 계정 등록 허용</FieldLabel>
                <FieldDescription>사이트에 자기 계정이 있는 사람은 공유 계정 대신 자기 계정을 등록해서 쓸 수 있어요.</FieldDescription>
              </FieldContent>
            </Field>
            <div className="flex flex-col gap-4">
              <div>
                <Button type="button" variant="ghost" size="sm" className="-ml-2.5 text-ink-2" aria-expanded={special} aria-controls="swa-vault-special" onClick={() => setSpecial(!special)}>
                  <ChevronDownIcon data-icon="inline-start" className={special ? 'rotate-180' : undefined} />
                  로그인 칸을 못 찾을 때
                </Button>
              </div>
              <div id="swa-vault-special" hidden={!special}>
                <FieldGroup>
                  <p className="text-[13px] text-ink-2">
                    보통은 비워 두면 돼요. 로그인 화면이 특이해서 자동으로 채워지지 않을 때만 칸의 위치를 CSS 선택자로 알려 주세요.
                  </p>
                  {SELECTOR_FIELDS.map((field) => (
                    <Field key={field.key}>
                      <FieldLabel htmlFor={`swa-vault-${field.key}`}>{field.label}</FieldLabel>
                      <Input
                        id={`swa-vault-${field.key}`}
                        autoComplete="off"
                        spellCheck={false}
                        maxLength={512}
                        className="font-mono text-[13px]"
                        placeholder={SWA_DEFAULT_SELECTORS[field.key]}
                        disabled={save.isPending}
                        value={draft[field.key]}
                        onChange={(event) => patch({ [field.key]: event.target.value })}
                      />
                    </Field>
                  ))}
                </FieldGroup>
              </div>
            </div>
          </FieldGroup>
        </form>
        {save.error ? (
          <Alert variant="destructive">
            <AlertDescription>{failureText(save.error)}</AlertDescription>
          </Alert>
        ) : null}
        <DialogFooter>
          <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>
            취소
          </Button>
          <Button type="submit" form="swa-vault" disabled={save.isPending}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
