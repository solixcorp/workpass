import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ChevronDownIcon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'
import { ownVaultBody, ownVaultFailure, ownVaultForbidden, swaAppId } from '@/lib/swa-own'
import { hasOwnSelectors, SWA_DEFAULT_SELECTORS, swaVaultDraft, type SwaVault, type SwaVaultDraft } from '@/lib/swa-vault'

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

/** The person's own account at a site WorkPass signs them in to. */
export function SwaVaultDialog({ name, site, applicationId, onClose }: { name: string; site: string; applicationId?: string; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [busy, setBusy] = useState(false)
  const app = useQuery({ queryKey: ['me', 'swa-app-id', site], queryFn: () => swaAppId(site), initialData: applicationId, staleTime: Infinity, retry: false })
  const path = `/api/swa/vault/${encodeURIComponent(app.data ?? '')}`
  const key = ['me', 'swa-vault', site]
  // Always read again when opened, so the form never starts from an entry changed elsewhere.
  const vault = useQuery({ queryKey: key, queryFn: () => apiFetch<SwaVault>(path), enabled: Boolean(app.data), gcTime: 0, retry: false })
  const forbidden = ownVaultForbidden(vault.error)

  return (
    <Dialog open onOpenChange={(open) => !open && !busy && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{name} 로그인 정보</DialogTitle>
          <DialogDescription>
            {forbidden ? '이 앱에는 내 계정을 따로 등록할 수 없어요.' : '이 사이트에 내 계정이 있으면 등록하세요. 앱을 열 때 이 계정으로 로그인해요.'}
          </DialogDescription>
        </DialogHeader>
        {vault.data ? (
          <VaultForm
            path={path}
            site={site}
            vault={vault.data}
            onBusy={setBusy}
            onClose={onClose}
            onChanged={() => queryClient.invalidateQueries({ queryKey: key })}
          />
        ) : forbidden ? (
          <>
            <p className="text-sm text-ink-2 break-keep">관리자가 모두 같은 공유 계정을 쓰도록 정했어요. 내 계정이 필요하면 관리자에게 문의하세요.</p>
            <DialogFooter>
              <Button variant="outline" onClick={onClose}>
                닫기
              </Button>
            </DialogFooter>
          </>
        ) : app.error || vault.error ? (
          <>
            <Alert variant="destructive">
              <AlertDescription>로그인 정보를 불러오지 못했어요. 이 앱을 쓸 수 없는 상태일 수 있어요.</AlertDescription>
            </Alert>
            <DialogFooter>
              <Button variant="outline" onClick={onClose}>
                닫기
              </Button>
              <Button disabled={app.isFetching || vault.isFetching} onClick={() => void (app.error ? app.refetch() : vault.refetch())}>
                다시 불러오기
              </Button>
            </DialogFooter>
          </>
        ) : (
          <div className="flex flex-col gap-5" aria-busy="true">
            <Skeleton className="h-16 w-full" />
            <Skeleton className="h-16 w-full" />
          </div>
        )}
      </DialogContent>
    </Dialog>
  )
}

function VaultForm({
  path,
  site,
  vault,
  onBusy,
  onClose,
  onChanged,
}: {
  path: string
  site: string
  vault: SwaVault
  onBusy: (busy: boolean) => void
  onClose: () => void
  onChanged: () => Promise<unknown>
}) {
  const [draft, setDraft] = useState(() => swaVaultDraft(vault))
  const [special, setSpecial] = useState(() => hasOwnSelectors(vault))
  const [removing, setRemoving] = useState(false)
  const patch = (next: Partial<SwaVaultDraft>) => setDraft((current) => ({ ...current, ...next }))

  const save = useMutation({
    mutationFn: async () => apiFetch(path, { method: 'PUT', body: JSON.stringify(ownVaultBody(draft, vault, isSelector)) }),
    onMutate: () => onBusy(true),
    onSettled: () => onBusy(false),
    onSuccess: async () => {
      toast.success('로그인 정보를 저장했어요.')
      await onChanged()
      onClose()
    },
  })
  const remove = useMutation({
    mutationFn: () => apiFetch(path, { method: 'DELETE' }),
    onMutate: () => onBusy(true),
    onSettled: () => onBusy(false),
    onSuccess: async () => {
      toast.success('로그인 정보를 삭제했어요.')
      await onChanged()
      onClose()
    },
    onError: () => {
      setRemoving(false)
      toast.error('로그인 정보를 삭제하지 못했어요.')
    },
  })

  return (
    <>
      <form
        id="own-swa-vault"
        noValidate
        onSubmit={(event) => {
          event.preventDefault()
          save.mutate()
        }}
      >
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="own-swa-username">사용자 이름</FieldLabel>
            <Input
              id="own-swa-username"
              // The dialog opened before there was a field, so its focus is still on the close button.
              autoFocus
              autoComplete="off"
              spellCheck={false}
              maxLength={512}
              disabled={save.isPending}
              value={draft.username}
              onChange={(event) => patch({ username: event.target.value })}
            />
            <FieldDescription>사이트의 로그인 화면에 넣는 이메일이나 아이디예요.</FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor="own-swa-password">비밀번호</FieldLabel>
            <Input
              id="own-swa-password"
              type="password"
              autoComplete="new-password"
              disabled={save.isPending}
              placeholder={vault.hasPassword ? '저장되어 있어요' : undefined}
              value={draft.password}
              onChange={(event) => patch({ password: event.target.value })}
            />
            <FieldDescription>
              {vault.hasPassword ? '비워 두면 저장된 비밀번호를 그대로 써요.' : 'WorkPass 비밀번호가 아니라 이 사이트의 비밀번호예요. 암호화해서 저장하고 다시 보여 주지 않아요.'}
            </FieldDescription>
          </Field>
          <div className="flex flex-col gap-4">
            <div>
              <Button type="button" variant="ghost" size="sm" className="-ml-2.5 text-ink-2" aria-expanded={special} aria-controls="own-swa-special" onClick={() => setSpecial(!special)}>
                <ChevronDownIcon data-icon="inline-start" className={special ? 'rotate-180' : undefined} />
                로그인 칸을 못 찾을 때
              </Button>
            </div>
            <div id="own-swa-special" hidden={!special}>
              <FieldGroup>
                <p className="text-[13px] text-ink-2">보통은 비워 두면 돼요. 자동으로 채워지지 않을 때만 관리자가 알려 준 값을 넣으세요.</p>
                {SELECTOR_FIELDS.map((field) => (
                  <Field key={field.key}>
                    <FieldLabel htmlFor={`own-swa-${field.key}`}>{field.label}</FieldLabel>
                    <Input
                      id={`own-swa-${field.key}`}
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
          <AlertDescription>{ownVaultFailure(save.error)}</AlertDescription>
        </Alert>
      ) : null}
      <DialogFooter>
        {vault.configured ? (
          <Button type="button" variant="destructive-ghost" className="sm:mr-auto" disabled={save.isPending} onClick={() => setRemoving(true)}>
            삭제
          </Button>
        ) : null}
        <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>
          취소
        </Button>
        <Button type="submit" form="own-swa-vault" disabled={save.isPending}>
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          저장
        </Button>
      </DialogFooter>
      <ConfirmDialog
        open={removing}
        title="로그인 정보를 삭제할까요?"
        description="WorkPass에 저장한 사용자 이름과 비밀번호가 지워지고 되돌릴 수 없어요. 사이트의 계정은 그대로 남아요."
        details={[
          { label: '사이트', value: site },
          { label: '사용자 이름', value: vault.username },
        ]}
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => remove.mutate()}
        onCancel={() => setRemoving(false)}
      />
    </>
  )
}
