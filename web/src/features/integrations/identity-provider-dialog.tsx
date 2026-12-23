import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { CopyField, SettingRow, UriListField } from '@/features/admin/integration/parts'
import { apiFetch } from '@/lib/api'
import {
  emptyProviderDraft,
  identityProvidersQuery,
  KIND_INFO,
  opensToAnyone,
  PROVIDER_KINDS,
  providerBody,
  providerDraftFrom,
  providerDraftProblem,
  providerFailure,
  withKind,
  type IdentityProvider,
  type ProviderDraft,
  type ProviderKind,
} from '@/lib/identity-providers'
import { slugify } from '@/lib/integrations'

/** One outside identity provider. After a new one is saved, the address to register on its side is shown. */
export function IdentityProviderDialog({ provider, onClose }: { provider: IdentityProvider | null; onClose: () => void }) {
  const [created, setCreated] = useState<IdentityProvider | null>(null)
  const [busy, setBusy] = useState(false)
  return (
    <Dialog open onOpenChange={(next) => !next && !busy && onClose()}>
      <DialogContent className={created ? 'sm:max-w-lg' : 'max-h-[90svh] overflow-y-auto sm:max-w-3xl'}>
        {created ? <Registered provider={created} onBusy={setBusy} onClose={onClose} /> : <Form provider={provider} onBusy={setBusy} onCreated={setCreated} onClose={onClose} />}
      </DialogContent>
    </Dialog>
  )
}

function Form({
  provider,
  onBusy,
  onCreated,
  onClose,
}: {
  provider: IdentityProvider | null
  onBusy: (busy: boolean) => void
  onCreated: (provider: IdentityProvider) => void
  onClose: () => void
}) {
  const queryClient = useQueryClient()
  const [draft, setDraft] = useState<ProviderDraft>(() => (provider ? providerDraftFrom(provider) : emptyProviderDraft()))
  const [failure, setFailure] = useState<string | null>(null)
  const patch = (next: Partial<ProviderDraft>) => setDraft((current) => ({ ...current, ...next }))
  const kind = KIND_INFO[draft.kind]

  const save = useMutation({
    mutationFn: () =>
      apiFetch<{ provider: IdentityProvider }>(provider ? `/api/admin/identity-providers/${provider.slug}` : '/api/admin/identity-providers', {
        method: provider ? 'PUT' : 'POST',
        body: JSON.stringify(providerBody(draft, !provider)),
      }),
    onMutate: () => onBusy(true),
    onSuccess: async (result) => {
      await queryClient.invalidateQueries({ queryKey: identityProvidersQuery.queryKey })
      if (!provider) return onCreated(result.provider)
      toast.success('외부 로그인을 저장했어요.')
      onClose()
    },
    onError: (error) => setFailure(providerFailure(error, '저장하지 못했어요.')),
    onSettled: () => onBusy(false),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const problem = providerDraftProblem(draft, provider)
    setFailure(problem)
    if (!problem) save.mutate()
  }

  return (
    <form onSubmit={submit} noValidate className="flex flex-col gap-4">
      <DialogHeader>
        <DialogTitle>{provider ? '외부 로그인 수정' : '외부 로그인 추가'}</DialogTitle>
        <DialogDescription>다른 서비스의 계정으로 WorkPass에 로그인할 수 있게 연결해요.</DialogDescription>
      </DialogHeader>
      <div className="divide-y">
        {provider ? (
          <SettingRow title="회신 주소" description="외부 서비스의 앱 설정에 리디렉션 URI로 등록하는 주소예요.">
            <CopyField label="회신 주소" value={provider.callbackUrl} />
          </SettingRow>
        ) : null}
        <SettingRow title="종류">
          <Select value={draft.kind} onValueChange={(value) => setDraft(withKind(draft, value as ProviderKind, !provider))}>
            <SelectTrigger aria-label="종류">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectGroup>
                {PROVIDER_KINDS.map((value) => (
                  <SelectItem key={value} value={value}>
                    {KIND_INFO[value].label}
                  </SelectItem>
                ))}
              </SelectGroup>
            </SelectContent>
          </Select>
        </SettingRow>
        <SettingRow title="이름" description="로그인 화면의 버튼에 보이는 이름이에요.">
          <Input
            aria-label="이름"
            autoComplete="off"
            maxLength={200}
            placeholder="예: 파트너사"
            value={draft.name}
            onChange={(event) => {
              const name = event.target.value
              patch({ name, ...(!provider && draft.slug === slugify(draft.name) ? { slug: slugify(name) } : {}) })
            }}
          />
        </SettingRow>
        {provider ? null : (
          <SettingRow title="식별자" description="회신 주소에 들어가는 이름이에요. 만든 뒤에는 바꿀 수 없어요.">
            <Input aria-label="식별자" autoComplete="off" autoCapitalize="off" spellCheck={false} className="font-mono" maxLength={64} placeholder="partner" value={draft.slug} onChange={(event) => patch({ slug: event.target.value })} />
          </SettingRow>
        )}
        <SettingRow title="발급자 주소 (Issuer)" description={kind.hint}>
          <Input aria-label="발급자 주소" autoComplete="off" spellCheck={false} placeholder={kind.example} value={draft.issuer} onChange={(event) => patch({ issuer: event.target.value })} />
        </SettingRow>
        <SettingRow title="클라이언트 자격 증명" description="외부 서비스에서 앱을 만들면 받는 값이에요.">
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="idp-client-id">클라이언트 ID</FieldLabel>
              <Input id="idp-client-id" autoComplete="off" spellCheck={false} maxLength={1024} value={draft.clientId} onChange={(event) => patch({ clientId: event.target.value })} />
            </Field>
            <Field>
              <FieldLabel htmlFor="idp-client-secret">클라이언트 비밀키</FieldLabel>
              <Input id="idp-client-secret" type="password" autoComplete="new-password" maxLength={4096} placeholder={provider?.hasClientSecret ? '저장되어 있어요. 바꾸려면 새 값을 입력하세요' : undefined} value={draft.clientSecret} onChange={(event) => patch({ clientSecret: event.target.value })} />
            </Field>
          </FieldGroup>
        </SettingRow>
        <SettingRow title="범위" description="외부 서비스에 요청할 정보예요. 띄어쓰기로 구분하고, openid와 email은 항상 포함돼요.">
          <Input aria-label="범위" autoComplete="off" autoCapitalize="off" spellCheck={false} className="font-mono" value={draft.scopes} onChange={(event) => patch({ scopes: event.target.value })} />
        </SettingRow>
        <SettingRow title="이메일 도메인" description="이 도메인의 이메일을 입력한 사람에게 이 로그인을 먼저 안내하고, 다른 도메인의 계정은 받지 않아요. 비워 두면 도메인을 제한하지 않아요.">
          <UriListField label="이메일 도메인" addLabel="도메인 추가" placeholder="company.com" allowEmpty max={50} values={draft.emailDomains} onChange={(emailDomains) => patch({ emailDomains })} />
        </SettingRow>
        <SettingRow title="계정 연결" description="관리자 계정은 외부 로그인으로 자동 연결되지 않아요.">
          <Field orientation="horizontal">
            <Switch id="idp-link" checked={draft.autoLinkByEmail} onCheckedChange={(autoLinkByEmail) => patch({ autoLinkByEmail })} />
            <FieldContent>
              <FieldLabel htmlFor="idp-link">이메일이 같은 계정에 연결</FieldLabel>
              <FieldDescription>처음 로그인할 때 이메일이 같은 WorkPass 계정이 있으면 그 계정으로 로그인해요.</FieldDescription>
            </FieldContent>
          </Field>
          <Field orientation="horizontal">
            <Switch id="idp-jit" checked={draft.jitProvisioning} onCheckedChange={(jitProvisioning) => patch({ jitProvisioning })} />
            <FieldContent>
              <FieldLabel htmlFor="idp-jit">계정이 없으면 새로 만들기</FieldLabel>
              <FieldDescription>처음 로그인한 사람의 WorkPass 계정을 자동으로 만들어요. 끄면 미리 등록된 사람만 로그인할 수 있어요.</FieldDescription>
            </FieldContent>
          </Field>
          {opensToAnyone(draft) ? (
            <Alert variant="destructive">
              <AlertDescription>이메일 도메인이 비어 있어, 이 서비스의 계정이 있는 사람은 누구나 WorkPass 계정을 만들 수 있어요. 도메인을 정하는 것이 안전해요.</AlertDescription>
            </Alert>
          ) : null}
        </SettingRow>
      </div>
      {failure ? (
        <Alert variant="destructive">
          <AlertDescription>{failure}</AlertDescription>
        </Alert>
      ) : null}
      <DialogFooter>
        <Button type="button" variant="outline" disabled={save.isPending} onClick={onClose}>
          취소
        </Button>
        <Button type="submit" disabled={save.isPending}>
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          저장
        </Button>
      </DialogFooter>
    </form>
  )
}

function Registered({ provider, onBusy, onClose }: { provider: IdentityProvider; onBusy: (busy: boolean) => void; onClose: () => void }) {
  const queryClient = useQueryClient()
  const enable = useMutation({
    mutationFn: () => apiFetch(`/api/admin/identity-providers/${provider.slug}/enable`, { method: 'POST' }),
    onMutate: () => onBusy(true),
    onSuccess: async () => {
      toast.success('외부 로그인을 켰어요.')
      await queryClient.invalidateQueries({ queryKey: identityProvidersQuery.queryKey })
      onClose()
    },
    onError: (error) => toast.error(providerFailure(error, '켜지 못했어요.')),
    onSettled: () => onBusy(false),
  })
  return (
    <>
      <DialogHeader>
        <DialogTitle>회신 주소를 등록하세요</DialogTitle>
        <DialogDescription>{provider.name}의 앱 설정에 이 주소를 리디렉션 URI로 등록한 뒤 켜세요. 켜기 전에는 로그인 화면에 보이지 않아요.</DialogDescription>
      </DialogHeader>
      <CopyField label="회신 주소" value={provider.callbackUrl} />
      <DialogFooter>
        <Button variant="outline" disabled={enable.isPending} onClick={onClose}>
          나중에 켜기
        </Button>
        <Button disabled={enable.isPending} onClick={() => enable.mutate()}>
          {enable.isPending ? <Spinner data-icon="inline-start" /> : null}
          등록했어요, 켜기
        </Button>
      </DialogFooter>
    </>
  )
}
