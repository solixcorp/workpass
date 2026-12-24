import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { AlertDialog, AlertDialogAction, AlertDialogCancel, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from '@/components/ui/alert-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Field, FieldContent, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'

type Kind = 'email' | 'sms'
type FieldSpec = {
  key: string
  label: string
  secret?: boolean
  required?: boolean
  placeholder?: string
  help?: string
  type?: 'text' | 'number' | 'select'
  options?: Array<{ value: string; label: string }>
}
type ProviderSpec = { id: string; label: string; description: string; fields: FieldSpec[] }
type KindView = {
  source: 'console' | 'deployment' | 'none'
  provider: string | null
  values: Record<string, string>
  secretsSet: Record<string, boolean>
  available: boolean
  updatedAt: string | null
}
type DeliveryView = {
  email: KindView
  sms: KindView
  smsOtp: { provider: 'koreaaitel' | 'delivery' | null; available: boolean }
  catalog: { email: ProviderSpec[]; sms: ProviderSpec[]; common: Record<Kind, FieldSpec[]> }
  canStoreSecrets: boolean
}

const COPY: Record<Kind, { title: string; description: string; testLabel: string; testPlaceholder: string }> = {
  email: { title: '이메일', description: '인증 코드, 계정 초대, 비밀번호 설정 링크와 보안 알림을 보내요.', testLabel: '받을 이메일', testPlaceholder: 'me@example.com' },
  sms: { title: '문자(SMS)', description: '알림과 테스트 문자를 보낼 서비스를 선택하세요.', testLabel: '받을 번호', testPlaceholder: '01012345678' },
}

const SOURCES = {
  console: { label: '콘솔 설정', variant: 'secondary' },
  deployment: { label: '배포 설정', variant: 'secondary' },
  none: { label: '설정 안 됨', variant: 'outline' },
} as const

/** How e-mail and SMS leave the system: the provider, its keys, and a test message. */
export function DeliveryPage() {
  const query = useQuery({ queryKey: ['admin', 'delivery'], queryFn: () => apiFetch<DeliveryView>('/api/admin/delivery') })
  if (query.isPending) {
    return (
      <div className="mx-auto flex w-full max-w-3xl flex-col gap-8 pt-10">
        <Skeleton className="h-8 w-40" />
        <Skeleton className="h-64 w-full rounded-lg" />
        <Skeleton className="h-64 w-full rounded-lg" />
      </div>
    )
  }
  if (query.error) {
    return (
      <div className="mx-auto w-full max-w-3xl pt-10">
        <Alert variant="destructive">
          <AlertDescription>발송 설정을 불러오지 못했어요.</AlertDescription>
        </Alert>
      </div>
    )
  }
  const view = query.data
  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
      <PageHeader title="메시지 발송" description="이메일과 문자 발송 설정을 확인하고 테스트 메시지를 보낼 수 있어요." />
      {!view.canStoreSecrets ? (
        <Alert variant="destructive">
          <AlertDescription>서버에 AEAD_SEALING_KEY가 설정되어 있지 않아 API 키 같은 비밀값은 저장할 수 없어요. 배포 설정에 키를 넣은 뒤 이용하세요.</AlertDescription>
        </Alert>
      ) : null}
      {(['email', 'sms'] as const).map((kind) => (
        <KindCard key={`${kind}-${view[kind].updatedAt}-${view[kind].provider}-${view[kind].source}`} kind={kind} view={view} />
      ))}
    </div>
  )
}

function KindCard({ kind, view }: { kind: Kind; view: DeliveryView }) {
  const queryClient = useQueryClient()
  const current = view[kind]
  const providers = view.catalog[kind]
  const bindingOnly = kind === 'email' && providers.length === 1 && providers[0]?.id === 'cloudflare'
  const [provider, setProvider] = useState(current.provider && providers.some((p) => p.id === current.provider) ? current.provider : providers[0]!.id)
  const [values, setValues] = useState<Record<string, string>>(current.provider === provider ? current.values : {})
  const [secrets, setSecrets] = useState<Record<string, string>>({})
  const [failure, setFailure] = useState<string | null>(null)
  const [testTo, setTestTo] = useState('')
  const [testResult, setTestResult] = useState<{ ok: boolean; text: string } | null>(null)
  const [resetting, setResetting] = useState(false)

  const spec = providers.find((p) => p.id === provider)!
  const fields = [...view.catalog.common[kind], ...spec.fields]
  const stored = current.source === 'console' && current.provider === provider
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['admin', 'delivery'] })

  const save = useMutation({
    mutationFn: () => {
      // A secret left empty is not sent, so what is stored stays.
      const sent = Object.fromEntries(Object.entries(secrets).filter(([, value]) => value !== ''))
      return apiFetch(`/api/admin/delivery/${kind}`, { method: 'PUT', body: JSON.stringify({ provider, values, secrets: sent }) })
    },
    onSuccess: async () => {
      setFailure(null)
      toast.success('저장했어요.')
      await refresh()
    },
    onError: (error) => setFailure(error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : '저장하지 못했어요.'),
  })
  const reset = useMutation({
    mutationFn: () => apiFetch(`/api/admin/delivery/${kind}`, { method: 'DELETE' }),
    onSuccess: async () => {
      setResetting(false)
      toast.success('서버 환경변수 설정으로 되돌렸어요.')
      await refresh()
    },
    onError: () => toast.error('되돌리지 못했어요.'),
  })
  const test = useMutation({
    mutationFn: () => apiFetch<{ ok: boolean; error?: string }>(`/api/admin/delivery/${kind}/test`, { method: 'POST', body: JSON.stringify({ to: testTo.trim() }) }),
    onSuccess: (result) => setTestResult(result.ok ? { ok: true, text: current.provider === 'cloudflare' ? 'Cloudflare가 발송 요청을 접수했어요. 로컬 개발 환경에서는 메일이 시뮬레이션될 수 있어요.' : '보냈어요. 받은편지함이나 휴대전화를 확인하세요.' } : { ok: false, text: result.error ?? '보내지 못했어요.' }),
    onError: (error) => setTestResult({ ok: false, text: error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : '보내지 못했어요.' }),
  })

  function change(next: string) {
    setProvider(next)
    setValues(current.provider === next ? current.values : {})
    setSecrets({})
    setFailure(null)
  }

  const copy = COPY[kind]
  const source = SOURCES[current.source]
  return (
    <section className="flex flex-col gap-6 rounded-lg border p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex flex-col gap-1">
          <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">{copy.title}</h2>
          <p className="text-[13px] text-ink-2">{copy.description}</p>
        </div>
        <div className="flex items-center gap-2">
          <Badge variant={source.variant}>{source.label}</Badge>
          {current.source !== 'none' ? <Badge variant={current.available ? 'success' : 'destructive'}>{current.available ? '설정됨' : '설정 확인 필요'}</Badge> : null}
        </div>
      </div>
      {kind === 'sms' ? (
        <Alert variant={view.smsOtp.provider === 'delivery' || view.smsOtp.available ? 'default' : 'destructive'}>
          <AlertDescription>
            {view.smsOtp.provider === 'koreaaitel'
              ? view.smsOtp.available
                ? '인증 문자는 한국AI통신 Verify로 보내요. 아래 설정과 테스트 발송은 일반 문자에만 적용돼요.'
                : '한국AI통신 Verify로 인증 문자를 보내려면 서버에 KAT_API_KEY를 설정하세요. 아래 설정은 일반 문자에만 적용돼요.'
              : view.smsOtp.provider === 'delivery'
                ? '인증 문자도 아래에서 선택한 서비스로 보내요.'
                : '인증 문자 공급자를 확인할 수 없어요. 서버의 SMS_OTP_PROVIDER 설정을 확인하세요.'}
          </AlertDescription>
        </Alert>
      ) : null}
      {bindingOnly ? (
        <Alert variant={current.available ? 'default' : 'destructive'}>
          <AlertDescription>
            이 배포에서는 Cloudflare Email Sending을 사용해요. Worker의 EMAIL 바인딩으로 보내므로 API 토큰은 필요 없어요.
            {current.available ? ' 아래 발신자 설정은 인증과 알림 메일에 모두 적용돼요.' : ' EMAIL 바인딩과 보내는 주소를 확인하세요.'}
          </AlertDescription>
        </Alert>
      ) : current.source === 'deployment' ? (
        <Alert>
          <AlertDescription>지금은 서버 환경변수로 {current.provider} 공급자를 쓰고 있어요. 아래에서 저장하면 콘솔 설정이 우선해요.</AlertDescription>
        </Alert>
      ) : null}

      {!bindingOnly && <div className="flex flex-col gap-3">
        <h3 className="text-[13px] font-medium text-ink-2">공급자</h3>
        <RadioGroup value={provider} onValueChange={change}>
          {providers.map((entry) => (
            <Field key={entry.id} orientation="horizontal">
              <RadioGroupItem id={`${kind}-${entry.id}`} value={entry.id} />
              <FieldContent>
                <FieldLabel htmlFor={`${kind}-${entry.id}`}>{entry.label}</FieldLabel>
                <FieldDescription>{entry.description}</FieldDescription>
              </FieldContent>
            </Field>
          ))}
        </RadioGroup>
      </div>}

      <div className="grid gap-4 md:grid-cols-2">
        {fields.map((field) => {
          const id = `${kind}-field-${field.key}`
          const isSet = field.secret && stored && current.secretsSet[field.key]
          return (
            <Field key={field.key}>
              <FieldLabel htmlFor={id}>
                {field.label}
                {field.required ? <span className="text-danger-text"> *</span> : null}
              </FieldLabel>
              {field.type === 'select' ? (
                <Select value={values[field.key] || field.options![0]!.value} onValueChange={(value) => setValues({ ...values, [field.key]: value })}>
                  <SelectTrigger id={id}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {field.options!.map((option) => (
                        <SelectItem key={option.value} value={option.value}>
                          {option.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              ) : field.secret ? (
                <Input
                  id={id}
                  type="password"
                  autoComplete="new-password"
                  placeholder={isSet ? '저장되어 있어요. 바꾸려면 새 값을 입력' : field.placeholder}
                  value={secrets[field.key] ?? ''}
                  onChange={(event) => setSecrets({ ...secrets, [field.key]: event.target.value })}
                />
              ) : (
                <Input
                  id={id}
                  inputMode={field.type === 'number' ? 'numeric' : undefined}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={field.placeholder}
                  value={values[field.key] ?? ''}
                  onChange={(event) => setValues({ ...values, [field.key]: event.target.value })}
                />
              )}
              {field.help ? <FieldDescription>{field.help}</FieldDescription> : null}
            </Field>
          )
        })}
      </div>

      {failure ? (
        <Alert variant="destructive">
          <AlertDescription>{failure}</AlertDescription>
        </Alert>
      ) : null}
      <div className="flex flex-wrap items-center gap-3">
        <Button disabled={save.isPending} onClick={() => save.mutate()}>
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          저장
        </Button>
        {current.source === 'console' ? (
          <Button variant="outline" onClick={() => setResetting(true)}>
            서버 설정으로 되돌리기
          </Button>
        ) : null}
        {current.updatedAt ? <span className="text-xs text-ink-3 tabular-nums">마지막 저장 {formatDateTime(current.updatedAt)}</span> : null}
      </div>

      <div className="flex flex-col gap-3 border-t pt-5">
        <div className="flex flex-col gap-1">
          <h3 className="text-[13px] font-medium text-ink-2">테스트 발송</h3>
          <p className="text-xs text-ink-3">지금 저장된 설정으로 메시지를 한 통 보내요. 입력만 하고 저장하지 않은 값은 쓰이지 않아요.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Input aria-label={copy.testLabel} className="w-64" placeholder={copy.testPlaceholder} value={testTo} onChange={(event) => setTestTo(event.target.value)} />
          <Button variant="outline" disabled={test.isPending || !testTo.trim() || current.source === 'none'} onClick={() => { setTestResult(null); test.mutate() }}>
            {test.isPending ? <Spinner data-icon="inline-start" /> : null}
            테스트 보내기
          </Button>
        </div>
        {testResult ? (
          <Alert variant={testResult.ok ? 'success' : 'destructive'}>
            <AlertDescription className="break-all">{testResult.text}</AlertDescription>
          </Alert>
        ) : null}
      </div>

      <AlertDialog open={resetting} onOpenChange={(open) => !open && !reset.isPending && setResetting(false)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>콘솔 설정을 지우고 서버 설정으로 되돌릴까요?</AlertDialogTitle>
            <AlertDialogDescription>저장한 공급자와 키가 삭제돼요. 서버 환경변수에 설정이 없으면 {copy.title}을(를) 보낼 수 없게 돼요.</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={reset.isPending}>취소</AlertDialogCancel>
            <AlertDialogAction variant="destructive" disabled={reset.isPending} onClick={(event) => { event.preventDefault(); reset.mutate() }}>
              되돌리기
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  )
}
