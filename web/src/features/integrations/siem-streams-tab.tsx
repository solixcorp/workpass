import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { Textarea } from '@/components/ui/textarea'
import { ApiError, apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import {
  prepareSiem,
  serverText,
  siemErrorText,
  siemSecretReason,
  SLUG_HINT,
  suggestSlug,
  type SiemDraft,
  type SiemProvider,
  type SiemStream,
} from './forms'
import { DeleteButton, FormFailure, ListState, SectionHeading, TURN_OFF_FIRST } from './hub-parts'

const path = '/api/admin/siem-streams'
const key = ['admin', 'integrations', 'siem-streams'] as const
const streamPath = (slug: string) => `${path}/${encodeURIComponent(slug)}`

const PROVIDERS: Record<SiemProvider, { label: string; secret: string; address: string }> = {
  splunk_hec: { label: 'Splunk HEC', secret: 'HEC 토큰', address: 'https://splunk.example.com:8088/services/collector' },
  datadog: { label: 'Datadog', secret: 'API 키', address: 'https://http-intake.logs.datadoghq.com/api/v2/logs' },
  sentinel: { label: 'Microsoft Sentinel', secret: '공유 키', address: 'https://<워크스페이스 ID>.ods.opinsights.azure.com/api/logs?api-version=2016-04-01' },
  https_jsonl: { label: '그 밖의 수신기 (HTTPS JSONL)', secret: 'Bearer 토큰', address: 'https://logs.example.com/ingest' },
}

/** Audit log streams to a security monitoring tool. */
export function SiemStreamsTab() {
  const client = useQueryClient()
  const query = useQuery({ queryKey: key, queryFn: () => apiFetch<{ streams: SiemStream[] }>(path) })
  const [editing, setEditing] = useState<SiemStream | 'new' | null>(null)
  const [deleting, setDeleting] = useState<SiemStream | null>(null)
  const refresh = () => client.invalidateQueries({ queryKey: ['admin', 'integrations'] })
  const streams = query.data?.streams ?? []

  const toggle = useMutation({
    mutationFn: (stream: SiemStream) => apiFetch(`${streamPath(stream.slug)}/${stream.enabled ? 'disable' : 'enable'}`, { method: 'POST' }),
    onSuccess: (_result, stream) => toast.success(stream.enabled ? `${stream.name}을(를) 껐어요.` : `${stream.name}을(를) 켰어요. 5분마다 새 기록을 보내요.`),
    onError: (error) => toast.error(serverText(error, '상태를 바꾸지 못했어요.')),
    onSettled: refresh,
  })
  const test = useMutation({
    mutationFn: (stream: SiemStream) => apiFetch(`${streamPath(stream.slug)}/test`, { method: 'POST' }),
    onSuccess: (_result, stream) => toast.success(`${stream.name}에 테스트 기록을 보냈어요. 받는 쪽에서 siem.stream.test를 찾아보세요.`),
    onError: (error) => toast.error(error instanceof ApiError && error.status === 502 ? siemErrorText(error.message) : '테스트 기록을 보내지 못했어요.'),
  })
  const flush = useMutation({
    mutationFn: (stream: SiemStream) => apiFetch<{ eventsDelivered: number; errors: number }>(`${streamPath(stream.slug)}/flush`, { method: 'POST' }),
    onSuccess: (result) => {
      if (result.errors) toast.error('기록을 보내지 못했어요. 목록에서 까닭을 확인하세요.')
      else if (result.eventsDelivered) toast.success(`기록 ${result.eventsDelivered}건을 보냈어요.`)
      else toast.info('새로 보낼 기록이 없어요.')
    },
    onError: (error) => toast.error(serverText(error, '기록을 보내지 못했어요.')),
    onSettled: refresh,
  })
  const remove = useMutation({
    mutationFn: (stream: SiemStream) => apiFetch(streamPath(stream.slug), { method: 'DELETE' }),
    onSuccess: () => {
      setDeleting(null)
      toast.success('내보내기를 삭제했어요.')
    },
    onError: (error) => {
      setDeleting(null)
      toast.error(error instanceof ApiError && error.status === 409 ? TURN_OFF_FIRST : '삭제하지 못했어요.')
    },
    onSettled: refresh,
  })
  const busy = toggle.isPending || test.isPending || flush.isPending || remove.isPending

  return (
    <section className="flex flex-col gap-4">
      <SectionHeading
        title="감사 로그 내보내기 (SIEM)"
        description="감사 로그를 보안 관제 도구로 보내요. 켜 두면 5분마다 새 기록을 보내고, 실패하면 멈춘 곳부터 다시 보내요."
        action={
          <Button variant="outline" size="sm" onClick={() => setEditing('new')}>
            <PlusIcon data-icon="inline-start" />
            내보내기 추가
          </Button>
        }
      />
      <ListState
        query={query}
        failed="내보내기 목록을 불러오지 못했어요."
        empty={streams.length === 0}
        emptyTitle="내보내는 곳이 없어요"
        emptyDescription="Splunk, Datadog, Microsoft Sentinel이나 HTTPS로 받는 도구를 추가할 수 있어요."
      >
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>이름</TableHead>
              <TableHead>전송</TableHead>
              <TableHead className="bg-background sm:sticky sm:right-0">사용</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {streams.map((stream) => (
              <TableRow key={stream.id}>
                <TableCell className="max-w-72 whitespace-normal">
                  <div className="flex min-w-40 flex-col gap-0.5">
                    <span className="font-medium text-ink">{stream.name}</span>
                    <span className="text-xs text-ink-2">{PROVIDERS[stream.provider].label}</span>
                    <span className="text-xs break-all text-ink-3">{stream.endpoint_url}</span>
                  </div>
                </TableCell>
                <TableCell className="max-w-64 whitespace-normal">
                  <div className="flex min-w-40 flex-col gap-0.5 text-ink-2 tabular-nums">
                    <span>
                      보낸 기록 {stream.delivered_count.toLocaleString('ko-KR')}건
                      {stream.failed_count ? `, 실패 ${stream.failed_count.toLocaleString('ko-KR')}번` : ''}
                    </span>
                    <span className="text-xs text-ink-3">
                      {stream.last_delivered_at ? `마지막 전송 ${formatDateTime(stream.last_delivered_at)}` : '아직 보낸 적이 없어요'}
                    </span>
                    {stream.last_error ? <span className="text-xs break-words text-danger-text">{siemErrorText(stream.last_error)}</span> : null}
                  </div>
                </TableCell>
                <TableCell className="bg-background sm:sticky sm:right-0">
                  <div className="flex items-center gap-1.5">
                    <Switch aria-label={`${stream.name} 사용`} checked={stream.enabled} disabled={busy} onCheckedChange={() => toggle.mutate(stream)} />
                    <Button variant="outline" size="sm" className="ml-1" disabled={busy} onClick={() => test.mutate(stream)}>
                      {test.isPending && test.variables.id === stream.id ? <Spinner data-icon="inline-start" /> : null}
                      테스트
                    </Button>
                    {stream.enabled ? (
                      <Button variant="outline" size="sm" disabled={busy} onClick={() => flush.mutate(stream)}>
                        {flush.isPending && flush.variables.id === stream.id ? <Spinner data-icon="inline-start" /> : null}
                        지금 보내기
                      </Button>
                    ) : null}
                    <Button variant="outline" size="sm" onClick={() => setEditing(stream)}>
                      편집
                    </Button>
                    <DeleteButton label={`${stream.name} 삭제`} blocked={stream.enabled ? TURN_OFF_FIRST : null} disabled={busy} onClick={() => setDeleting(stream)} />
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </ListState>
      {editing ? (
        <StreamDialog stored={editing === 'new' ? null : editing} taken={streams.map((stream) => stream.slug)} onClose={() => setEditing(null)} onSaved={refresh} />
      ) : null}
      <ConfirmDialog
        open={deleting !== null}
        title={`${deleting?.name ?? ''} 내보내기를 삭제할까요?`}
        description="저장한 인증 키와 어디까지 보냈는지의 기록이 함께 지워져요. 이미 보낸 로그는 받는 쪽에 그대로 남아요."
        confirmLabel="삭제"
        pending={remove.isPending}
        onCancel={() => setDeleting(null)}
        onConfirm={() => deleting && remove.mutate(deleting)}
      />
    </section>
  )
}

function StreamDialog({ stored, taken, onClose, onSaved }: { stored: SiemStream | null; taken: string[]; onClose: () => void; onSaved: () => Promise<unknown> }) {
  const [draft, setDraft] = useState<SiemDraft>({
    name: stored?.name ?? '',
    slug: stored?.slug ?? '',
    provider: stored?.provider ?? 'splunk_hec',
    endpointUrl: stored?.endpoint_url ?? '',
    workspaceId: stored?.workspace_id ?? '',
    secret: '',
    eventTypes: stored?.eventTypes.join('\n') ?? '',
  })
  const [slugTyped, setSlugTyped] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)
  const change = (next: Partial<SiemDraft>) => setDraft((current) => ({ ...current, ...next }))
  const provider = PROVIDERS[draft.provider]
  const secretReason = stored ? siemSecretReason(draft, stored) : null

  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) => apiFetch(stored ? streamPath(stored.slug) : path, { method: stored ? 'PUT' : 'POST', body: JSON.stringify(body) }),
    onSuccess: async () => {
      toast.success(stored ? '내보내기를 저장했어요.' : '내보내기를 추가했어요. 테스트한 뒤 켜세요.')
      await onSaved()
      onClose()
    },
    onError: (error) =>
      setFailure(
        error instanceof ApiError && /public HTTPS URL/.test(error.message)
          ? '받는 주소는 인터넷에서 닿는 공개 https 주소여야 해요. 사내 주소나 IP로는 보낼 수 없어요.'
          : serverText(error, '저장하지 못했어요. 입력한 값을 확인하세요.'),
      ),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const prepared = prepareSiem(draft, stored, taken)
    setFailure(prepared.error)
    if (prepared.error === null) save.mutate(prepared.body)
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{stored ? '내보내기 편집' : '내보내기 추가'}</DialogTitle>
          <DialogDescription>
            {stored ? '받는 곳과 보낼 기록을 바꿔요.' : '꺼진 상태로 추가돼요. 처음 켜면 지금까지 쌓인 감사 로그부터 차례로 보내요.'}
          </DialogDescription>
        </DialogHeader>
        <form id="siem-form" noValidate onSubmit={submit}>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="siem-provider">받는 도구</FieldLabel>
              <Select value={draft.provider} onValueChange={(value) => change({ provider: value as SiemProvider })}>
                <SelectTrigger id="siem-provider" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {Object.entries(PROVIDERS).map(([value, entry]) => (
                      <SelectItem key={value} value={value}>
                        {entry.label}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </Field>
            <Field>
              <FieldLabel htmlFor="siem-name">이름</FieldLabel>
              <Input
                id="siem-name"
                autoComplete="off"
                maxLength={200}
                value={draft.name}
                onChange={(event) => change({ name: event.target.value, ...(stored || slugTyped ? {} : { slug: suggestSlug(event.target.value) }) })}
              />
            </Field>
            {stored ? null : (
              <Field>
                <FieldLabel htmlFor="siem-slug">식별자</FieldLabel>
                <Input
                  id="siem-slug"
                  autoComplete="off"
                  spellCheck={false}
                  maxLength={63}
                  placeholder="security-logs"
                  value={draft.slug}
                  onChange={(event) => {
                    setSlugTyped(true)
                    change({ slug: event.target.value })
                  }}
                />
                <FieldDescription>{SLUG_HINT}</FieldDescription>
              </Field>
            )}
            <Field>
              <FieldLabel htmlFor="siem-url">받는 주소</FieldLabel>
              <Input
                id="siem-url"
                type="url"
                autoComplete="off"
                spellCheck={false}
                placeholder={provider.address}
                value={draft.endpointUrl}
                onChange={(event) => change({ endpointUrl: event.target.value })}
              />
            </Field>
            {draft.provider === 'sentinel' ? (
              <Field>
                <FieldLabel htmlFor="siem-workspace">워크스페이스 ID</FieldLabel>
                <Input id="siem-workspace" autoComplete="off" spellCheck={false} value={draft.workspaceId} onChange={(event) => change({ workspaceId: event.target.value })} />
              </Field>
            ) : null}
            <Field>
              <FieldLabel htmlFor="siem-secret">{provider.secret}</FieldLabel>
              <Input id="siem-secret" type="password" autoComplete="new-password" value={draft.secret} onChange={(event) => change({ secret: event.target.value })} />
              <FieldDescription>
                {secretReason ?? (stored ? '비워 두면 지금 키를 그대로 써요.' : '저장한 뒤에는 다시 볼 수 없어요.')}
              </FieldDescription>
            </Field>
            <Field>
              <FieldLabel htmlFor="siem-events">보낼 이벤트 (선택)</FieldLabel>
              <Textarea
                id="siem-events"
                rows={3}
                spellCheck={false}
                placeholder={'identity.user.create\napp.delete'}
                value={draft.eventTypes}
                onChange={(event) => change({ eventTypes: event.target.value })}
              />
              <FieldDescription>이벤트 코드를 한 줄에 하나씩 적으세요. 비워 두면 모든 감사 로그를 보내요.</FieldDescription>
            </Field>
          </FieldGroup>
        </form>
        <FormFailure message={failure} />
        <DialogFooter>
          <Button variant="outline" disabled={save.isPending} onClick={onClose}>
            취소
          </Button>
          <Button type="submit" form="siem-form" disabled={save.isPending}>
            {save.isPending ? <Spinner data-icon="inline-start" /> : null}
            {stored ? '저장' : '추가'}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
