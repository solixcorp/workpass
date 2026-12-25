import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { DateSelect } from '@/components/date-select'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { PersonPicker, type PickedPerson } from '@/features/audit/person-picker'
import { apiFetch } from '@/lib/api'
import { reviewInboxQuery } from '@/lib/certifications'
import { prepareCampaign, refusalText, type Campaign } from '@/lib/governance'
import { appRowsQuery, groupNamesQuery } from './governance-data'

/** Two weeks from now, as the date field writes it. */
function inTwoWeeks(): string {
  const date = new Date(Date.now() + 14 * 86_400_000)
  return `${date.getFullYear()}-${String(date.getMonth() + 1).padStart(2, '0')}-${String(date.getDate()).padStart(2, '0')}`
}

export function CampaignDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="sm:max-w-lg">{open ? <CampaignForm onClose={onClose} /> : null}</DialogContent>
    </Dialog>
  )
}

function CampaignForm({ onClose }: { onClose: () => void }) {
  const queryClient = useQueryClient()
  const groups = useQuery(groupNamesQuery)
  const apps = useQuery(appRowsQuery)
  const [scopeType, setScopeType] = useState<Campaign['scopeType']>('group')
  const [target, setTarget] = useState('')
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [reviewer, setReviewer] = useState<PickedPerson | null>(null)
  const [dueOn, setDueOn] = useState(inTwoWeeks)
  const [failure, setFailure] = useState<string | null>(null)

  const source = scopeType === 'group' ? groups : apps
  const targets: Array<{ id: string; name: string }> = source.data ?? []
  // The reviewer sees the review's name but not the group's, so the suggested name carries it.
  const targetName = targets.find((entry) => entry.id === target)?.name
  const suggested = targetName ? `${targetName} ${scopeType === 'group' ? '그룹' : '앱'} 권한 검토` : ''

  const create = useMutation({
    mutationFn: (body: Record<string, string>) => apiFetch<{ campaign: Campaign }>('/api/admin/iga/certifications', { method: 'POST', body: JSON.stringify(body) }),
    onSuccess: async ({ campaign }) => {
      if (campaign.total === 0) toast.warning('검토할 권한을 가진 사람이 없어 바로 끝났어요.')
      else toast.success(`${campaign.total}건의 검토를 시작했어요.`)
      onClose()
      await Promise.all([queryClient.invalidateQueries({ queryKey: ['admin', 'iga', 'campaigns'] }), queryClient.invalidateQueries({ queryKey: reviewInboxQuery.queryKey })])
    },
    onError: (cause: unknown) => setFailure(refusalText(cause, '검토를 시작하지 못했어요.')),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    const prepared = prepareCampaign({ name: name.trim() || suggested, description, scopeType, scopeTargetId: target, reviewerUserId: reviewer?.id ?? '', dueOn })
    setFailure(prepared.error)
    if (prepared.error === null) create.mutate(prepared.body)
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>권한 검토 시작</DialogTitle>
        <DialogDescription>지금 권한을 가진 사람을 모아 검토자에게 보내요. 시작한 뒤에 권한을 받은 사람은 들어가지 않아요.</DialogDescription>
      </DialogHeader>
      <form id="iga-campaign" onSubmit={submit} noValidate>
        <FieldGroup>
          <Field>
            <FieldLabel htmlFor="iga-campaign-scope">검토할 권한</FieldLabel>
            <div className="flex flex-col gap-2 sm:flex-row">
              <Select
                value={scopeType}
                onValueChange={(value) => {
                  setScopeType(value as Campaign['scopeType'])
                  setTarget('')
                }}
              >
                <SelectTrigger id="iga-campaign-scope" className="w-full sm:w-28">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    <SelectItem value="group">그룹</SelectItem>
                    <SelectItem value="application">앱</SelectItem>
                  </SelectGroup>
                </SelectContent>
              </Select>
              <Select key={scopeType} value={target} onValueChange={setTarget}>
                <SelectTrigger aria-label={scopeType === 'group' ? '검토할 그룹' : '검토할 앱'} className="w-full sm:flex-1">
                  <SelectValue placeholder={source.isPending ? '불러오는 중…' : scopeType === 'group' ? '그룹 선택' : '앱 선택'} />
                </SelectTrigger>
                <SelectContent>
                  <SelectGroup>
                    {targets.map((entry) => (
                      <SelectItem key={entry.id} value={entry.id}>
                        {entry.name}
                      </SelectItem>
                    ))}
                  </SelectGroup>
                </SelectContent>
              </Select>
            </div>
            {source.error ? <FieldError>목록을 불러오지 못했어요.</FieldError> : null}
            <FieldDescription>
              {scopeType === 'group'
                ? '그룹의 멤버와, 요청으로 그 그룹을 잠시 허용받은 사람을 모아요.'
                : '앱을 여는 그룹의 멤버와, 요청으로 잠시 허용받은 사람을 모아요. 모든 사용자에게 열린 앱은 검토할 권한이 없어요.'}
            </FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor="iga-campaign-name">이름</FieldLabel>
            <Input id="iga-campaign-name" autoComplete="off" maxLength={120} placeholder={suggested || '예: 4분기 재무 그룹 권한 검토'} value={name} onChange={(event) => setName(event.target.value)} />
            <FieldDescription>검토자에게 보여요. 어떤 권한인지 알 수 있게 쓰세요.{suggested ? ' 비워 두면 위 이름을 써요.' : ''}</FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor="iga-campaign-description">검토자에게 남길 말 (선택)</FieldLabel>
            <Textarea
              id="iga-campaign-description"
              rows={3}
              maxLength={2000}
              placeholder="예: 다른 팀으로 옮긴 사람이 남아 있는지 봐 주세요."
              value={description}
              onChange={(event) => setDescription(event.target.value)}
            />
          </Field>
          <Field>
            <FieldLabel htmlFor="iga-campaign-reviewer">검토자</FieldLabel>
            <PersonPicker id="iga-campaign-reviewer" className="w-full" placeholder="이름이나 이메일로 찾기" value={reviewer} onChange={setReviewer} />
          </Field>
          <Field>
            <FieldLabel htmlFor="iga-campaign-due">마감일</FieldLabel>
            <DateSelect id="iga-campaign-due" label="마감일" value={dueOn} onChange={setDueOn} />
            <FieldDescription>마감이 지나도 저절로 끝나거나 회수되지 않아요. 검토자가 모두 정하거나 관리자가 끝내면 끝나요.</FieldDescription>
          </Field>
          {failure ? <FieldError>{failure}</FieldError> : null}
        </FieldGroup>
      </form>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={create.isPending}>
          취소
        </Button>
        <Button type="submit" form="iga-campaign" disabled={create.isPending}>
          {create.isPending ? <Spinner data-icon="inline-start" /> : null}
          검토 시작
        </Button>
      </DialogFooter>
    </>
  )
}
