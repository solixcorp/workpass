import { useMutation } from '@tanstack/react-query'
import { PencilIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { SettingSection } from '@/components/setting-row'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Field, FieldContent, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { RowMenu } from '@/features/admin/list-parts'
import { ApiError, apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import { placeNames, ruleIsShut } from './rules'
import type { LocationView } from './types'
import { useRefreshLocation } from './use-location'

type Kind = 'group' | 'app'
type Mode = 'observe' | 'enforce'
/** `id` is empty for a rule that is being made. `gone` is one whose group or app was deleted: it can only be cleared away. */
type Rule = { kind: Kind; id: string; name: string; placeIds: string[]; mode: Mode; gone?: boolean }

const path = (rule: Rule) => (rule.kind === 'group' ? `/api/admin/location/groups/${rule.id}` : `/api/admin/location/apps/${encodeURIComponent(rule.id)}`)

function rulesOf(view: LocationView): Rule[] {
  return [
    ...(view.groupRules ?? []).map((rule): Rule => ({ kind: 'group', id: rule.groupId, name: rule.groupName ?? '삭제된 그룹', gone: rule.groupName === null, placeIds: rule.placeIds, mode: 'enforce' })),
    ...(view.appRules ?? []).map((rule): Rule => ({ kind: 'app', id: rule.subject, name: rule.applicationName ?? '삭제된 앱', gone: rule.applicationName === null, placeIds: rule.placeIds, mode: rule.mode })),
  ]
}

/** Groups and apps with places of their own: one short list, and one line while there are none. */
export function ScopeRules({ view }: { view: LocationView }) {
  const refresh = useRefreshLocation()
  const [editing, setEditing] = useState<Rule | null>(null)
  const [doomed, setDoomed] = useState<Rule | null>(null)
  const [deleting, setDeleting] = useState(false)
  const rules = rulesOf(view)
  const groups = view.groups.filter((group) => !rules.some((rule) => rule.kind === 'group' && rule.id === group.id))
  const apps = (view.applications ?? []).filter((app) => !rules.some((rule) => rule.kind === 'app' && rule.id === app.subject))
  const idle = view.policy.mode === 'off' && rules.some((rule) => rule.kind === 'group')

  const remove = useMutation({
    mutationFn: (rule: Rule) => apiFetch(path(rule), { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('규칙을 삭제했어요.')
      await refresh()
    },
    onError: (cause) => toast.error(koreanText(cause, '삭제하지 못했어요. 잠시 후 다시 시도하세요.')),
    onSettled: () => setDeleting(false),
  })
  const add = (kind: Kind) => setEditing({ kind, id: '', name: '', placeIds: [], mode: kind === 'app' ? 'observe' : 'enforce' })

  function about(rule: Rule) {
    const places = placeNames(view.places.filter((place) => rule.placeIds.includes(place.id)))
    if (rule.kind === 'group') return `${places}에서만 로그인해요.`
    return rule.mode === 'enforce' ? `${places}에서만 열려요.` : `${places} 밖에서 열면 기록만 해요.`
  }

  if (!view.places.length && !rules.length) return null
  return (
    <SettingSection
      title="그룹과 앱마다 다르게"
      description={idle ? '로그인 제한이 꺼져 있어서 그룹 규칙은 지금 쓰이지 않아요.' : '그룹은 위의 장소 대신 따로 고른 장소를 쓰고, 앱은 고른 장소에서만 열려요.'}
      action={
        groups.length || apps.length ? (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="outline" size="sm" className="max-sm:min-h-10">
                <PlusIcon data-icon="inline-start" />
                규칙 추가
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {groups.length ? <DropdownMenuItem onSelect={() => add('group')}>그룹의 장소 정하기</DropdownMenuItem> : null}
              {apps.length ? <DropdownMenuItem onSelect={() => add('app')}>앱의 장소 정하기</DropdownMenuItem> : null}
            </DropdownMenuContent>
          </DropdownMenu>
        ) : null
      }
    >
      {rules.length ? (
        <ul className="flex flex-col divide-y overflow-hidden rounded-lg border">
          {rules.map((rule) => {
            const shut = !rule.gone && ruleIsShut(view, rule.placeIds) && (rule.kind === 'app' || view.policy.mode !== 'off')
            const blocks = (rule.kind === 'app' ? rule.mode : view.policy.mode) === 'enforce'
            const words = (
              <>
                <span className="flex max-w-full items-center gap-2 text-sm font-medium text-ink">
                  <span className="truncate">{rule.name}</span>
                  <Badge variant="outline">{rule.kind === 'group' ? '그룹' : '앱'}</Badge>
                </span>
                <span className={shut ? 'text-[13px] text-warn-text' : 'max-w-full truncate text-[13px] text-ink-2'}>
                  {shut ? `고른 장소가 모두 꺼져 있어서 ${!blocks ? '언제나 장소 밖으로 기록돼요.' : rule.kind === 'app' ? '아무도 열 수 없어요.' : '이 그룹은 로그인할 수 없어요.'}` : about(rule)}
                </span>
              </>
            )
            return (
              <li key={`${rule.kind}-${rule.id}`} className="flex items-center gap-2 pr-2">
                {rule.gone ? (
                  <div className="flex min-w-0 flex-1 flex-col gap-0.5 py-2.5 pr-2 pl-4">{words}</div>
                ) : (
                  <button type="button" className="flex min-w-0 flex-1 flex-col gap-0.5 py-2.5 pr-2 pl-4 text-left outline-none hover:bg-tint focus-visible:shadow-(--focus-ring)" onClick={() => setEditing(rule)}>
                    {words}
                  </button>
                )}
                <RowMenu label={rule.name}>
                  {rule.gone ? null : (
                    <>
                      <DropdownMenuItem onSelect={() => setEditing(rule)}>
                        <PencilIcon />
                        수정
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                    </>
                  )}
                  <DropdownMenuItem
                    variant="destructive"
                    onSelect={() => {
                      setDoomed(rule)
                      setDeleting(true)
                    }}
                  >
                    <Trash2Icon />
                    삭제
                  </DropdownMenuItem>
                </RowMenu>
              </li>
            )
          })}
        </ul>
      ) : null}
      <Dialog open={editing !== null} onOpenChange={(open) => !open && setEditing(null)}>
        <DialogContent className="sm:max-w-md">{editing ? <RuleForm key={`${editing.kind}-${editing.id}`} rule={editing} view={view} onClose={() => setEditing(null)} /> : null}</DialogContent>
      </Dialog>
      <ConfirmDialog
        open={deleting}
        title="이 규칙을 삭제할까요?"
        description={doomed?.kind === 'app' ? '이 앱은 어디서나 열 수 있게 돼요. 로그인할 때의 장소 제한은 그대로예요.' : '이 그룹도 다른 사람들과 같은 장소를 쓰게 돼요.'}
        details={doomed ? [{ label: doomed.kind === 'group' ? '그룹' : '앱', value: doomed.name }] : undefined}
        confirmLabel="삭제"
        pending={remove.isPending}
        onConfirm={() => doomed && remove.mutate(doomed)}
        onCancel={() => setDeleting(false)}
      />
    </SettingSection>
  )
}

function RuleForm({ rule, view, onClose }: { rule: Rule; view: LocationView; onClose: () => void }) {
  const refresh = useRefreshLocation()
  const isNew = rule.id === ''
  const [id, setId] = useState(rule.id)
  const [placeIds, setPlaceIds] = useState(() => rule.placeIds.filter((placeId) => view.places.some((place) => place.id === placeId)))
  const [mode, setMode] = useState(rule.mode)
  const [problem, setProblem] = useState<{ field: 'target' | 'places'; text: string } | null>(null)
  const [asking, setAsking] = useState(false)
  const app = rule.kind === 'app'
  const what = app ? '앱' : '그룹'
  const options = app
    ? (view.applications ?? []).filter((entry) => !view.appRules?.some((taken) => taken.subject === entry.subject)).map((entry) => ({ value: entry.subject, label: entry.name }))
    : view.groups.filter((entry) => !view.groupRules?.some((taken) => taken.groupId === entry.id)).map((entry) => ({ value: entry.id, label: entry.name }))
  const name = isNew ? (options.find((option) => option.value === id)?.label ?? '') : rule.name
  const chosen = view.places.filter((place) => placeIds.includes(place.id))

  const save = useMutation({
    mutationFn: () => apiFetch(path({ ...rule, id }), { method: 'PUT', body: JSON.stringify(app ? { placeIds, mode } : { placeIds }) }),
    onSuccess: async () => {
      toast.success('규칙을 저장했어요.')
      await refresh()
      onClose()
    },
    onSettled: () => setAsking(false),
  })
  const code = save.error instanceof ApiError ? (save.error.body as { code?: string } | null)?.code : undefined

  function submit() {
    if (!id) return setProblem({ field: 'target', text: `${what}을 골라 주세요.` })
    if (!placeIds.length) return setProblem({ field: 'places', text: '장소를 하나 이상 골라 주세요.' })
    setProblem(null)
    // In force at once, for people who could get in from elsewhere until now.
    if (app ? mode === 'enforce' : view.policy.mode === 'enforce') setAsking(true)
    else save.mutate()
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>{isNew ? `${what}의 장소 정하기` : rule.name}</DialogTitle>
        <DialogDescription>{app ? '이 앱은 고른 장소에서만 열려요.' : '이 그룹은 전체 장소 대신 고른 장소에서만 로그인해요.'}</DialogDescription>
      </DialogHeader>
      <FieldGroup>
        {isNew ? (
          <Field>
            <FieldLabel htmlFor="rule-target">{what}</FieldLabel>
            <Select
              value={id}
              onValueChange={(next) => {
                setId(next)
                setProblem(null)
              }}
            >
              <SelectTrigger id="rule-target" className="w-full max-sm:min-h-10" aria-invalid={problem?.field === 'target' ? true : undefined}>
                <SelectValue placeholder={`${what} 고르기`} />
              </SelectTrigger>
              <SelectContent position="popper">
                <SelectGroup>
                  {options.map((option) => (
                    <SelectItem key={option.value} value={option.value}>
                      {option.label}
                    </SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            {problem?.field === 'target' ? <FieldError>{problem.text}</FieldError> : null}
          </Field>
        ) : null}
        <Field role="group" aria-labelledby="rule-places">
          <FieldLabel asChild>
            <span id="rule-places">장소</span>
          </FieldLabel>
          <FieldGroup className="max-h-52 gap-3 overflow-y-auto rounded-md border p-3.5">
            {view.places.map((place) => (
              <Field key={place.id} orientation="horizontal">
                <Checkbox
                  id={`rule-place-${place.id}`}
                  checked={placeIds.includes(place.id)}
                  onCheckedChange={(on) => {
                    setPlaceIds(on === true ? [...placeIds, place.id] : placeIds.filter((entry) => entry !== place.id))
                    setProblem(null)
                  }}
                />
                <FieldLabel htmlFor={`rule-place-${place.id}`} className="min-w-0 truncate">
                  {place.name}
                  {place.enabled ? null : <span className="font-normal text-ink-3"> 꺼짐</span>}
                </FieldLabel>
              </Field>
            ))}
          </FieldGroup>
          {problem?.field === 'places' ? <FieldError>{problem.text}</FieldError> : null}
        </Field>
        {app ? (
          <Field role="group" aria-labelledby="rule-mode">
            <FieldLabel asChild>
              <span id="rule-mode">장소 밖에서 열면</span>
            </FieldLabel>
            <RadioGroup aria-labelledby="rule-mode" value={mode} onValueChange={(next) => setMode(next as Mode)}>
              <ModeChoice value="observe" label="기록만" description="막지 않고 감사 로그에 남겨요." />
              <ModeChoice value="enforce" label="막기" description="예외 그룹이 아니면 열 수 없어요." />
            </RadioGroup>
          </Field>
        ) : null}
      </FieldGroup>
      {save.error ? (
        <Alert variant="destructive">
          <AlertDescription>
            {code ? '저장하지 않았어요. 나도 이 그룹에 있는데 지금 접속이 고른 장소 안인지 확인되지 않아서, 저장하면 나도 로그인하지 못할 수 있어요.' : koreanText(save.error, '저장하지 못했어요. 잠시 후 다시 시도하세요.')}
          </AlertDescription>
        </Alert>
      ) : null}
      <DialogFooter>
        <Button variant="outline" disabled={save.isPending} onClick={onClose}>
          취소
        </Button>
        <Button disabled={save.isPending} onClick={submit}>
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          저장
        </Button>
      </DialogFooter>
      <ConfirmDialog
        open={asking}
        title={app ? '이 앱을 고른 장소에서만 열게 할까요?' : '이 그룹은 고른 장소에서만 로그인하게 할까요?'}
        description={app ? '장소 밖에 있는 사람은 바로 이 앱을 열 수 없게 돼요.' : '이 그룹의 사람은 다른 허용 장소에서도 바로 로그인할 수 없게 돼요.'}
        details={[
          { label: what, value: name },
          { label: '장소', value: `${placeNames(chosen, 5)}${chosen.some((place) => place.enabled) ? '' : ' (모두 꺼져 있어서 아무도 통과하지 못해요)'}` },
        ]}
        confirmLabel="적용"
        pending={save.isPending}
        onConfirm={() => save.mutate()}
        onCancel={() => setAsking(false)}
      />
    </>
  )
}

function ModeChoice({ value, label, description }: { value: Mode; label: string; description: string }) {
  return (
    <Field orientation="horizontal">
      <RadioGroupItem id={`rule-mode-${value}`} value={value} />
      <FieldContent>
        <FieldLabel htmlFor={`rule-mode-${value}`}>{label}</FieldLabel>
        <FieldDescription>{description}</FieldDescription>
      </FieldContent>
    </Field>
  )
}
