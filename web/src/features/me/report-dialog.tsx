import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { ROW_BUTTON } from '@/features/security/row'
import { deviceName } from '@/features/security/sessions'
import { ApiError, apiFetch, NetworkError } from '@/lib/api'
import { formatWhen } from '@/lib/format'
import { myActivityQuery, periodActivityQuery, securityStateQuery } from '@/lib/me'
import { activityTitle, findActivity, isReported, loginPlace, whatExactly, type ActivityEvent, type Login } from './activity'
import { periodInstants, type ActivitySearch, type Period } from './activity-period'
import { hasSteps } from './report-steps'

const OTHER = 'other'

/** What is reported, when they came from it: in words, and the sign-in or other activity it was. */
export type ReportSubject = {
  what: string
  loginId?: string
  eventId?: string
  /** The period of the list it was opened from. */
  period?: Period | null
  /** Nothing for the person to do about it: an administrator did it. */
  stepless?: boolean
}

/** What the page a report leads to is told, so that the keyboard starts at the answer. */
export type AfterReport = { reported?: boolean }

const asSubject = (event: ActivityEvent): ReportSubject => ({ what: `${activityTitle(event)} · ${formatWhen(event.at)}`, eventId: event.id, stepless: !hasSteps(event) })

/**
 * Tells the administrators, then leads to the activity's page, where the answer and the next steps are.
 * `about` is what was opened; without it, they say which activity or sign-in it was, or something else.
 */
export function ReportDialog({ open, events = [], logins = [], about, onClose }: { open: boolean; events?: readonly ActivityEvent[]; logins?: readonly Login[]; about?: ReportSubject; onClose: () => void }) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [summary, setSummary] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const [already, setAlready] = useState(false)
  const [picked, setPicked] = useState<string | null>(null)
  const [wasOpen, setWasOpen] = useState(open)
  // Opened again, it starts empty. Not cleared on closing: the dialog is still seen while it fades out.
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) {
      setSummary('')
      setFailure(null)
      setAlready(false)
      setPicked(null)
    }
  }
  // Their own browser is not a stranger's, and what is reported already is with the administrator.
  const listed = about ? [] : events.filter((event) => !isReported(event))
  const devices = about ? [] : logins.filter((login) => !login.current && !login.reported)
  const choices = listed.length + devices.length
  const event = listed.find((entry) => entry.id === picked)
  const subject: ReportSubject | null = about ?? (event ? asSubject(event) : devices.some((login) => login.loginId === picked) ? { what: '', loginId: picked! } : null)
  const id = subject?.loginId ?? subject?.eventId

  /** Opens the activity as it now is. One the list does not show, or none at all, is told by when it was reported. */
  async function lead(at: string) {
    void queryClient.invalidateQueries({ queryKey: securityStateQuery.queryKey })
    const period = subject?.period ?? null
    const read = <T,>(run: () => Promise<T>) => run().catch(() => null)
    const fresh = period
      ? await read(() => queryClient.fetchQuery({ ...periodActivityQuery(periodInstants(period)), staleTime: 0 }))
      : await read(() => queryClient.fetchQuery({ ...myActivityQuery, staleTime: 0 }))
    const found = id && fresh ? findActivity(fresh, id) : null
    const search: ActivitySearch = { ...(id ? { id } : {}), ...period, ...(found && isReported(found[0]!) ? {} : { at }) }
    onClose()
    await navigate({ to: '/activity', search, replace: Boolean(about?.eventId), state: { reported: true } as never })
  }

  const send = useMutation({
    mutationFn: () => apiFetch<{ reportedAt?: string }>('/api/me/suspicious-reports', { method: 'POST', body: JSON.stringify({ loginId: subject?.loginId, eventId: subject?.eventId, summary: [subject && !subject.loginId ? subject.what : '', summary.trim()].filter(Boolean).join(' · ') }) }),
    onSuccess: ({ reportedAt }) => lead(reportedAt ?? new Date().toISOString()),
    onError: (error) => {
      if (error instanceof ApiError && error.status === 409) setAlready(true)
      else if (error instanceof NetworkError) setFailure('연결이 끊겨 신고하지 못했어요. 다시 시도하세요.')
      else setFailure(error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : '신고하지 못했어요.')
    },
  })
  const follow = useMutation({ mutationFn: () => lead(new Date().toISOString()) })
  const busy = send.isPending || follow.isPending

  // The button was off while it was sending and lost the keyboard: give it back when there is something to try again.
  const button = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    if (already || failure) button.current?.focus()
  }, [already, failure])

  function submit(submitted: FormEvent) {
    submitted.preventDefault()
    setFailure(null)
    if (already) follow.mutate()
    else send.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && !busy && onClose()}>
      <DialogContent className="sm:max-w-md">
        <form onSubmit={submit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>모르는 활동 신고</DialogTitle>
            <DialogDescription>{about ? about.what : '내가 하지 않은 활동을 관리자에게 알려요.'}</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            {choices ? (
              <FieldSet disabled={already}>
                <FieldLegend variant="label">어떤 활동인가요?</FieldLegend>
                <RadioGroup value={picked ?? ''} onValueChange={setPicked} className="max-h-60 overflow-y-auto">
                  {listed.map((entry) => (
                    <Choice key={entry.id} value={entry.id} label={activityTitle(entry)} description={[whatExactly(entry), formatWhen(entry.at)].filter(Boolean).join(' · ')} />
                  ))}
                  {devices.map((login) => (
                    <Choice key={login.loginId} value={login.loginId} label={`${deviceName(login.device)}에서 로그인`} description={`${loginPlace(login)} · ${formatWhen(login.lastAt)}`} />
                  ))}
                  <Choice value={OTHER} label="다른 활동" />
                </RadioGroup>
              </FieldSet>
            ) : null}
            <Field>
              <FieldLabel htmlFor="report-summary">자세한 내용 (선택)</FieldLabel>
              <Textarea id="report-summary" rows={3} maxLength={500} readOnly={already} value={summary} onChange={(event) => setSummary(event.target.value)} />
            </Field>
          </FieldGroup>
          <p className="text-[13px] text-pretty break-keep text-ink-2">
            {subject?.stepless ? '모르는 일이라고 답한 것으로 기록돼요.' : '본인이 아니라고 답한 것으로 기록돼요. 신고만으로는 계정이 보호되지 않으니 다음 단계도 이어서 해 주세요.'}
          </p>
          {already ? (
            <Alert role="status">
              <AlertDescription>전에 보낸 신고를 관리자가 확인하고 있어서 새로 보내지 않았어요.</AlertDescription>
            </Alert>
          ) : failure ? (
            <Alert variant="destructive">
              <AlertDescription>{failure}</AlertDescription>
            </Alert>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" className={ROW_BUTTON} disabled={busy} onClick={onClose}>
              취소
            </Button>
            <Button ref={button} type="submit" className={ROW_BUTTON} disabled={busy || (choices > 0 && !picked)}>
              {busy ? <Spinner data-icon="inline-start" /> : null}
              {already ? '다음 단계 보기' : subject?.stepless ? '신고' : '신고하고 다음 단계로'}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function Choice({ value, label, description }: { value: string; label: string; description?: string }) {
  return (
    <Field orientation="horizontal">
      <RadioGroupItem id={`report-${value}`} value={value} />
      <FieldContent>
        <FieldLabel htmlFor={`report-${value}`}>{label}</FieldLabel>
        {description ? <FieldDescription>{description}</FieldDescription> : null}
      </FieldContent>
    </Field>
  )
}
