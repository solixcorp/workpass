import { useMutation, useQueryClient } from '@tanstack/react-query'
import { KeyRoundIcon, LogOutIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { LinkRow, ROW_BUTTON, Rows } from '@/features/security/row'
import { deviceName } from '@/features/security/sessions'
import { ApiError, apiFetch } from '@/lib/api'
import { formatWhen } from '@/lib/format'
import { myActivityQuery } from '@/lib/me'
import { loginPlace, type Login } from './activity'

const OTHER = 'other'

/** What is reported, when they came from it: in words, and the sign-in or other activity it was. */
export type ReportSubject = { what: string; loginId?: string; eventId?: string }

/** Tells the administrators. `about` is what was opened; without it, they say which sign-in it was, or something else. */
export function ReportDialog({ open, logins = [], about, onClose }: { open: boolean; logins?: readonly Login[]; about?: ReportSubject; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [summary, setSummary] = useState('')
  const [failure, setFailure] = useState<string | null>(null)
  const [picked, setPicked] = useState<string | null>(null)
  const [sent, setSent] = useState(false)
  const [wasOpen, setWasOpen] = useState(open)
  // Opened again, it starts empty. Not cleared on closing: the dialog is still seen while it fades out.
  if (open !== wasOpen) {
    setWasOpen(open)
    if (open) {
      setSummary('')
      setFailure(null)
      setPicked(null)
      setSent(false)
    }
  }
  // Their own browser is not a stranger's, and one already reported is with the administrator.
  const choices = about ? [] : logins.filter((login) => !login.current && !login.reported)
  const loginId = about ? about.loginId : picked === OTHER ? undefined : (picked ?? undefined)

  const send = useMutation({
    mutationFn: () => apiFetch('/api/me/suspicious-reports', { method: 'POST', body: JSON.stringify({ loginId, eventId: about?.eventId, summary: [about && !about.loginId ? about.what : '', summary.trim()].filter(Boolean).join(' · ') }) }),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: myActivityQuery.queryKey })
      setSent(true)
    },
    onError: (error) => setFailure(error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : '신고하지 못했어요.'),
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    send.mutate()
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && !send.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        {sent ? <NextSteps onClose={onClose} /> : (
          <form onSubmit={submit} className="flex flex-col gap-4">
            <DialogHeader>
              <DialogTitle>모르는 활동 신고</DialogTitle>
              <DialogDescription>{about ? about.what : '내가 하지 않은 로그인이나 변경을 관리자에게 알려요.'}</DialogDescription>
            </DialogHeader>
            <FieldGroup>
              {choices.length ? (
                <FieldSet>
                  <FieldLegend variant="label">어떤 활동인가요?</FieldLegend>
                  <RadioGroup value={picked ?? ''} onValueChange={setPicked} className="max-h-60 overflow-y-auto">
                    {choices.map((login) => (
                      <Choice key={login.loginId} value={login.loginId} label={`${deviceName(login.device)}에서 로그인`} description={`${loginPlace(login)} · ${formatWhen(login.lastAt)}`} />
                    ))}
                    <Choice value={OTHER} label="다른 활동" />
                  </RadioGroup>
                </FieldSet>
              ) : null}
              <Field>
                <FieldLabel htmlFor="report-summary">자세한 내용 (선택)</FieldLabel>
                <Textarea id="report-summary" rows={3} maxLength={500} value={summary} onChange={(event) => setSummary(event.target.value)} />
              </Field>
            </FieldGroup>
            <p className="text-[13px] text-ink-2">신고해도 계정이 잠기지는 않아요. 급하면 비밀번호를 바꾸고 다른 기기에서 로그아웃하세요.</p>
            {failure ? (
              <Alert variant="destructive">
                <AlertDescription>{failure}</AlertDescription>
              </Alert>
            ) : null}
            <DialogFooter>
              <Button type="button" variant="outline" className={ROW_BUTTON} disabled={send.isPending} onClick={onClose}>
                취소
              </Button>
              <Button type="submit" className={ROW_BUTTON} disabled={send.isPending || (choices.length > 0 && !picked)}>
                {send.isPending ? <Spinner data-icon="inline-start" /> : null}
                신고
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

/** A report does not protect the account by itself: what they can do now. */
function NextSteps({ onClose }: { onClose: () => void }) {
  return (
    <div className="flex flex-col gap-4">
      <DialogHeader>
        <DialogTitle>관리자에게 알렸어요</DialogTitle>
        <DialogDescription>계정을 지키려면 이어서 해 주세요.</DialogDescription>
      </DialogHeader>
      {/* Following one of them closes the dialog, also when it is the page already behind it. */}
      <Rows onClick={onClose}>
        <LinkRow icon={KeyRoundIcon} title="비밀번호 바꾸기" search={{ view: 'password' }} />
        <LinkRow icon={LogOutIcon} title="다른 기기 로그아웃" search={{ view: 'devices' }} />
      </Rows>
      <DialogFooter>
        <Button type="button" variant="outline" className={ROW_BUTTON} autoFocus onClick={onClose}>
          닫기
        </Button>
      </DialogFooter>
    </div>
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
