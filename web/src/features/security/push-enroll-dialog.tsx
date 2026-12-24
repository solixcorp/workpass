import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { ApiError } from '@/lib/api'
import { browserLabel } from '@/lib/push-challenge'
import { enrollThisBrowser } from '@/lib/push-device'

function enrollError(cause: unknown): string {
  if (cause instanceof ApiError && cause.status === 409) return '승인 기기는 10대까지 등록할 수 있어요. 쓰지 않는 기기를 먼저 해제하세요.'
  if (cause instanceof ApiError && cause.status === 403) return '본인 확인이 끝나지 않았거나 시간이 지났어요. 창을 닫고 다시 시도하세요.'
  if (cause instanceof ApiError) return '이 브라우저를 등록하지 못했어요. 잠시 후 다시 시도하세요.'
  return '이 브라우저에 승인 키를 저장하지 못했어요. 시크릿 창이라면 일반 창에서 등록하세요.'
}

export function EnrollDialog({ onClose }: { onClose: () => void }) {
  const queryClient = useQueryClient()
  const [label, setLabel] = useState(() => browserLabel(navigator.userAgent))
  const enroll = useMutation({
    mutationFn: () => enrollThisBrowser(label.trim()),
    onSuccess: async () => {
      toast.success('이 브라우저를 승인 기기로 등록했어요.')
      await queryClient.invalidateQueries({ queryKey: ['push'] })
      onClose()
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (label.trim() && !enroll.isPending) enroll.mutate()
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !enroll.isPending && onClose()}>
      <DialogContent className="sm:max-w-sm">
        <form onSubmit={submit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>승인 기기 등록</DialogTitle>
            <DialogDescription>본인만 쓰는 브라우저에서만 등록하세요. 승인하려면 이 브라우저에 로그인되어 있어야 해요.</DialogDescription>
          </DialogHeader>
          <FieldGroup>
            <Field data-invalid={enroll.isError ? true : undefined}>
              <FieldLabel htmlFor="push-device-label">기기 이름</FieldLabel>
              <Input id="push-device-label" autoFocus maxLength={64} value={label} onChange={(event) => setLabel(event.target.value)} onFocus={(event) => event.target.select()} />
              <FieldDescription>예: 내 휴대폰, 회사 노트북</FieldDescription>
              {enroll.isError ? <FieldError>{enrollError(enroll.error)}</FieldError> : null}
            </Field>
          </FieldGroup>
          <DialogFooter>
            <Button type="button" variant="outline" disabled={enroll.isPending} onClick={onClose}>
              취소
            </Button>
            <Button type="submit" disabled={enroll.isPending || !label.trim()}>
              {enroll.isPending ? <Spinner data-icon="inline-start" /> : null}
              등록
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
