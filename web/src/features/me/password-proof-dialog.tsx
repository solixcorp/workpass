import { useQueryClient } from '@tanstack/react-query'
import { useState, type FormEvent } from 'react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldError, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { enrollmentKey } from '@/lib/mfa'
import { opaqueConfirmPassword } from '@/lib/opaque'
import { passwordWaitText } from '@/lib/password-wait'

/** The password alone, for an account with no second factor to ask for. */
export function PasswordProofDialog({ onClose }: { onClose: () => void }) {
  const queryClient = useQueryClient()
  const [password, setPassword] = useState('')
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  async function submit(event: FormEvent) {
    event.preventDefault()
    setError(null)
    setPending(true)
    const result = await opaqueConfirmPassword(password).catch(() => 'unavailable' as const)
    setPassword('')
    if (result === 'ok') {
      await queryClient.invalidateQueries({ queryKey: enrollmentKey })
      setPending(false)
      return
    }
    setPending(false)
    setError(
      result === 'invalid'
        ? '비밀번호가 올바르지 않아요.'
        : result === 'rate_limited'
          ? passwordWaitText()
          : result === 'no_password'
            ? '이 계정에는 비밀번호가 없어요. 패스키로 다시 로그인한 뒤 10분 안에 바꿔 주세요.'
            : '확인하지 못했어요. 잠시 후 다시 시도하세요.',
    )
  }

  return (
    <Dialog open onOpenChange={(next) => !next && !pending && onClose()}>
      <DialogContent className="sm:max-w-sm">
        <form onSubmit={submit} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>본인 확인</DialogTitle>
            <DialogDescription>계정 정보를 바꾸기 전에 비밀번호를 다시 입력하세요.</DialogDescription>
          </DialogHeader>
          <Field data-invalid={error ? true : undefined}>
            <FieldLabel htmlFor="identity-password">계정 비밀번호</FieldLabel>
            <Input id="identity-password" type="password" autoComplete="current-password" autoFocus aria-invalid={error ? true : undefined} value={password} onChange={(event) => setPassword(event.target.value)} />
            {error ? <FieldError>{error}</FieldError> : null}
          </Field>
          <DialogFooter>
            <Button type="button" variant="outline" disabled={pending} onClick={onClose}>
              취소
            </Button>
            <Button type="submit" disabled={pending || !password}>
              {pending ? <Spinner data-icon="inline-start" /> : null}
              확인
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
