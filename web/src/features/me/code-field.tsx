import { Button } from '@/components/ui/button'
import { Field, FieldDescription, FieldError, FieldLabel } from '@/components/ui/field'
import { InputOTP, InputOTPGroup, InputOTPSlot } from '@/components/ui/input-otp'
import { waitText } from './account-text'

/** The six digits that were sent, and the way to have them sent again once that is allowed. */
export function CodeField({
  id,
  value,
  onChange,
  error,
  disabled = false,
  wait,
  sending,
  onResend,
}: {
  id: string
  value: string
  onChange: (value: string) => void
  error: string | null
  disabled?: boolean
  /** Seconds until another code may be asked for. */
  wait: number
  sending: boolean
  onResend: () => void
}) {
  return (
    <Field data-invalid={error ? true : undefined}>
      <FieldLabel htmlFor={id}>인증 코드</FieldLabel>
      <InputOTP id={id} maxLength={6} value={value} onChange={onChange} disabled={disabled} autoFocus autoComplete="one-time-code" inputMode="numeric" pattern="^[0-9]*$" data-1p-ignore aria-invalid={error ? true : undefined}>
        <InputOTPGroup>
          {Array.from({ length: 6 }, (_, index) => (
            <InputOTPSlot key={index} index={index} />
          ))}
        </InputOTPGroup>
      </InputOTP>
      {error ? <FieldError>{error}</FieldError> : null}
      <FieldDescription>
        {wait > 0 ? (
          <span className="tabular-nums">{waitText(wait)} 뒤에 코드를 다시 받을 수 있어요.</span>
        ) : (
          <Button type="button" variant="link" className="h-auto min-h-6 px-0 text-[13px] underline! underline-offset-4 max-md:min-h-10" disabled={sending} onClick={onResend}>
            코드 다시 받기
          </Button>
        )}
      </FieldDescription>
    </Field>
  )
}
