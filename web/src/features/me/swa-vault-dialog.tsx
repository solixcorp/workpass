import { useEffect, useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Spinner } from '@/components/ui/spinner'
import { apiFetch } from '@/lib/api'

type VaultView = {
  configured: boolean
  username: string
  hasPassword: boolean
  usernameSelector: string
  passwordSelector: string
  submitSelector: string
  allowUserOverride: boolean
  updatedAt: string | null
}

async function downloadExtensionFile(file: 'manifest.json' | 'content-script.js') {
  const response = await fetch(`/api/swa/extension/${file}`, { credentials: 'same-origin' })
  if (!response.ok) throw new Error('download failed')
  const blob = await response.blob()
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = file
  link.click()
  URL.revokeObjectURL(url)
}

export function SwaVaultDialog({ open, onOpenChange, appId, appName }: {
  open: boolean
  onOpenChange: (open: boolean) => void
  appId: string
  appName: string
}) {
  const [view, setView] = useState<VaultView | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [usernameSelector, setUsernameSelector] = useState('input[type="email"], input[name="username"], input[type="text"]')
  const [passwordSelector, setPasswordSelector] = useState('input[type="password"]')
  const [submitSelector, setSubmitSelector] = useState('button[type="submit"], input[type="submit"]')
  const [pending, setPending] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)

  useEffect(() => {
    if (!open) return
    let alive = true
    apiFetch<VaultView>(`/api/swa/vault/${encodeURIComponent(appId)}`)
      .then((result) => {
        if (!alive) return
        setFailure(null)
        setView(result)
        setUsername(result.username)
        setPassword('')
        setUsernameSelector(result.usernameSelector)
        setPasswordSelector(result.passwordSelector)
        setSubmitSelector(result.submitSelector)
      })
      .catch(() => alive && setFailure('저장한 로그인 정보를 불러오지 못했어요.'))
    return () => { alive = false }
  }, [open, appId])

  async function save(event: FormEvent) {
    event.preventDefault()
    setPending(true)
    setFailure(null)
    try {
      await apiFetch(`/api/swa/vault/${encodeURIComponent(appId)}`, {
        method: 'PUT',
        body: JSON.stringify({ username, ...(password ? { password } : {}), usernameSelector, passwordSelector, submitSelector }),
      })
      setPassword('')
      setView((current) => current ? { ...current, configured: true, username, hasPassword: true } : current)
      toast.success('로그인 정보를 저장했어요.')
    } catch {
      setFailure('로그인 정보를 저장하지 못했어요. 입력한 내용을 확인하고 다시 시도해요.')
    } finally { setPending(false) }
  }

  async function remove() {
    setPending(true)
    setFailure(null)
    try {
      await apiFetch(`/api/swa/vault/${encodeURIComponent(appId)}`, { method: 'DELETE' })
      setView((current) => current ? { ...current, configured: false, username: '', hasPassword: false } : current)
      setUsername('')
      setPassword('')
      toast.success('저장한 로그인 정보를 삭제했어요.')
    } catch { setFailure('로그인 정보를 삭제하지 못했어요.') }
    finally { setPending(false) }
  }

  return (
    <Dialog open={open} onOpenChange={(value) => { if (!pending) onOpenChange(value) }}>
      <DialogContent className="sm:max-w-lg">
        <form onSubmit={save} className="flex flex-col gap-4" noValidate>
          <DialogHeader>
            <DialogTitle>{appName} 로그인 정보</DialogTitle>
            <DialogDescription>이 앱에서 사용할 개인 로그인 정보를 WorkPass에 암호화해 저장해요.</DialogDescription>
          </DialogHeader>
          {pending && !view ? <Spinner className="mx-auto" /> : (
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="swa-vault-username">사용자 이름</FieldLabel>
                <Input id="swa-vault-username" autoComplete="username" value={username} onChange={(event) => setUsername(event.target.value)} />
              </Field>
              <Field>
                <FieldLabel htmlFor="swa-vault-password">비밀번호</FieldLabel>
                <Input id="swa-vault-password" type="password" autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} placeholder={view?.hasPassword ? '저장된 비밀번호를 유지하려면 비워 두세요' : ''} />
                <FieldDescription>비밀번호는 다시 화면에 표시하지 않아요. 바꿀 때만 입력해요.</FieldDescription>
              </Field>
              <Field>
                <FieldLabel htmlFor="swa-vault-user-selector">사용자 이름 입력란 선택자</FieldLabel>
                <Input id="swa-vault-user-selector" value={usernameSelector} onChange={(event) => setUsernameSelector(event.target.value)} />
              </Field>
              <Field>
                <FieldLabel htmlFor="swa-vault-pass-selector">비밀번호 입력란 선택자</FieldLabel>
                <Input id="swa-vault-pass-selector" value={passwordSelector} onChange={(event) => setPasswordSelector(event.target.value)} />
              </Field>
              <Field>
                <FieldLabel htmlFor="swa-vault-submit-selector">로그인 버튼 선택자</FieldLabel>
                <Input id="swa-vault-submit-selector" value={submitSelector} onChange={(event) => setSubmitSelector(event.target.value)} />
              </Field>
            </FieldGroup>
          )}
          {failure ? <Alert variant="destructive"><AlertDescription>{failure}</AlertDescription></Alert> : null}
          <div className="flex flex-wrap gap-2">
            <Button type="button" variant="outline" disabled={pending} onClick={() => void downloadExtensionFile('manifest.json').catch(() => toast.error('manifest.json 파일을 받지 못했어요.'))}>manifest.json 받기</Button>
            <Button type="button" variant="outline" disabled={pending} onClick={() => void downloadExtensionFile('content-script.js').catch(() => toast.error('content-script.js 파일을 받지 못했어요.'))}>content-script.js 받기</Button>
          </div>
          <DialogFooter>
            {view?.configured ? <Button type="button" variant="destructive-ghost" disabled={pending} onClick={() => void remove()}>삭제</Button> : null}
            <Button type="button" variant="outline" disabled={pending} onClick={() => onOpenChange(false)}>닫기</Button>
            <Button type="submit" disabled={pending || !username.trim() || (!password && !view?.hasPassword)}>
              {pending ? <Spinner data-icon="inline-start" /> : null}
              저장
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}
