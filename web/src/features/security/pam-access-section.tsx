import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { DownloadIcon, ServerIcon } from 'lucide-react'
import { useEffect, useState, type FormEvent } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { CopyField } from '@/features/admin/integration/parts'
import { useWithPush } from '@/features/auth/use-with-push'
import { TwoFactorForm } from '@/features/auth/two-factor-form'
import type { PamTarget } from '@/features/integrations/pam-tab'
import { apiFetch } from '@/lib/api'
import { enrollmentQuery } from '@/lib/mfa'
import { fileBase, issueError, issueRequest, needsSecondFactor, sshCommand, ttlMinutes, type KeyMode } from '@/lib/pam-access'
import { clockText } from '@/lib/push-challenge'
import type { StepUpUi } from '@/lib/step-up'
import { jwkToOpenSshEcdsaPublicKey } from '../../../../src/pam/openssh-cert'

type Credential =
  | { protocol: 'ssh'; content: string; expiresAt: number; privateKeyPem?: string; serial: number }
  | { protocol: 'rdp'; content: string; expiresAt: number }

/** Servers this person may open for a short time. Someone without any sees nothing of it. */
export function PamAccessSection() {
  const { data, error } = useQuery({ queryKey: ['pam', 'targets'], queryFn: () => apiFetch<{ targets: PamTarget[] }>('/api/pam/targets') })
  const [selected, setSelected] = useState<PamTarget | null>(null)
  if (!error && !data?.targets.length) return null

  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-col gap-1">
        <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">서버 접속 (SSH, RDP)</h2>
        <p className="text-[13px] text-ink-2">필요할 때마다 잠깐만 쓸 수 있는 접속 권한을 받아요.</p>
      </div>
      {error ? (
        <Alert variant="destructive">
          <AlertDescription>접속할 수 있는 서버를 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : (
        <ItemGroup className="gap-2">
          {data?.targets.map((target) => (
            <Item key={target.id} variant="outline">
              <ItemMedia variant="icon">
                <ServerIcon />
              </ItemMedia>
              <ItemContent>
                <ItemTitle>
                  {target.name}
                  <Badge variant="outline">{target.protocol.toUpperCase()}</Badge>
                </ItemTitle>
                <ItemDescription className="wrap-anywhere">
                  {target.hostname}:{target.port}
                  {target.requireMfa ? ' · 2차 인증 필요' : ''}
                </ItemDescription>
              </ItemContent>
              <ItemActions>
                <Button size="sm" variant="outline" aria-label={`${target.name} 접속 권한 받기`} onClick={() => setSelected(target)}>
                  접속 권한 받기
                </Button>
              </ItemActions>
            </Item>
          ))}
        </ItemGroup>
      )}
      {selected ? <AccessDialog target={selected} onClose={() => setSelected(null)} /> : null}
    </section>
  )
}

async function generateSshKey() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const [jwk, privateKey] = await Promise.all([crypto.subtle.exportKey('jwk', pair.publicKey), crypto.subtle.exportKey('pkcs8', pair.privateKey)])
  const base64 = btoa(String.fromCharCode(...new Uint8Array(privateKey)))
  const pem = `-----BEGIN PRIVATE KEY-----\n${base64.match(/.{1,64}/g)?.join('\n')}\n-----END PRIVATE KEY-----\n`
  return { publicKey: jwkToOpenSshEcdsaPublicKey(jwk), pem }
}

function download(content: string, name: string) {
  const url = URL.createObjectURL(new Blob([content], { type: 'application/octet-stream' }))
  const link = document.createElement('a')
  link.href = url
  link.download = name
  document.body.append(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

function AccessDialog({ target, onClose }: { target: PamTarget; onClose: () => void }) {
  const queryClient = useQueryClient()
  const ssh = target.protocol === 'ssh'
  const longest = Math.floor(target.maxTtlSeconds / 60)
  const [principal, setPrincipal] = useState(target.allowedPrincipals[0] ?? '')
  const [keyMode, setKeyMode] = useState<KeyMode>('generate')
  const [publicKey, setPublicKey] = useState('')
  const [minutes, setMinutes] = useState(String(longest))
  const ttl = ttlMinutes(minutes, longest)

  const issue = useMutation({
    mutationFn: async (): Promise<Credential> => {
      const generated = ssh && keyMode === 'generate' ? await generateSshKey() : null
      const { path, body } = issueRequest(target, principal, generated?.publicKey ?? publicKey, ttl ?? longest)
      const init = { method: 'POST', body: JSON.stringify(body) }
      if (!ssh) {
        const ticket = await apiFetch<{ rdpFileContent: string; expiresAt: string }>(path, init)
        return { protocol: 'rdp', content: ticket.rdpFileContent, expiresAt: Date.parse(ticket.expiresAt) }
      }
      const signed = await apiFetch<{ certificate: string; serial: number; validBefore: number }>(path, init)
      return { protocol: 'ssh', content: signed.certificate, serial: signed.serial, expiresAt: signed.validBefore * 1000, privateKeyPem: generated?.pem }
    },
    // It holds a private key: gone as soon as the dialog is.
    gcTime: 0,
  })
  const ready = Boolean(principal) && (!ssh || (ttl !== null && (keyMode === 'generate' || Boolean(publicKey.trim()))))

  function submit(event: FormEvent) {
    event.preventDefault()
    if (ready && !issue.isPending) issue.mutate()
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !issue.isPending && onClose()}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{target.name} 접속 권한</DialogTitle>
          <DialogDescription>
            {ssh ? '정한 시간 동안만 쓸 수 있는 SSH 인증서를 받아요.' : '2분 안에 한 번만 쓸 수 있는 RDP 파일을 받아요.'}
          </DialogDescription>
        </DialogHeader>
        {issue.data ? (
          <Issued target={target} principal={principal} credential={issue.data} onAgain={() => issue.reset()} onClose={onClose} />
        ) : needsSecondFactor(issue.error) ? (
          <SecondFactor
            onVerified={() => {
              // The session owes nothing any more, so the banner above the page has to know.
              void queryClient.invalidateQueries({ queryKey: ['step-up'] })
              issue.mutate()
            }}
            onCancel={() => issue.reset()}
          />
        ) : (
          <form className="flex min-w-0 flex-col gap-4" onSubmit={submit} noValidate>
            <FieldGroup>
              <Field>
                <FieldLabel htmlFor="pam-access-principal">접속 계정</FieldLabel>
                <Select value={principal} onValueChange={(value) => setPrincipal(value ?? '')} disabled={issue.isPending}>
                  <SelectTrigger id="pam-access-principal">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {target.allowedPrincipals.map((value) => (
                        <SelectItem key={value} value={value}>
                          {value}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <FieldDescription>서버에 로그인할 때 쓰는 계정 이름이에요.</FieldDescription>
              </Field>
              {ssh ? (
                <>
                  <Field>
                    <FieldLabel htmlFor="pam-access-key-mode">SSH 키</FieldLabel>
                    <Select value={keyMode} onValueChange={(value) => setKeyMode(value as KeyMode)} disabled={issue.isPending}>
                      <SelectTrigger id="pam-access-key-mode">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          <SelectItem value="generate">새 키 만들기</SelectItem>
                          <SelectItem value="own">내 공개 키 쓰기</SelectItem>
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                    {keyMode === 'generate' ? <FieldDescription>개인 키는 이 브라우저에서 만들고 서버로 보내지 않아요.</FieldDescription> : null}
                  </Field>
                  {keyMode === 'own' ? (
                    <Field>
                      <FieldLabel htmlFor="pam-access-public-key">SSH 공개 키</FieldLabel>
                      <Textarea
                        id="pam-access-public-key"
                        rows={3}
                        maxLength={4096}
                        placeholder="ecdsa-sha2-nistp256 …"
                        spellCheck={false}
                        className="font-mono text-[13px]"
                        value={publicKey}
                        onChange={(event) => setPublicKey(event.target.value)}
                      />
                      <FieldDescription>ssh-keygen -t ecdsa -b 256으로 만든 .pub 파일의 내용이에요.</FieldDescription>
                    </Field>
                  ) : null}
                  <Field data-invalid={ttl === null ? true : undefined}>
                    <FieldLabel htmlFor="pam-access-ttl">쓸 시간(분)</FieldLabel>
                    <Input id="pam-access-ttl" type="number" inputMode="numeric" min={1} max={longest} value={minutes} disabled={issue.isPending} onChange={(event) => setMinutes(event.target.value)} />
                    {ttl === null ? <FieldError>1분에서 {longest}분 사이로 정하세요.</FieldError> : <FieldDescription>이 서버는 {longest}분까지 쓸 수 있어요.</FieldDescription>}
                  </Field>
                </>
              ) : null}
            </FieldGroup>
            {issue.isError ? (
              <Alert variant="destructive">
                <AlertDescription>{issueError(issue.error)}</AlertDescription>
              </Alert>
            ) : null}
            <DialogFooter>
              <Button type="button" variant="outline" disabled={issue.isPending} onClick={onClose}>
                취소
              </Button>
              <Button type="submit" disabled={issue.isPending || !ready}>
                {issue.isPending ? <Spinner data-icon="inline-start" /> : null}
                {ssh ? '인증서 받기' : 'RDP 파일 받기'}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}

/** The server wants this session to have shown a second factor. Once it has, the request goes out again by itself. */
function SecondFactor({ onVerified, onCancel }: { onVerified: () => void; onCancel: () => void }) {
  const { data, error } = useQuery(enrollmentQuery)
  if (error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>쓸 수 있는 인증 방법을 불러오지 못했어요. 창을 닫고 다시 시도하세요.</AlertDescription>
      </Alert>
    )
  }
  if (!data) return <Spinner className="mx-auto" />
  return <SecondFactorChoice sent={{ ...data.verification.ui, alternatives: [{ label: '취소', action: 'cancel' }] }} onVerified={onVerified} onCancel={onCancel} />
}

function SecondFactorChoice({ sent, onVerified, onCancel }: { sent: StepUpUi; onVerified: () => void; onCancel: () => void }) {
  const ui = useWithPush(sent)
  const possible = ui.methods.length > 0
  return (
    <div className="flex flex-col gap-4">
      <p className="text-sm text-ink-2 break-keep">
        {possible ? '이 서버는 2차 인증이 필요해요. 확인하면 바로 이어서 받아요.' : '이 서버는 2차 인증이 필요해요. 이 페이지의 2차 인증에서 방법을 먼저 등록하세요.'}
      </p>
      {possible ? (
        <TwoFactorForm ui={ui} onVerified={onVerified} onCancel={onCancel} />
      ) : (
        <DialogFooter>
          <Button variant="outline" onClick={onCancel}>
            돌아가기
          </Button>
        </DialogFooter>
      )}
    </div>
  )
}

function Issued({
  target,
  principal,
  credential,
  onAgain,
  onClose,
}: {
  target: PamTarget
  principal: string
  credential: Credential
  onAgain: () => void
  onClose: () => void
}) {
  const left = useSecondsLeft(credential.expiresAt)
  const base = fileBase(target.slug, credential.protocol === 'ssh' ? credential.serial : null)

  if (left === 0) {
    return (
      <>
        <Alert variant="warning">
          <AlertDescription>{credential.protocol === 'ssh' ? '인증서의 사용 시간이 끝났어요.' : 'RDP 파일의 사용 시간이 끝났어요.'}</AlertDescription>
        </Alert>
        <DialogFooter>
          <Button variant="outline" onClick={onClose}>
            닫기
          </Button>
          <Button onClick={onAgain}>새로 받기</Button>
        </DialogFooter>
      </>
    )
  }

  return (
    <>
      <div className="flex min-w-0 flex-col gap-4">
        <p className="text-sm text-ink-2">
          <span className="font-medium text-ink tabular-nums">{clockText(left)}</span> 동안 쓸 수 있어요. 창을 닫으면 다시 볼 수 없어요.
        </p>
        {credential.protocol === 'ssh' ? (
          <>
            <Field>
              <FieldLabel>인증서</FieldLabel>
              <CopyField label="SSH 인증서" value={credential.content} />
            </Field>
            <Field>
              <FieldLabel>접속 명령</FieldLabel>
              <CopyField label="접속 명령" value={sshCommand(target, principal, base, credential.privateKeyPem !== undefined)} />
              <FieldDescription className="break-keep">
                {credential.privateKeyPem
                  ? `두 파일을 받은 폴더에서 chmod 600 ${base}.pem을 한 번 실행한 뒤 쓰세요.`
                  : '내_개인_키를 공개 키와 짝인 개인 키의 경로로 바꾸세요.'}
              </FieldDescription>
            </Field>
          </>
        ) : (
          <p className="text-sm text-ink-2">받은 파일을 원격 데스크톱 앱으로 바로 여세요. 한 번 접속하면 다시 쓸 수 없어요.</p>
        )}
      </div>
      <DialogFooter>
        <Button variant="outline" onClick={onClose}>
          닫기
        </Button>
        {credential.protocol === 'ssh' && credential.privateKeyPem ? (
          <Button variant="outline" onClick={() => download(credential.privateKeyPem!, `${base}.pem`)}>
            <DownloadIcon data-icon="inline-start" />
            개인 키
          </Button>
        ) : null}
        <Button onClick={() => (credential.protocol === 'ssh' ? download(`${credential.content}\n`, `${base}-cert.pub`) : download(credential.content, `${base}.rdp`))}>
          <DownloadIcon data-icon="inline-start" />
          {credential.protocol === 'ssh' ? '인증서' : 'RDP 파일'}
        </Button>
      </DialogFooter>
    </>
  )
}

function useSecondsLeft(until: number): number {
  const [left, setLeft] = useState(() => Math.max(0, Math.ceil((until - Date.now()) / 1000)))
  useEffect(() => {
    const timer = setInterval(() => setLeft(Math.max(0, Math.ceil((until - Date.now()) / 1000))), 1000)
    return () => clearInterval(timer)
  }, [until])
  return left
}
