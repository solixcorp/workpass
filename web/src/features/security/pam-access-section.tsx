import { useMutation, useQuery } from '@tanstack/react-query'
import { DownloadIcon, TerminalIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Empty, EmptyTitle } from '@/components/ui/empty'
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemMedia, ItemTitle } from '@/components/ui/item'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { Textarea } from '@/components/ui/textarea'
import { CopyField } from '@/features/admin/integration/parts'
import type { PamTarget } from '@/features/integrations/pam-tab'
import { ApiError, apiFetch } from '@/lib/api'
import { formatDateTime } from '@/lib/format'
import { jwkToOpenSshEcdsaPublicKey } from '../../../../src/pam/openssh-cert'

type Credential = {
  protocol: 'ssh'; content: string; expiresAt: string; privateKeyPem?: string; serial: number
} | { protocol: 'rdp'; content: string; expiresAt: string }

export function PamAccessSection() {
  const targets = useQuery({ queryKey: ['pam', 'targets'], queryFn: () => apiFetch<{ targets: PamTarget[] }>('/api/pam/targets') })
  const [selected, setSelected] = useState<PamTarget | null>(null)

  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">서버 단기 접속 (SSH · RDP)</h2>
      {targets.isPending ? <Skeleton className="h-16 rounded-lg" /> : targets.isError ? (
        <Alert variant="destructive"><AlertDescription>접속할 수 있는 서버를 불러오지 못했어요.</AlertDescription></Alert>
      ) : targets.data.targets.length === 0 ? (
        <Empty><EmptyTitle>접속할 수 있는 서버가 없어요.</EmptyTitle></Empty>
      ) : (
        <ItemGroup className="gap-2">
          {targets.data.targets.map((target) => (
            <Item key={target.id} variant="outline">
              <ItemMedia variant="icon"><TerminalIcon /></ItemMedia>
              <ItemContent>
                <ItemTitle>{target.name} <Badge variant="secondary">{target.protocol.toUpperCase()}</Badge></ItemTitle>
                <ItemDescription>{target.hostname}:{target.port}{target.requireMfa ? ' · 추가 인증 필요' : ''}</ItemDescription>
              </ItemContent>
              <ItemActions><Button size="sm" variant="outline" disabled={!target.allowedPrincipals.length} onClick={() => setSelected(target)}>{target.protocol === 'ssh' ? '인증서 발급' : '티켓 발급'}</Button></ItemActions>
            </Item>
          ))}
        </ItemGroup>
      )}
      {selected && <AccessDialog target={selected} onClose={() => setSelected(null)} />}
    </section>
  )
}

function issueError(error: unknown) {
  if (error instanceof ApiError) {
    if (error.status === 401) return '다시 로그인한 뒤 시도해 주세요.'
    if (error.status === 403 && error.message === 'Additional verification is required') return '이 세션에서 추가 인증을 완료한 뒤 다시 시도해 주세요.'
    if (error.status === 403) return '서버나 접속 계정에 대한 권한을 확인해 주세요.'
    if (error.status === 400) return '입력한 공개키와 발급 조건을 확인해 주세요.'
  }
  return '임시 접속 권한을 발급하지 못했어요.'
}

async function generateSshKey() {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
  const [jwk, privateKey] = await Promise.all([
    crypto.subtle.exportKey('jwk', pair.publicKey), crypto.subtle.exportKey('pkcs8', pair.privateKey),
  ])
  const base64 = btoa(String.fromCharCode(...new Uint8Array(privateKey)))
  const pem = `-----BEGIN PRIVATE KEY-----\n${base64.match(/.{1,64}/g)?.join('\n')}\n-----END PRIVATE KEY-----\n`
  return { publicKey: jwkToOpenSshEcdsaPublicKey(jwk), pem }
}

function AccessDialog({ target, onClose }: { target: PamTarget; onClose: () => void }) {
  const [principal, setPrincipal] = useState(target.allowedPrincipals[0] ?? '')
  const [keyMode, setKeyMode] = useState('generate')
  const issue = useMutation({
    mutationFn: async (form: FormData): Promise<Credential> => {
      if (target.protocol === 'ssh') {
        const generated = keyMode === 'generate' ? await generateSshKey() : null
        const response = await apiFetch<{ certificate: string; serial: number; validBefore: number }>('/api/pam/ssh/certificates', {
          method: 'POST',
          body: JSON.stringify({ targetSlug: target.slug, publicKey: generated?.publicKey ?? form.get('publicKey'), principals: [principal], ttlSeconds: Number(form.get('ttl')) }),
        })
        return {
          protocol: 'ssh', content: response.certificate, serial: response.serial,
          expiresAt: new Date(response.validBefore * 1000).toISOString(), privateKeyPem: generated?.pem,
        }
      }
      const response = await apiFetch<{ rdpFileContent: string; expiresAt: string }>('/api/pam/rdp/tickets', {
        method: 'POST', body: JSON.stringify({ targetSlug: target.slug, principal }),
      })
      return { protocol: 'rdp', content: response.rdpFileContent, expiresAt: response.expiresAt }
    },
    gcTime: 0,
  })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!issue.isPending && principal) issue.mutate(new FormData(event.currentTarget))
  }

  function download(content: string, name: string) {
    const url = URL.createObjectURL(new Blob([content], { type: 'application/octet-stream' }))
    const link = document.createElement('a')
    link.href = url
    link.download = name
    document.body.append(link)
    link.click()
    link.remove()
    window.setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  const credential = issue.data
  const basename = credential?.protocol === 'ssh' ? `${target.slug}-${credential.serial}` : target.slug

  return (
    <Dialog open onOpenChange={(open) => !open && !issue.isPending && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{target.name} · {target.protocol === 'ssh' ? 'SSH 인증서 발급' : 'RDP 티켓 발급'}</DialogTitle>
          <DialogDescription>{target.protocol === 'ssh' ? 'SSH 공개키에 서명한 임시 인증서를 발급해요.' : '2분 안에 한 번 사용할 수 있는 RDP 파일을 발급해요.'}</DialogDescription>
        </DialogHeader>
        {credential ? (
          <>
            <div className="flex min-w-0 flex-col gap-3">
              <p className="text-sm text-ink-2">{formatDateTime(credential.expiresAt)}까지 사용할 수 있어요.</p>
              {credential.protocol === 'ssh' && (
                <>
                  <CopyField label="SSH 사용자 인증서" value={credential.content} />
                  <p className="text-sm text-ink-2">
                    SSH에 개인 키는 <code>-i</code>, 인증서는 <code>-o CertificateFile=파일명</code>으로 지정하세요.
                    {credential.privateKeyPem && <> 다운로드한 개인 키는 <code>chmod 600</code>으로 권한을 설정하세요.</>}
                  </p>
                </>
              )}
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={onClose}>닫기</Button>
              {credential.protocol === 'ssh' && credential.privateKeyPem && <Button variant="outline" onClick={() => download(credential.privateKeyPem!, `${basename}.pem`)}><DownloadIcon data-icon="inline-start" />개인 키 다운로드</Button>}
              <Button onClick={() => download(credential.protocol === 'ssh' ? `${credential.content}\n` : credential.content, `${basename}${credential.protocol === 'ssh' ? '-cert.pub' : '.rdp'}`)}>
                <DownloadIcon data-icon="inline-start" />{credential.protocol === 'ssh' ? '인증서 다운로드' : 'RDP 파일 다운로드'}
              </Button>
            </DialogFooter>
          </>
        ) : (
          <form className="flex min-w-0 flex-col gap-4" onSubmit={submit}>
            <FieldGroup className="gap-3">
              <Field>
                <FieldLabel htmlFor="pam-access-principal">접속 계정</FieldLabel>
                <Select value={principal} onValueChange={(value) => setPrincipal(value ?? '')} disabled={issue.isPending}>
                  <SelectTrigger id="pam-access-principal"><SelectValue /></SelectTrigger>
                  <SelectContent><SelectGroup>{target.allowedPrincipals.map((value) => <SelectItem key={value} value={value}>{value}</SelectItem>)}</SelectGroup></SelectContent>
                </Select>
              </Field>
              {target.protocol === 'ssh' && (
                <>
                  <Field>
                    <FieldLabel htmlFor="pam-access-key-mode">공개 키</FieldLabel>
                    <Select value={keyMode} onValueChange={setKeyMode} disabled={issue.isPending}>
                      <SelectTrigger id="pam-access-key-mode"><SelectValue /></SelectTrigger>
                      <SelectContent><SelectGroup><SelectItem value="generate">브라우저에서 새 키 생성</SelectItem><SelectItem value="own">내 공개 키 사용</SelectItem></SelectGroup></SelectContent>
                    </Select>
                    {keyMode === 'generate' && <FieldDescription>개인 키는 이 브라우저에서 생성하고 파일로 다운로드해요.</FieldDescription>}
                  </Field>
                  {keyMode === 'own' && <Field>
                    <FieldLabel htmlFor="pam-access-public-key">SSH 공개키</FieldLabel>
                    <Textarea id="pam-access-public-key" name="publicKey" rows={3} maxLength={4096} placeholder="ecdsa-sha2-nistp256 …" spellCheck={false} required />
                    <FieldDescription>ECDSA P-256 형식의 OpenSSH 공개키를 입력해 주세요.</FieldDescription>
                  </Field>}
                  <Field>
                    <FieldLabel htmlFor="pam-access-ttl">유효 시간 (초)</FieldLabel>
                    <Input id="pam-access-ttl" name="ttl" type="number" min={1} max={target.maxTtlSeconds} defaultValue={target.maxTtlSeconds} required />
                  </Field>
                </>
              )}
            </FieldGroup>
            {issue.isError && <Alert variant="destructive"><AlertDescription>{issueError(issue.error)}</AlertDescription></Alert>}
            <DialogFooter>
              <Button type="button" variant="outline" disabled={issue.isPending} onClick={onClose}>취소</Button>
              <Button type="submit" disabled={issue.isPending || !principal}>{issue.isPending && <Spinner data-icon="inline-start" />}발급</Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  )
}
