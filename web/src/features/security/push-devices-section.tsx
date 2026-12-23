import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { apiFetch } from '@/lib/api'

type Device = { id: string; label: string; createdAt: string; lastUsedAt: string | null }
type Challenge = { id: string; options: number[]; nonce: string; contextLabel: string; createdAt: string; expiresAt: string }
const keyName = (id: string) => `workpass:push-device-key:${id}`
const encode = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

export function PushDevicesSection() {
  const client = useQueryClient()
  const [label, setLabel] = useState('')
  const [open, setOpen] = useState(false)
  const devices = useQuery({ queryKey: ['push-devices'], queryFn: () => apiFetch<{ devices: Device[] }>('/api/mfa/push/devices') })
  const pending = useQuery({ queryKey: ['push-challenges'], queryFn: () => apiFetch<{ challenges: Challenge[] }>('/api/mfa/push/challenges/pending'), refetchInterval: 5000 })
  const localDevice = devices.data?.devices.find((device) => localStorage.getItem(keyName(device.id)))
  const refresh = () => Promise.all([client.invalidateQueries({ queryKey: ['push-devices'] }), client.invalidateQueries({ queryKey: ['push-challenges'] })])
  const enroll = useMutation({
    mutationFn: async () => {
      const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
      const publicKeyJwk = await crypto.subtle.exportKey('jwk', pair.publicKey)
      const privateKey = await crypto.subtle.exportKey('jwk', pair.privateKey)
      const result = await apiFetch<{ device: Device }>('/api/mfa/push/devices', { method: 'POST', body: JSON.stringify({ label, publicKeyJwk }) })
      try { localStorage.setItem(keyName(result.device.id), JSON.stringify(privateKey)) } catch (error) {
        await apiFetch(`/api/mfa/push/devices/${encodeURIComponent(result.device.id)}`, { method: 'DELETE' })
        throw error
      }
    },
    onSuccess: async () => { setOpen(false); setLabel(''); await refresh() },
  })
  const revoke = useMutation({
    mutationFn: async (id: string) => { await apiFetch(`/api/mfa/push/devices/${encodeURIComponent(id)}`, { method: 'DELETE' }); localStorage.removeItem(keyName(id)) },
    onSuccess: refresh,
  })
  const respond = useMutation({
    mutationFn: async ({ challenge, action, selectedNumber }: { challenge: Challenge; action: 'approve' | 'deny'; selectedNumber?: number }) => {
      if (!localDevice) throw new Error('등록한 기기가 없어요.')
      const stored = localStorage.getItem(keyName(localDevice.id))
      if (!stored) throw new Error('기기 키가 없어요.')
      const key = await crypto.subtle.importKey('jwk', JSON.parse(stored), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign'])
      const message = `workpass:push:v1:${challenge.id}:${action}:${action === 'approve' ? selectedNumber : 'deny'}:${challenge.nonce}`
      const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(message))
      await apiFetch(`/api/mfa/push/challenges/${encodeURIComponent(challenge.id)}/respond`, { method: 'POST', body: JSON.stringify({ deviceId: localDevice.id, action, selectedNumber, signature: encode(new Uint8Array(signature)) }) })
    },
    onSuccess: refresh,
  })
  return (
    <section className="flex flex-col gap-3">
      <div className="flex items-center justify-between"><h2 className="text-md font-semibold">승인 기기</h2><Button size="sm" onClick={() => setOpen(true)}>이 기기 등록</Button></div>
      {devices.error || pending.error || enroll.error || revoke.error || respond.error ? <Alert variant="destructive"><AlertDescription>요청을 처리하지 못했어요. 본인 확인 상태를 확인하고 다시 시도해 주세요.</AlertDescription></Alert> : null}
      {devices.data?.devices.length === 0 ? <p className="text-sm text-ink-3">등록한 승인 기기가 없어요.</p> : null}
      {devices.data?.devices.map((device) => <Card key={device.id}><CardContent className="flex items-center justify-between gap-3 py-4"><span>{device.label} {localDevice?.id === device.id ? <Badge>이 기기</Badge> : null}</span><Button variant="destructive-ghost" size="sm" disabled={revoke.isPending} onClick={() => revoke.mutate(device.id)}>해제</Button></CardContent></Card>)}
      {localDevice ? pending.data?.challenges.map((challenge) => <Card key={challenge.id}><CardHeader><CardTitle>승인 요청</CardTitle></CardHeader><CardContent className="flex flex-col gap-3"><p>화면에 표시된 숫자를 누르세요</p>{challenge.contextLabel ? <p className="text-sm text-ink-3">{challenge.contextLabel}</p> : null}<div className="flex gap-2">{challenge.options.map((number) => <Button key={number} variant="outline" disabled={respond.isPending} onClick={() => respond.mutate({ challenge, action: 'approve', selectedNumber: number })}>{number}</Button>)}<Button variant="destructive-ghost" disabled={respond.isPending} onClick={() => respond.mutate({ challenge, action: 'deny' })}>거절</Button></div></CardContent></Card>) : null}
      <Dialog open={open} onOpenChange={setOpen}><DialogContent><DialogHeader><DialogTitle>승인 기기 등록</DialogTitle><DialogDescription>이 브라우저에서 승인 요청을 확인해요. 등록하려면 먼저 본인 확인을 마쳐 주세요.</DialogDescription></DialogHeader><Input aria-label="기기 이름" placeholder="기기 이름" maxLength={64} value={label} onChange={(event) => setLabel(event.target.value)} /><DialogFooter><Button onClick={() => enroll.mutate()} disabled={!label.trim() || enroll.isPending}>등록</Button></DialogFooter></DialogContent></Dialog>
    </section>
  )
}
