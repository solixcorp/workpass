import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { apiFetch } from '@/lib/api'

type Provider = { id: string; slug: string; name: string; vendor: string; enabled: number }
type Report = { device_serial: string; user_email: string; os_family: string; os_version: string; managed: number; disk_encrypted: number; edr_healthy: number; risk_score: number; reported_at: string }
const vendors = ['crowdstrike', 'intune', 'jamf', 'kolide', 'custom']

/** Admin view for endpoint posture providers, device reports, and subject rules. */
export function DevicePostureTab() {
  const client = useQueryClient()
  const [name, setName] = useState('')
  const [slug, setSlug] = useState('')
  const [vendor, setVendor] = useState(vendors[0]!)
  const [token, setToken] = useState<string | null>(null)
  const providers = useQuery({ queryKey: ['admin', 'posture', 'providers'], queryFn: () => apiFetch<{ providers: Provider[] }>('/api/admin/device-posture-providers') })
  const reports = useQuery({ queryKey: ['admin', 'posture', 'reports'], queryFn: () => apiFetch<{ reports: Report[] }>('/api/admin/device-posture-reports') })
  const create = useMutation({
    mutationFn: () => apiFetch<{ ingestToken: string }>('/api/admin/device-posture-providers', { method: 'POST', body: JSON.stringify({ name, slug, vendor }) }),
    onSuccess: async (result) => { setToken(result.ingestToken); setName(''); setSlug(''); await client.invalidateQueries({ queryKey: ['admin', 'posture'] }); toast.success('기기 보안 공급자를 추가했어요.') },
    onError: () => toast.error('공급자를 추가하지 못했어요.'),
  })
  const toggle = useMutation({ mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) => apiFetch(`/api/admin/device-posture-providers/${id}`, { method: 'PATCH', body: JSON.stringify({ enabled }) }), onSuccess: () => client.invalidateQueries({ queryKey: ['admin', 'posture'] }) })
  return <div className="flex flex-col gap-8">
    <section className="flex flex-col gap-3">
      <div><h2 className="text-md font-semibold text-ink">EDR 및 MDM 공급자</h2><p className="text-[13px] text-ink-2">CrowdStrike, Intune, Jamf, Kolide 또는 사용자 지정 보고서를 연결해요.</p></div>
      <form className="grid gap-2 sm:grid-cols-[1fr_1fr_160px_auto]" onSubmit={(event) => { event.preventDefault(); create.mutate() }}>
        <Input aria-label="공급자 이름" placeholder="공급자 이름" value={name} onChange={(event) => setName(event.target.value)} required />
        <Input aria-label="슬러그" placeholder="slug" value={slug} onChange={(event) => setSlug(event.target.value)} required />
        <select className="h-9 rounded-md border bg-surface px-3 text-sm" aria-label="공급자" value={vendor} onChange={(event) => setVendor(event.target.value)}>{vendors.map((item) => <option key={item}>{item}</option>)}</select>
        <Button disabled={create.isPending}>공급자 추가</Button>
      </form>
      {token ? <Alert><AlertDescription>수집 토큰은 지금만 표시돼요. <code className="break-all">{token}</code></AlertDescription></Alert> : null}
      {providers.error ? <Alert variant="destructive"><AlertDescription>공급자 목록을 불러오지 못했어요.</AlertDescription></Alert> : null}
      <div className="flex flex-col gap-2">{(providers.data?.providers ?? []).map((provider) => <div className="flex items-center justify-between rounded-md border p-3" key={provider.id}><div><div className="font-medium">{provider.name} <Badge variant={provider.enabled ? 'success' : 'outline'}>{provider.enabled ? '켜짐' : '꺼짐'}</Badge></div><div className="text-xs text-ink-2">{provider.vendor} · {provider.slug}</div></div><Button variant="outline" size="sm" onClick={() => toggle.mutate({ id: provider.id, enabled: !provider.enabled })}>{provider.enabled ? '끄기' : '켜기'}</Button></div>)}</div>
    </section>
    <section className="flex flex-col gap-3"><div><h2 className="text-md font-semibold text-ink">기기 준수 상태</h2><p className="text-[13px] text-ink-2">보고서 상태는 만료 시 접근 정책 평가에서 제외돼요.</p></div>{reports.error ? <Alert variant="destructive"><AlertDescription>기기 보고서를 불러오지 못했어요.</AlertDescription></Alert> : null}{!reports.isPending && !reports.error && !reports.data?.reports.length ? <p className="py-6 text-center text-sm text-ink-2">수집된 기기 보고서가 없어요.</p> : null}<div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead><tr className="border-b text-ink-2"><th className="p-2">기기 / 사용자</th><th className="p-2">OS</th><th className="p-2">관리</th><th className="p-2">디스크</th><th className="p-2">EDR</th><th className="p-2">위험</th></tr></thead><tbody>{(reports.data?.reports ?? []).map((report) => <tr className="border-b" key={report.device_serial}><td className="p-2">{report.device_serial}<div className="text-xs text-ink-2">{report.user_email}</div></td><td className="p-2">{report.os_family} {report.os_version}</td><td className="p-2">{report.managed ? '관리됨' : '미관리'}</td><td className="p-2">{report.disk_encrypted ? '암호화' : '미암호화'}</td><td className="p-2">{report.edr_healthy ? '정상' : '확인 필요'}</td><td className="p-2">{report.risk_score}</td></tr>)}</tbody></table></div></section>
  </div>
}
