import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { apiFetch } from '@/lib/api'

type Agent = { slug: string; name: string; enabled: number; last_poll_at: string | null }
type Job = { id: string; action: string; status: string; attempts: number; last_error: string | null }
export function OppAgentsTab() {
  const client = useQueryClient()
  const [slug, setSlug] = useState('')
  const [name, setName] = useState('')
  const [selected, setSelected] = useState<string | null>(null)
  const [token, setToken] = useState<string | null>(null)
  const agents = useQuery({ queryKey: ['opp-agents'], queryFn: () => apiFetch<{ agents: Agent[] }>('/api/admin/opp-agents') })
  const jobs = useQuery({ queryKey: ['opp-jobs', selected], enabled: !!selected, queryFn: () => apiFetch<{ jobs: Job[] }>(`/api/admin/opp-agents/${encodeURIComponent(selected!)}/jobs`) })
  const create = useMutation({ mutationFn: () => apiFetch<{ agentToken: string }>('/api/admin/opp-agents', { method: 'POST', body: JSON.stringify({ slug, name }) }), onSuccess: async (result) => { setToken(result.agentToken); setSlug(''); setName(''); await client.invalidateQueries({ queryKey: ['opp-agents'] }) } })
  const change = useMutation({ mutationFn: ({ agent, action }: { agent: Agent; action: 'enable' | 'disable' | 'delete' }) => apiFetch(`/api/admin/opp-agents/${encodeURIComponent(agent.slug)}${action === 'delete' ? '' : `/${action}`}`, { method: action === 'delete' ? 'DELETE' : 'POST' }), onSuccess: () => client.invalidateQueries({ queryKey: ['opp-agents'] }) })
  return <section className="flex flex-col gap-4">
    <h2 className="text-lg font-semibold">온프레미스 프로비저닝 에이전트</h2>
    <div className="flex flex-wrap gap-2"><Input aria-label="에이전트 식별자" placeholder="식별자" value={slug} onChange={(e) => setSlug(e.target.value)} /><Input aria-label="에이전트 이름" placeholder="이름" value={name} onChange={(e) => setName(e.target.value)} /><Button disabled={!slug || !name || create.isPending} onClick={() => create.mutate()}>만들기</Button></div>
    {create.isError || change.isError || agents.isError ? <p role="alert">요청을 처리하지 못했어요.</p> : null}
    {token ? <div role="status" className="rounded border p-3"><p>이 토큰은 지금 한 번만 보여요. 안전한 곳에 저장하세요.</p><code className="break-all">{token}</code><Button variant="outline" onClick={() => setToken(null)}>닫기</Button></div> : null}
    {agents.data?.agents.map((agent) => <div key={agent.slug} className="flex flex-wrap items-center gap-2 rounded border p-3"><span>{agent.name} ({agent.slug}) · {agent.enabled ? '사용 중' : '꺼짐'} · 마지막 연결 {agent.last_poll_at ?? '없음'}</span><Button variant="outline" onClick={() => setSelected(agent.slug)}>작업 보기</Button><Button variant="outline" disabled={change.isPending} onClick={() => change.mutate({ agent, action: agent.enabled ? 'disable' : 'enable' })}>{agent.enabled ? '끄기' : '켜기'}</Button>{!agent.enabled ? <Button variant="destructive" disabled={change.isPending} onClick={() => { if (window.confirm('에이전트와 작업을 삭제할까요?')) change.mutate({ agent, action: 'delete' }) }}>삭제</Button> : null}</div>)}
    {selected ? <div><h3 className="font-semibold">{selected} 작업</h3>{jobs.isError ? <p role="alert">작업을 불러오지 못했어요.</p> : null}{jobs.data?.jobs.map((job) => <p key={job.id}>{job.action} · {job.status} · 시도 {job.attempts}{job.last_error ? ` · ${job.last_error}` : ''}</p>)}</div> : null}
  </section>
}
