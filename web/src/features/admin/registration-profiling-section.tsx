import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { PlusIcon, Trash2Icon } from 'lucide-react'
import { useState } from 'react'
import { toast } from 'sonner'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { apiFetch } from '@/lib/api'

type Field = { key: string; label: string; required: boolean; placeholder?: string }
type Config = { enabled: boolean; requireAdminApproval: boolean; allowedEmailDomains: string[]; defaultGroupIds: string[]; fields: Field[] }
type Prompt = { id: string; attributeKey: string; label: string; description: string; fieldType: 'text'|'select'; options: string[]; minLoginCount: number; targetGroupIds: string[]; required: boolean; position: number; enabled: boolean }
type RequestRow = { id: string; email: string; name: string; status: string; createdAt: string; attributes: Record<string, unknown> }
type Group = { id: string; name: string }
const configKey = ['admin','registration-config'] as const
const promptsKey = ['admin','registration-prompts'] as const
const requestsKey = ['admin','registration-requests'] as const

export function RegistrationProfilingSection() {
  const client = useQueryClient()
  const configQuery = useQuery({ queryKey: configKey, queryFn: () => apiFetch<Config>('/api/admin/registration/config') })
  const promptQuery = useQuery({ queryKey: promptsKey, queryFn: () => apiFetch<{prompts:Prompt[]}>('/api/admin/progressive-profiling') })
  const requestQuery = useQuery({ queryKey: requestsKey, queryFn: () => apiFetch<{requests:RequestRow[]}>('/api/admin/registration/requests') })
  const groupsQuery = useQuery({ queryKey: ['admin','directory-groups'], queryFn: () => apiFetch<{groups:Group[]}>('/api/admin/directory-groups?limit=100') })
  const [domains, setDomains] = useState('')
  const [fieldKey, setFieldKey] = useState('')
  const [fieldLabel, setFieldLabel] = useState('')
  const [promptKey, setPromptKey] = useState('')
  const [promptLabel, setPromptLabel] = useState('')
  const [editingPrompt, setEditingPrompt] = useState<Prompt | null>(null)
  const config = configQuery.data
  const refresh = async () => { await Promise.all([client.invalidateQueries({queryKey:configKey}),client.invalidateQueries({queryKey:promptsKey}),client.invalidateQueries({queryKey:requestsKey})]) }
  const saveConfig = useMutation({ mutationFn: (next: Config) => apiFetch('/api/admin/registration/config',{method:'PUT',body:JSON.stringify(next)}), onSuccess:refresh, onError:()=>toast.error('가입 설정을 저장하지 못했어요.') })
  const addField = () => { if (!config || !fieldKey.trim() || !fieldLabel.trim()) return; saveConfig.mutate({...config,fields:[...config.fields,{key:fieldKey.trim(),label:fieldLabel.trim(),required:false}]}); setFieldKey('');setFieldLabel('') }
  const approve = useMutation({ mutationFn: (id:string) => apiFetch<{activationUrl:string|null}>(`/api/admin/registration/requests/${id}/approve`,{method:'POST'}), onSuccess:async(result)=>{toast.success(result.activationUrl ? `가입을 승인했어요. 활성화 링크: ${result.activationUrl}` : '가입을 승인하고 활성화 안내를 보냈어요.');await refresh()}, onError:()=>toast.error('가입 요청을 승인하지 못했어요.') })
  const reject = useMutation({ mutationFn: (id:string) => apiFetch(`/api/admin/registration/requests/${id}/reject`,{method:'POST'}), onSuccess:refresh, onError:()=>toast.error('가입 요청을 거절하지 못했어요.') })
  const addPrompt = useMutation({ mutationFn: () => apiFetch('/api/admin/progressive-profiling',{method:'POST',body:JSON.stringify({attributeKey:promptKey,label:promptLabel,description:'',fieldType:'text',options:[],minLoginCount:1,targetGroupIds:[],required:true,position:(promptQuery.data?.prompts.length??0)})}),onSuccess:async()=>{setPromptKey('');setPromptLabel('');await refresh()},onError:()=>toast.error('프로필 질문을 추가하지 못했어요.') })
  const updatePrompt = useMutation({ mutationFn: (prompt:Prompt) => apiFetch(`/api/admin/progressive-profiling/${prompt.id}`,{method:'PUT',body:JSON.stringify({attributeKey:prompt.attributeKey,label:prompt.label,description:prompt.description,fieldType:prompt.fieldType,options:prompt.options,minLoginCount:prompt.minLoginCount,targetGroupIds:prompt.targetGroupIds,required:prompt.required,position:prompt.position,enabled:prompt.enabled})}),onSuccess:async()=>{setEditingPrompt(null);await refresh()},onError:()=>toast.error('프로필 질문을 저장하지 못했어요.') })
  const removePrompt = useMutation({mutationFn:(id:string)=>apiFetch(`/api/admin/progressive-profiling/${id}`,{method:'DELETE'}),onSuccess:refresh,onError:()=>toast.error('프로필 질문을 삭제하지 못했어요.')})
  if (configQuery.isPending || !config) return <Card><CardContent className="pt-6 text-sm text-ink-2">가입 설정을 불러오고 있어요.</CardContent></Card>
  const update = (patch:Partial<Config>) => saveConfig.mutate({...config,...patch})
  return <div className="grid gap-4">
    <Card><CardHeader><CardTitle>셀프 서비스 가입</CardTitle><CardDescription>가입 허용 범위와 계정 활성화 방식을 설정해요.</CardDescription></CardHeader><CardContent className="grid gap-4">
      <label className="flex items-center justify-between gap-3 text-sm">신규 가입 허용<Switch checked={config.enabled} onCheckedChange={enabled=>update({enabled})}/></label>
      <label className="flex items-center justify-between gap-3 text-sm">관리자 승인 후 계정 생성<Switch checked={config.requireAdminApproval} onCheckedChange={requireAdminApproval=>update({requireAdminApproval})}/></label>
      <label className="grid gap-2 text-sm">허용 이메일 도메인<Textarea value={domains || config.allowedEmailDomains.join('\n')} onChange={event=>setDomains(event.target.value)} placeholder="example.com"/><Button variant="outline" className="justify-self-start" onClick={()=>{update({allowedEmailDomains:domains.split(/[\s,]+/).map(x=>x.trim()).filter(Boolean)});setDomains('')}}>도메인 저장</Button></label>
      <div className="grid gap-2"><p className="text-sm font-medium">가입 후 기본 그룹</p><div className="grid gap-2 rounded-md border p-3 sm:grid-cols-2">{groupsQuery.data?.groups.map(group=><label key={group.id} className="flex items-center gap-2 text-sm"><input type="checkbox" checked={config.defaultGroupIds.includes(group.id)} onChange={event=>update({defaultGroupIds:event.target.checked?[...config.defaultGroupIds,group.id]:config.defaultGroupIds.filter(id=>id!==group.id)})}/>{group.name}</label>)}{!groupsQuery.data?.groups.length?<p className="text-sm text-ink-2">등록된 그룹이 없어요.</p>:null}</div></div>
      <div className="grid gap-2"><p className="text-sm font-medium">가입 시 추가 질문</p>{config.fields.map(field=><div key={field.key} className="flex items-center justify-between rounded-md border p-2 text-sm"><span>{field.label} · {field.key}</span><Button size="sm" variant="ghost" onClick={()=>update({fields:config.fields.filter(item=>item.key!==field.key)})}>삭제</Button></div>)}<div className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]"><Input aria-label="질문 키" placeholder="department" value={fieldKey} onChange={event=>setFieldKey(event.target.value)}/><Input aria-label="질문 이름" placeholder="부서" value={fieldLabel} onChange={event=>setFieldLabel(event.target.value)}/><Button variant="outline" onClick={addField}><PlusIcon data-icon="inline-start"/>질문 추가</Button></div></div>
    </CardContent></Card>
    <Card><CardHeader><CardTitle>가입 요청</CardTitle><CardDescription>승인하면 비밀번호 설정 링크가 생성돼요.</CardDescription></CardHeader><CardContent className="grid gap-2">{requestQuery.data?.requests.filter(row=>row.status==='pending_approval').map(row=><div key={row.id} className="flex flex-wrap items-center justify-between gap-2 rounded-md border p-3 text-sm"><span>{row.name} · {row.email}</span><span className="flex gap-2"><Button size="sm" onClick={()=>approve.mutate(row.id)}>승인</Button><Button size="sm" variant="outline" onClick={()=>reject.mutate(row.id)}>거절</Button></span></div>)}{!requestQuery.data?.requests.some(row=>row.status==='pending_approval')?<p className="text-sm text-ink-2">검토할 가입 요청이 없어요.</p>:null}</CardContent></Card>
    <Card><CardHeader><CardTitle>점진적 프로필 질문</CardTitle><CardDescription>로그인 횟수와 그룹에 따라 사용자에게 필요한 정보를 요청해요.</CardDescription></CardHeader><CardContent className="grid gap-3">{promptQuery.data?.prompts.map(prompt=><div key={prompt.id} className="grid gap-2 rounded-md border p-3"><div className="flex items-center justify-between gap-2 text-sm"><span>{prompt.label} · {prompt.attributeKey}</span><div className="flex items-center gap-2"><Switch checked={prompt.enabled} aria-label={`${prompt.label} 활성화`} onCheckedChange={enabled=>updatePrompt.mutate({...prompt,enabled})}/><Button size="sm" variant="outline" onClick={()=>setEditingPrompt(prompt)}>편집</Button><Button size="icon-sm" variant="ghost" aria-label={`${prompt.label} 삭제`} onClick={()=>removePrompt.mutate(prompt.id)}><Trash2Icon/></Button></div></div>{editingPrompt?.id===prompt.id?<div className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]"><Input aria-label="수정할 속성 키" value={editingPrompt.attributeKey} onChange={event=>setEditingPrompt({...editingPrompt,attributeKey:event.target.value})}/><Input aria-label="수정할 질문 이름" value={editingPrompt.label} onChange={event=>setEditingPrompt({...editingPrompt,label:event.target.value})}/><Button disabled={updatePrompt.isPending} onClick={()=>updatePrompt.mutate(editingPrompt)}>저장</Button></div>:null}</div>)}<div className="grid gap-2 sm:grid-cols-[1fr_1fr_auto]"><Input aria-label="속성 키" placeholder="department" value={promptKey} onChange={event=>setPromptKey(event.target.value)}/><Input aria-label="질문 이름" placeholder="부서" value={promptLabel} onChange={event=>setPromptLabel(event.target.value)}/><Button onClick={()=>addPrompt.mutate()} disabled={!promptKey.trim()||!promptLabel.trim()||addPrompt.isPending}><PlusIcon data-icon="inline-start"/>질문 추가</Button></div></CardContent></Card>
  </div>
}
