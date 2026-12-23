import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { apiFetch } from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import { DELEGATED_ROLE_LABELS, parseRoles } from '@/lib/admin-roles'

type Role = keyof typeof DELEGATED_ROLE_LABELS
type User = { id: string; name: string; email: string; role?: string | null }
const roles = Object.keys(DELEGATED_ROLE_LABELS) as Role[]
const descriptions: Record<Role, string> = {
  auditor: '감사 로그, 사용자와 앱 등 보고 정보를 읽을 수 있어요.',
  helpdesk: '일반 사용자의 활성화, 인증 수단과 세션을 지원할 수 있어요.',
  app_admin: '앱과 인증 프로토콜 연동을 관리할 수 있어요.',
}

export function DelegatedAdminsSection() {
  const client = useQueryClient()
  const [term, setTerm] = useState('')
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState<User | null>(null)
  const [chosen, setChosen] = useState<Role[]>([])
  const admins = useQuery({ queryKey: ['admin', 'delegated-roles'], queryFn: () => apiFetch<{ users: User[] }>('/api/admin/admin-roles') })
  const users = useQuery({
    queryKey: ['admin', 'delegated-role-search', search], enabled: search.length > 0,
    queryFn: async () => {
      const result = await authClient.admin.listUsers({ query: { limit: 25, searchField: 'email', searchOperator: 'contains', searchValue: search } })
      if (result.error) throw new Error(result.error.message ?? '사용자를 불러오지 못했어요.')
      return result.data as { users: User[] }
    },
  })
  const update = useMutation({
    mutationFn: async ({ user, revoke }: { user: User; revoke: boolean }) => apiFetch(`/api/admin/admin-roles/${encodeURIComponent(user.id)}`, {
      method: revoke ? 'DELETE' : 'PUT', ...(revoke ? {} : { body: JSON.stringify({ roles: chosen }) }),
    }),
    onSuccess: async () => { setSelected(null); await client.invalidateQueries({ queryKey: ['admin', 'delegated-roles'] }) },
  })
  function select(user: User) {
    setSelected(user)
    setChosen(roles.filter((role) => parseRoles(user.role).includes(role)))
    update.reset()
  }
  return (
    <section className="flex flex-col gap-4" aria-labelledby="delegated-admins-title">
      <div><h2 id="delegated-admins-title" className="text-lg font-semibold">위임 관리자</h2><p className="text-sm text-muted-foreground">관리 업무에 필요한 역할을 사용자에게 부여해요.</p></div>
      <ul className="space-y-1 text-sm">{roles.map((role) => <li key={role}><strong>{DELEGATED_ROLE_LABELS[role]}</strong>: {descriptions[role]}</li>)}</ul>
      <form className="flex gap-2" onSubmit={(event) => { event.preventDefault(); setSearch(term.trim()) }}>
        <Input aria-label="사용자 이메일 검색" placeholder="이메일로 사용자 검색" value={term} onChange={(event) => setTerm(event.target.value)} />
        <Button type="submit" variant="outline">검색</Button>
      </form>
      {users.error && <p role="alert">사용자를 불러오지 못했어요.</p>}
      {search && users.data && <div className="space-y-2"><p className="text-sm">검색 결과</p>{users.data.users.length === 0 && <p>검색 결과가 없어요.</p>}{users.data.users.map((user) => <div key={user.id}><Button type="button" variant="outline" onClick={() => select(user)}>{user.name || user.email} · {user.email}</Button></div>)}</div>}
      {selected && <div className="space-y-3 rounded-md border p-4">
        <p className="font-medium">{selected.name || selected.email} · {selected.email}</p>
        {roles.map((role) => <label key={role} className="flex items-center gap-2 text-sm"><input type="checkbox" checked={chosen.includes(role)} onChange={(event) => setChosen(event.target.checked ? [...chosen, role] : chosen.filter((value) => value !== role))} />{DELEGATED_ROLE_LABELS[role]}</label>)}
        {update.error && <p role="alert">{update.error instanceof Error ? update.error.message : '역할을 저장하지 못했어요.'}</p>}
        <div className="flex gap-2"><Button disabled={update.isPending} onClick={() => update.mutate({ user: selected, revoke: false })}>역할 저장</Button>{!parseRoles(selected.role).includes('admin') && <Button variant="outline" disabled={update.isPending} onClick={() => update.mutate({ user: selected, revoke: true })}>위임 역할 제거</Button>}</div>
      </div>}
      <div><h3 className="font-medium">현재 관리자</h3>{admins.error && <p role="alert">관리자 목록을 불러오지 못했어요.</p>}{admins.data?.users.map((user) => <div key={user.id} className="flex items-center justify-between gap-2 border-b py-2 text-sm"><span>{user.name || user.email} · {user.email} · {parseRoles(user.role).join(', ')}</span><Button variant="outline" size="sm" onClick={() => select(user)}>관리</Button></div>)}</div>
    </section>
  )
}
