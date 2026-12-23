import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { SearchIcon } from 'lucide-react'
import { useState, type FormEvent } from 'react'
import { toast } from 'sonner'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Checkbox } from '@/components/ui/checkbox'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldContent, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet } from '@/components/ui/field'
import { InputGroup, InputGroupAddon, InputGroupInput } from '@/components/ui/input-group'
import { Item, ItemActions, ItemContent, ItemDescription, ItemGroup, ItemTitle } from '@/components/ui/item'
import { Skeleton } from '@/components/ui/skeleton'
import { Spinner } from '@/components/ui/spinner'
import { ADMIN_ROLE_DESCRIPTIONS, DELEGATED_ROLE_LABELS, DELEGATED_ROLES, parseRoles, type DelegatedRole } from '@/lib/admin-roles'
import { apiFetch } from '@/lib/api'
import { authClient } from '@/lib/auth-client'
import { adminRolesKey, serverText } from './people-data'
import { RoleBadges } from './user-badges'

export type RoleUser = { id: string; name: string; email: string; role?: string | null }

const heldRoles = (user: RoleUser) => DELEGATED_ROLES.filter((role) => parseRoles(user.role).includes(role))

async function findUsers(text: string): Promise<RoleUser[]> {
  const search = async (searchField: 'name' | 'email') => {
    const result = await authClient.admin.listUsers({ query: { limit: 10, searchField, searchOperator: 'contains', searchValue: text } })
    if (result.error) throw new Error(result.error.message ?? 'users')
    return result.data.users as RoleUser[]
  }
  const found = (await Promise.all([search('name'), search('email')])).flat()
  return [...new Map(found.map((user) => [user.id, user])).values()]
}

/**
 * Gives one person administrator roles, or changes the ones they hold. Without `user` it starts with
 * finding someone. Mount it when it opens, so it starts empty each time.
 */
export function AdminRoleDialog({ user, onClose }: { user?: RoleUser; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [person, setPerson] = useState<RoleUser | null>(user ?? null)
  const [chosen, setChosen] = useState<DelegatedRole[]>(user ? heldRoles(user) : [])
  const held = person ? heldRoles(person) : []
  const unchanged = held.length === chosen.length && held.every((role) => chosen.includes(role))

  const save = useMutation({
    mutationFn: (target: RoleUser) => apiFetch(`/api/admin/admin-roles/${encodeURIComponent(target.id)}`, { method: 'PUT', body: JSON.stringify({ roles: chosen }) }),
    onSuccess: async (_, target) => {
      toast.success(`${target.name || target.email}의 역할을 저장했어요.`)
      onClose()
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: adminRolesKey }),
        queryClient.invalidateQueries({ queryKey: ['admin', 'users'] }),
      ])
    },
  })

  function submit(event: FormEvent) {
    event.preventDefault()
    if (person) save.mutate(person)
  }

  return (
    <Dialog open onOpenChange={(open) => !open && !save.isPending && onClose()}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{held.length ? '관리자 역할 바꾸기' : '관리자 추가'}</DialogTitle>
          <DialogDescription>
            {person ? `${person.name} · ${person.email}` : '관리 업무를 나눠 맡을 사용자를 찾아요.'}
          </DialogDescription>
        </DialogHeader>

        {person ? (
          <form id="admin-role" onSubmit={submit} className="flex flex-col gap-5">
            <FieldSet disabled={save.isPending}>
              <FieldLegend variant="label">역할</FieldLegend>
              <FieldGroup className="gap-3">
                {DELEGATED_ROLES.map((role) => (
                  <Field key={role} orientation="horizontal">
                    <Checkbox
                      id={`admin-role-${role}`}
                      checked={chosen.includes(role)}
                      onCheckedChange={(on) => setChosen((current) => (on === true ? [...current, role] : current.filter((entry) => entry !== role)))}
                    />
                    <FieldContent>
                      <FieldLabel htmlFor={`admin-role-${role}`}>{DELEGATED_ROLE_LABELS[role]}</FieldLabel>
                      <FieldDescription>{ADMIN_ROLE_DESCRIPTIONS[role]}</FieldDescription>
                    </FieldContent>
                  </Field>
                ))}
              </FieldGroup>
            </FieldSet>
            <Alert role="note">
              <AlertDescription>저장하면 이 사용자는 모든 기기에서 로그아웃돼요. 다시 로그인하면 새 역할로 시작해요.</AlertDescription>
            </Alert>
            {save.error ? (
              <Alert variant="destructive">
                <AlertDescription>{serverText(save.error, '역할을 저장하지 못했어요. 잠시 후 다시 시도하세요.')}</AlertDescription>
              </Alert>
            ) : null}
          </form>
        ) : (
          <FindPerson
            onPick={(found) => {
              setPerson(found)
              setChosen(heldRoles(found))
            }}
          />
        )}

        <DialogFooter>
          {person && !user ? (
            <Button
              variant="ghost"
              className="sm:mr-auto"
              disabled={save.isPending}
              onClick={() => {
                save.reset()
                setPerson(null)
              }}
            >
              다른 사용자 고르기
            </Button>
          ) : null}
          <Button variant="outline" disabled={save.isPending} onClick={onClose}>취소</Button>
          {person ? (
            <Button type="submit" form="admin-role" disabled={save.isPending || !chosen.length || unchanged}>
              {save.isPending ? <Spinner data-icon="inline-start" /> : null}
              역할 저장
            </Button>
          ) : null}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

function FindPerson({ onPick }: { onPick: (user: RoleUser) => void }) {
  const [term, setTerm] = useState('')
  const [search, setSearch] = useState('')
  const users = useQuery({
    queryKey: ['admin', 'delegated-role-search', search],
    enabled: search.length > 0,
    queryFn: () => findUsers(search),
  })

  return (
    <div className="flex flex-col gap-3">
      <form
        className="flex gap-2"
        onSubmit={(event) => {
          event.preventDefault()
          setSearch(term.trim())
        }}
      >
        <InputGroup>
          <InputGroupAddon>
            <SearchIcon />
          </InputGroupAddon>
          <InputGroupInput autoFocus aria-label="이름이나 이메일로 사용자 검색" placeholder="이름이나 이메일로 검색" value={term} onChange={(event) => setTerm(event.target.value)} />
        </InputGroup>
        <Button type="submit" variant="outline" disabled={!term.trim()}>검색</Button>
      </form>
      {!search ? null : users.error ? (
        <Alert variant="destructive">
          <AlertDescription>사용자를 찾지 못했어요. 잠시 후 다시 시도하세요.</AlertDescription>
        </Alert>
      ) : users.isPending ? (
        <Skeleton className="h-14 rounded-lg" />
      ) : users.data.length === 0 ? (
        <p className="text-sm text-ink-2">찾는 사용자가 없어요. 이름이나 이메일을 바꿔 검색해 보세요.</p>
      ) : (
        <ItemGroup className="gap-2">
          {users.data.map((found) => {
            const full = parseRoles(found.role).includes('admin')
            return (
              <Item key={found.id} variant="outline" size="sm" role="listitem">
                <ItemContent>
                  <ItemTitle>{found.name}</ItemTitle>
                  <ItemDescription>{full ? '최고 관리자는 이미 모든 기능을 쓸 수 있어요.' : found.email}</ItemDescription>
                </ItemContent>
                <ItemActions>
                  {heldRoles(found).length || full ? <RoleBadges role={found.role} /> : null}
                  {full ? null : (
                    <Button variant="outline" size="sm" aria-label={`${found.email} 고르기`} onClick={() => onPick(found)}>고르기</Button>
                  )}
                </ItemActions>
              </Item>
            )
          })}
        </ItemGroup>
      )}
    </div>
  )
}
