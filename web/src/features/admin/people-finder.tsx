import { useQuery } from '@tanstack/react-query'
import { Link, useNavigate } from '@tanstack/react-router'
import { SearchIcon } from 'lucide-react'
import { useState } from 'react'
import { Paginator } from '@/components/paginator'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Avatar, AvatarFallback, AvatarImage } from '@/components/ui/avatar'
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from '@/components/ui/empty'
import { InputGroup, InputGroupAddon, InputGroupInput } from '@/components/ui/input-group'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { picturePath } from '@/lib/picture'
import { Day, OpenRow } from './list-parts'
import { directoryGroupsQuery, groupDetailQuery, MEMBER_LIMIT, usePeople, useUrlValue } from './people-data'
import { RoleBadges, StateBadge } from './user-badges'

const PAGE_SIZE = 25

/**
 * The way to a person for roles that may open one but may not list them all (the list answers the full
 * administrator only): choose a group, then find the person among its members.
 */
export function PeopleFinder() {
  const [groupId, setGroupId] = useUrlValue('group')
  const navigate = useNavigate()
  const [term, setTerm] = useState('')
  const [page, setPage] = useState(1)
  const groups = useQuery(directoryGroupsQuery)
  const list = groups.data?.groups ?? []
  const known = groupId !== undefined && list.some((group) => group.id === groupId)
  const detail = useQuery(groupDetailQuery(known ? groupId : null))

  const ids = (detail.data?.members ?? []).map((member) => member.userId)
  const search = term.trim().toLowerCase()
  // Without a search only the page's own names are read; a search has to read them all.
  const { people, pending } = usePeople(search ? ids : ids.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE))
  const found = search
    ? ids.filter((id) => {
        const person = people.get(id)
        return person && `${person.name}\n${person.email}`.toLowerCase().includes(search)
      })
    : ids
  const shown = found.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE)

  return (
    <div className="flex flex-col gap-4">
      <p className="text-[13px] text-ink-2">그룹을 고르고 그 안에서 찾아요. 어느 그룹에도 없는 사용자는 최고 관리자에게 요청하세요.</p>

      {groups.error ? (
        <Alert variant="destructive">
          <AlertDescription>그룹 목록을 불러오지 못했어요.</AlertDescription>
        </Alert>
      ) : groups.isPending ? (
        <Skeleton className="h-9 w-full max-w-md rounded-md" />
      ) : list.length === 0 ? (
        <Empty>
          <EmptyHeader>
            <EmptyTitle>그룹이 없어요</EmptyTitle>
            <EmptyDescription>최고 관리자가 그룹을 만들고 사용자를 넣으면 여기에서 찾을 수 있어요.</EmptyDescription>
          </EmptyHeader>
        </Empty>
      ) : (
        <>
          <div className="flex flex-col gap-2 sm:flex-row">
            <Select
              value={known ? groupId : ''}
              onValueChange={(next) => {
                setGroupId(next)
                setPage(1)
              }}
            >
              <SelectTrigger aria-label="그룹" className="w-full sm:w-56">
                <SelectValue placeholder="그룹 고르기" />
              </SelectTrigger>
              <SelectContent>
                <SelectGroup>
                  {list.map((group) => (
                    <SelectItem key={group.id} value={group.id}>{group.name}</SelectItem>
                  ))}
                </SelectGroup>
              </SelectContent>
            </Select>
            {known ? (
              <InputGroup className="sm:max-w-sm">
                <InputGroupAddon>
                  <SearchIcon />
                </InputGroupAddon>
                <InputGroupInput
                  aria-label="이 그룹에서 이름이나 이메일로 검색"
                  placeholder="이름이나 이메일로 검색"
                  value={term}
                  onChange={(event) => {
                    setTerm(event.target.value)
                    setPage(1)
                  }}
                />
              </InputGroup>
            ) : null}
          </div>

          {!known ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>그룹을 고르면 멤버가 보여요</EmptyTitle>
                <EmptyDescription>사용자가 속한 그룹을 모르면 본인에게 부서나 팀을 물어보세요.</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : detail.error ? (
            <Alert variant="destructive">
              <AlertDescription>그룹 멤버를 불러오지 못했어요.</AlertDescription>
            </Alert>
          ) : detail.isPending || (search && pending > 0 && shown.length === 0) ? (
            <Rows />
          ) : shown.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>{search ? '이 그룹에는 없어요' : '이 그룹에는 아직 멤버가 없어요'}</EmptyTitle>
                <EmptyDescription>{search ? '검색어를 바꾸거나 다른 그룹을 골라 보세요.' : '다른 그룹을 골라 보세요.'}</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>사용자</TableHead>
                    <TableHead className="max-sm:hidden">마지막 로그인</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {shown.map((id) => {
                    const person = people.get(id)
                    return (
                      <OpenRow key={id} pickable={false} id={id} label={person?.name ?? id} onOpen={() => void navigate({ to: '/admin/users/$id', params: { id }, search: { group: groupId } as never })}>
                        <TableCell className="w-full max-w-0">
                          <div className="flex items-center gap-3">
                            <Avatar size="sm">
                              <AvatarImage src={picturePath(person?.picture) ?? undefined} alt="" />
                              <AvatarFallback>{(person?.name || person?.email || '?').slice(0, 2).toUpperCase()}</AvatarFallback>
                            </Avatar>
                            {person ? (
                              <div className="flex min-w-0 flex-col">
                                <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                                  <Link to="/admin/users/$id" params={{ id }} search={{ group: groupId } as never} className="truncate font-medium text-ink underline-offset-4 hover:underline">
                                    {person.name}
                                  </Link>
                                  <RoleBadges role={person.roles.join(',')} />
                                  <StateBadge active={person.active} locked={person.lockedDown} />
                                </span>
                                <span className="truncate text-xs text-ink-3">{person.email}</span>
                              </div>
                            ) : pending > 0 ? (
                              <Skeleton className="h-8 w-40 rounded-md" />
                            ) : (
                              <span className="text-ink-3">정보를 불러오지 못한 사용자</span>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="text-ink-2 max-sm:hidden">
                          {person ? person.lastLoginAt ? <Day value={person.lastLoginAt} /> : '기록 없음' : null}
                        </TableCell>
                      </OpenRow>
                    )
                  })}
                </TableBody>
              </Table>
              <Paginator page={page} pageSize={PAGE_SIZE} total={found.length} onPage={setPage} />
            </>
          )}
          {search && pending > 0 ? (
            <p className="text-[13px] text-ink-2 tabular-nums" aria-live="polite">
              멤버 {ids.length}명 중 {ids.length - pending}명을 확인했어요.
            </p>
          ) : null}
          {ids.length >= MEMBER_LIMIT ? (
            <p className="text-[13px] text-ink-2">멤버가 많은 그룹이라 먼저 들어온 {MEMBER_LIMIT}명만 찾을 수 있어요.</p>
          ) : null}
        </>
      )}
    </div>
  )
}

function Rows() {
  return (
    <div className="flex flex-col gap-2">
      {Array.from({ length: 4 }, (_, index) => (
        <Skeleton key={index} className="h-12 rounded-md" />
      ))}
    </div>
  )
}
