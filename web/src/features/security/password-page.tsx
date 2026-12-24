import { useQuery } from '@tanstack/react-query'
import { RectangleEllipsisIcon } from 'lucide-react'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Skeleton } from '@/components/ui/skeleton'
import { ChangePasswordDialog } from '@/features/me/change-password-dialog'
import { formatDateTime, formatDay } from '@/lib/format'
import { myProfileQuery, securityStateQuery } from '@/lib/me'
import { LoadError, MethodFrame } from './method-page'
import { Row, ROW_BUTTON, Rows } from './row'

export function PasswordPage() {
  const state = useQuery(securityStateQuery)
  const profile = useQuery(myProfileQuery)
  const [changing, setChanging] = useState(false)
  const at = state.data?.passwordChangedAt

  return (
    <MethodFrame view="password" title="비밀번호" description="이메일과 함께 입력해서 로그인해요.">
      {state.isPending || profile.isPending ? (
        <Skeleton className="h-16 rounded-lg" />
      ) : (
        <>
          {profile.data ? null : <LoadError text="계정 정보를 불러오지 못해 지금은 비밀번호를 바꿀 수 없어요." query={profile} />}
          <Rows>
            <Row
              icon={RectangleEllipsisIcon}
              title="마지막 변경"
              hint={at ? <span title={formatDateTime(at)}>{formatDay(at)}</span> : state.error ? '불러오지 못했어요' : '기록이 없어요'}
              actions={
                <Button variant="outline" size="sm" className={ROW_BUTTON} disabled={!profile.data} onClick={() => setChanging(true)}>
                  비밀번호 바꾸기
                </Button>
              }
            />
          </Rows>
        </>
      )}
      {profile.data ? <ChangePasswordDialog key={`pw-${changing}`} open={changing} onOpenChange={setChanging} email={profile.data.email} /> : null}
    </MethodFrame>
  )
}
