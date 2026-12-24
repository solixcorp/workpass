import { useQuery } from '@tanstack/react-query'
import { FingerprintIcon, LockKeyholeIcon, ServerIcon } from 'lucide-react'
import type { ReactNode } from 'react'
import { BackLink } from '@/components/back-link'
import { PageHeader } from '@/components/page'
import { DbscSection } from './dbsc-section'
import { LockdownSection } from './lockdown-section'
import { PamAccessSection, pamTargetsQuery } from './pam-access-section'
import { LinkRow, Rows } from './row'

/** What is seldom needed. Servers are only there for a person who may open some. */
export function OtherRows() {
  const servers = useQuery(pamTargetsQuery)
  return (
    <section aria-labelledby="security-others" className="flex flex-col gap-3">
      <h2 id="security-others" className="text-md font-semibold tracking-[-0.01em] text-ink">
        그 밖의 보안
      </h2>
      <Rows>
        {servers.error || servers.data?.targets.length ? (
          <LinkRow icon={ServerIcon} title="서버 접속" hint={servers.data ? `접속할 수 있는 서버 ${servers.data.targets.length}개` : '목록을 불러오지 못했어요.'} search={{ view: 'servers' }} />
        ) : null}
        <LinkRow icon={FingerprintIcon} title="이 브라우저에 로그인 연결" hint="로그인이 이 브라우저에서 쓰이는지 기록해요." search={{ view: 'binding' }} />
        <LinkRow icon={LockKeyholeIcon} title="내 계정 잠그기" hint="계정이 도용된 것 같을 때 써요." search={{ view: 'lockdown' }} />
      </Rows>
    </section>
  )
}

function Page({ title, description, children }: { title: string; description: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-2">
        <BackLink to="/security">보안</BackLink>
        <PageHeader className="pt-0" title={title} description={description} />
      </div>
      {children}
    </div>
  )
}

export const ServersPage = () => (
  <Page title="서버 접속" description="필요할 때마다 잠깐만 쓸 수 있는 SSH, RDP 접속 권한을 받아요.">
    <PamAccessSection />
  </Page>
)

export const BindingPage = () => (
  <Page title="이 브라우저에 로그인 연결" description="로그인을 이 브라우저만 가진 열쇠와 짝지어요. 접속을 막지는 않고 기록만 해요.">
    <DbscSection />
  </Page>
)

export const LockdownPage = () => (
  <Page title="내 계정 잠그기" description="계정이 도용된 것 같은데 바로 막아야 할 때 써요.">
    <LockdownSection />
  </Page>
)
