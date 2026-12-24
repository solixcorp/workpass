import { PageHeader } from '@/components/page'
import { DbscSection } from './dbsc-section'
import { TrustedDevicesSection } from './devices-section'
import { LockdownSection } from './lockdown-section'
import { MethodsSection } from './methods-section'
import { PamAccessSection } from './pam-access-section'
import { PushRequests } from './push-requests'
import { SecurityBulkBar } from './security-bulk-bar'
import { SessionsSection } from './sessions-section'

export function SecurityPage() {
  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-8">
      <PageHeader title="보안" description="로그인 방법과 로그인된 기기를 관리해요." />
      {/* What waits for an answer now, how safe the account is, what is used every day, then the rare. */}
      <PushRequests />
      <MethodsSection />
      <PamAccessSection />
      <SessionsSection />
      <TrustedDevicesSection />
      <DbscSection />
      <LockdownSection />
      <SecurityBulkBar />
    </div>
  )
}
