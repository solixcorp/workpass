import { useQuery } from '@tanstack/react-query'
import { DownloadIcon } from 'lucide-react'
import { useState } from 'react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { applicationsQuery } from '@/lib/queries'
import { swaSite } from '@/lib/swa-own'
import { SwaVaultDialog } from './swa-vault-dialog'

const EXTENSION_FILES = ['manifest.json', 'content-script.js'] as const

/** Sites WorkPass fills the sign-in page of. Not there at all for a person who has none. */
export function SwaApps() {
  const { data } = useQuery(applicationsQuery)
  const [editing, setEditing] = useState<{ name: string; site: string; applicationId?: string } | null>(null)
  const [installing, setInstalling] = useState(false)
  const apps = (data ?? []).flatMap((app) => {
    const site = swaSite(app)
    return site ? [{ slug: app.slug, name: app.name, site, applicationId: app.swaApplicationId }] : []
  })
  if (apps.length === 0) return null

  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-md font-semibold tracking-[-0.01em] text-ink">비밀번호를 채워 주는 앱</h2>
      <div className="flex flex-col rounded-lg border bg-card">
        {apps.map((app) => (
          <div key={app.slug} className="flex items-center justify-between gap-4 border-b px-5 py-3.5">
            <div className="flex min-w-0 flex-col gap-0.5">
              <span className="truncate text-sm leading-[1.45] font-medium text-ink">{app.name}</span>
              <span className="truncate text-[13px] leading-[1.55] text-ink-2">{new URL(app.site).host}</span>
            </div>
            <Button variant="outline" size="sm" className="max-md:min-h-10" aria-label={`${app.name} 로그인 정보`} onClick={() => setEditing(app)}>
              로그인 정보
            </Button>
          </div>
        ))}
        <div className="flex items-center justify-between gap-4 px-5 py-3.5">
          <div className="flex min-w-0 flex-col gap-0.5">
            <span className="text-sm leading-[1.45] font-medium text-ink">브라우저 확장 프로그램</span>
            <span className="text-[13px] leading-[1.55] text-ink-2 break-keep">위 앱에 대신 로그인해 줘요. 브라우저마다 한 번 설치하세요.</span>
          </div>
          <Button variant="outline" size="sm" className="max-md:min-h-10" onClick={() => setInstalling(true)}>
            설치
          </Button>
        </div>
      </div>
      {editing ? <SwaVaultDialog name={editing.name} site={editing.site} applicationId={editing.applicationId} onClose={() => setEditing(null)} /> : null}
      <InstallDialog open={installing} onOpenChange={setInstalling} />
    </section>
  )
}

function InstallDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>확장 프로그램 설치</DialogTitle>
          <DialogDescription>컴퓨터의 Chrome이나 Edge에서 쓸 수 있어요. 회사에서 이미 설치해 두었다면 하지 않아도 돼요.</DialogDescription>
        </DialogHeader>
        <ol className="flex list-decimal flex-col gap-3 pl-5 text-sm leading-[1.55] text-ink break-keep marker:text-ink-3">
          <li>
            <div className="flex flex-col gap-2">
              두 파일을 받아 새 폴더 하나에 넣으세요. 파일 이름은 그대로 두세요.
              <div className="flex flex-wrap gap-2">
                {EXTENSION_FILES.map((file) => (
                  <Button key={file} asChild variant="outline" size="sm">
                    <a href={`/api/swa/extension/${file}`} download={file}>
                      <DownloadIcon data-icon="inline-start" />
                      {file}
                    </a>
                  </Button>
                ))}
              </div>
            </div>
          </li>
          <li>
            주소창에 <span className="font-mono text-[13px]">chrome://extensions</span>를 입력해 여세요. Edge는 <span className="font-mono text-[13px]">edge://extensions</span>예요.
          </li>
          <li>개발자 모드를 켜고, 압축해제된 확장 프로그램을 로드하는 버튼을 눌러 그 폴더를 고르세요.</li>
        </ol>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            닫기
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
