import { useQuery } from '@tanstack/react-query'
import { Link, useNavigate, useSearch } from '@tanstack/react-router'
import type { ComponentType } from 'react'
import { PageHeader } from '@/components/page'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Skeleton } from '@/components/ui/skeleton'
import { SETTINGS_SECTIONS, settingsSearch, type SettingEntry, type SettingsSection } from '@/lib/admin-settings'
import { AccountsSection } from './accounts-section'
import { AdvancedSection } from './advanced-section'
import { GeneralSection } from './general-section'
import { MfaSection } from './mfa-section'
import { PasswordSection } from './password-section'
import { SignInSection } from './sign-in-section'
import { settingsQuery } from './use-settings'

type Content = ComponentType<{ settings: ReadonlyMap<string, SettingEntry> }>

const CONTENT: Record<SettingsSection, Content> = {
  general: GeneralSection,
  'sign-in': SignInSection,
  mfa: MfaSection,
  password: PasswordSection,
  accounts: AccountsSection,
  advanced: AdvancedSection,
}

/** The section is in the address (`?section=`), and only that one is mounted. */
export function SettingsPage() {
  const search = useSearch({ strict: false }) as { section?: SettingsSection }
  const section = search.section ?? 'general'
  return (
    <div className="@container mx-auto flex w-full max-w-4xl flex-col gap-8">
      <PageHeader title="설정" />
      <div className="flex min-w-0 flex-col gap-6 @min-[700px]:flex-row @min-[700px]:gap-10">
        <SectionList section={section} />
        <SectionSelect section={section} />
        <div key={section} className="flex min-w-0 flex-1 flex-col gap-9">
          <SectionContent section={section} />
        </div>
      </div>
    </div>
  )
}

function SectionContent({ section }: { section: SettingsSection }) {
  const { data, isPending, isFetching, refetch } = useQuery(settingsQuery)
  const Content = CONTENT[section]
  if (data) return <Content settings={new Map(data.settings.map((entry) => [entry.key, entry]))} />
  if (isPending) return <Skeleton className="h-64 rounded-lg" />
  return (
    <Alert variant="destructive">
      <AlertDescription className="flex flex-wrap items-center justify-between gap-3">
        설정을 불러오지 못했어요.
        <Button variant="outline" size="sm" disabled={isFetching} onClick={() => void refetch()}>
          다시 불러오기
        </Button>
      </AlertDescription>
    </Alert>
  )
}

const searchFor = (section: string) => settingsSearch({ section })

function SectionList({ section }: { section: SettingsSection }) {
  return (
    <nav aria-label="설정 항목" className="sticky top-[60px] -ml-2.5 hidden w-40 shrink-0 flex-col gap-0.5 self-start @min-[700px]:flex">
      {SETTINGS_SECTIONS.map(({ value, label }) => (
        <Link
          key={value}
          to="/admin/settings"
          search={searchFor(value)}
          // Or the router would mark the bare address as current for every section.
          activeOptions={{ exact: true }}
          aria-current={value === section ? 'page' : undefined}
          className="rounded-md px-2.5 py-1.5 text-sm text-ink-2 outline-none transition-colors duration-(--dur-fast) ease-noon hover:bg-surface-2 focus-visible:shadow-(--focus-ring) aria-[current=page]:bg-surface-2 aria-[current=page]:font-medium aria-[current=page]:text-ink"
        >
          {label}
        </Link>
      ))}
    </nav>
  )
}

function SectionSelect({ section }: { section: SettingsSection }) {
  const navigate = useNavigate()
  return (
    <Select value={section} onValueChange={(value) => void navigate({ to: '/admin/settings', search: searchFor(value) })}>
      <SelectTrigger aria-label="설정 항목" className="min-h-10 w-full @min-[700px]:hidden">
        <SelectValue />
      </SelectTrigger>
      <SelectContent position="popper" className="w-(--radix-select-trigger-width)">
        <SelectGroup>
          {SETTINGS_SECTIONS.map(({ value, label }) => (
            <SelectItem key={value} value={value}>
              {label}
            </SelectItem>
          ))}
        </SelectGroup>
      </SelectContent>
    </Select>
  )
}
