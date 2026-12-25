import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { ImageIcon, Trash2Icon, UploadIcon } from 'lucide-react'
import { useState, type ChangeEvent, type FormEvent } from 'react'
import { toast } from 'sonner'
import { FilePicker } from '@/components/file-picker'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog'
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from '@/components/ui/field'
import { Input } from '@/components/ui/input'
import { Item, ItemActions, ItemContent, ItemDescription, ItemMedia, ItemTitle } from '@/components/ui/item'
import { Spinner } from '@/components/ui/spinner'
import { Switch } from '@/components/ui/switch'
import { Textarea } from '@/components/ui/textarea'
import { ApiError, apiFetch } from '@/lib/api'
import { detailProblems, launchUrlProblem, nameProblem } from '@/lib/application-form'
import { iconErrorMessage, uploadApplicationIcon } from '@/lib/application-icon'
import { integrationQuery } from '@/lib/integrations'

export type EditableApplication = {
  slug: string
  name: string
  description: string
  protocol: string
  binding?: string | null
  launchUrl: string | null
  categoryGroup: string | null
  hideFromDashboard?: boolean
  iconKey?: string | null
  iconUrl?: string | null
  protected?: boolean
}

/** What the address does when the app is opened in the portal, by how the app signs people in. */
const ADDRESS: Record<string, { label: string; description: string }> = {
  oidc: { label: '로그인 시작 주소', description: '포털에서 누르면 열리는 주소예요. 앱이 여기서 바로 로그인을 시작해야 해요. 비워 두면 포털에서 눌러도 열리지 않아요.' },
  saml: { label: '포털에서 열 주소', description: '비워 두면 WorkPass가 로그인을 시작해서 앱으로 바로 들어가요. 대부분 비워 두면 돼요.' },
  wsfed: { label: '포털에서 열 주소', description: '앱의 첫 화면 주소예요. 비워 두면 포털에서 눌러도 열리지 않아요.' },
  swa: { label: '로그인 화면 주소', description: '포털에서 누르면 이 화면이 열리고 계정을 채워요. 등록한 사이트 안의 주소여야 해요.' },
  bookmark: { label: '링크 주소', description: '포털에서 누르면 열리는 주소예요.' },
}

/** Why the address cannot be saved: the server's rule, and that a bookmark or a password form is nothing without it. */
function addressProblem(app: EditableApplication, value: string): string | null {
  const url = value.trim()
  if (!url) return app.protocol === 'bookmark' || (app.protocol === 'swa' && app.launchUrl) ? '주소를 넣으세요. 없으면 포털에서 이 앱을 열 수 없어요.' : null
  const problem = launchUrlProblem(url)
  if (problem) return problem
  return app.protocol === 'swa' && app.binding && new URL(url).origin !== new URL(app.binding).origin
    ? `등록한 사이트(${app.binding})의 주소만 넣을 수 있어요. 다른 사이트는 앱을 새로 만드세요.`
    : null
}

const ICON_MAX_BYTES = 1024 * 1024
const ICON_TYPES = ['image/png', 'image/jpeg', 'image/webp', 'image/gif', 'image/svg+xml']

export function ApplicationEditDialog({
  app,
  onClose,
}: {
  app: EditableApplication | null
  onClose: () => void
}) {
  return (
    <Dialog open={app !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="sm:max-w-lg">
        {app ? <EditForm key={app.slug} app={app} onClose={onClose} /> : null}
      </DialogContent>
    </Dialog>
  )
}

function EditForm({ app, onClose }: { app: EditableApplication; onClose: () => void }) {
  const queryClient = useQueryClient()
  const [picked, setPicked] = useState<string | null>(null)
  const [name, setName] = useState(app.name)
  const [description, setDescription] = useState(app.description)
  const [categoryGroup, setCategoryGroup] = useState(app.categoryGroup ?? '')
  const [launchUrl, setLaunchUrl] = useState(app.launchUrl ?? '')
  const [hidden, setHidden] = useState(app.hideFromDashboard === true)
  const [hasUploadedIcon, setHasUploadedIcon] = useState(Boolean(app.iconKey))
  const [iconVersion, setIconVersion] = useState(() => Date.now())
  const [failure, setFailure] = useState<string | null>(null)
  const [tried, setTried] = useState(false)
  const [hasIconUrl, setHasIconUrl] = useState(Boolean(app.iconUrl))
  const [iconFailure, setIconFailure] = useState<string | null>(null)
  const locked = app.protected === true
  // Asked for only where it matters: the list does not say which OIDC apps are API services.
  const integration = useQuery({ ...integrationQuery(app.slug), enabled: app.protocol === 'oidc' && !locked })
  const service = integration.data?.oidc?.applicationType === 'service'

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['admin', 'applications'] })

  const save = useMutation({
    mutationFn: (body: Record<string, unknown>) =>
      apiFetch(`/api/admin/applications/${app.slug}`, { method: 'PATCH', body: JSON.stringify(body) }),
    onSuccess: async () => {
      toast.success('앱 정보를 저장했어요.')
      await refresh()
      onClose()
    },
    onError: (cause: unknown) => setFailure(cause instanceof ApiError && /[가-힣]/.test(cause.message) ? cause.message : '저장하지 못했어요. 입력한 값을 확인해 주세요.'),
  })

  const upload = useMutation({
    mutationFn: (file: File) => uploadApplicationIcon(app.slug, file),
    onSuccess: async () => {
      setHasUploadedIcon(true)
      setIconVersion(Date.now())
      setIconFailure(null)
      toast.success('아이콘을 올렸어요.')
      await refresh()
    },
    onError: (cause: unknown) => setIconFailure(iconErrorMessage(cause)),
  })

  const removeIcon = useMutation({
    // An uploaded logo is a file of ours; one the app was registered with is only an address.
    mutationFn: () =>
      hasUploadedIcon
        ? apiFetch(`/api/admin/applications/${app.slug}/icon`, { method: 'DELETE' })
        : apiFetch(`/api/admin/applications/${app.slug}`, { method: 'PATCH', body: JSON.stringify({ iconUrl: null }) }),
    onSuccess: async () => {
      if (hasUploadedIcon) setHasUploadedIcon(false)
      else setHasIconUrl(false)
      setIconFailure(null)
      setPicked(null)
      toast.success('아이콘을 지웠어요.')
      await refresh()
    },
    onError: () => setIconFailure('아이콘을 지우지 못했어요.'),
  })

  function pickFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    setPicked(file.name)
    if (!ICON_TYPES.includes(file.type) && !/\.(png|jpe?g|webp|gif|svg)$/i.test(file.name)) {
      setIconFailure('PNG, JPEG, WebP, GIF, SVG 파일만 올릴 수 있어요.')
      return
    }
    if (file.size > ICON_MAX_BYTES) {
      setIconFailure('아이콘은 1MB 이하여야 해요.')
      return
    }
    setIconFailure(null)
    upload.mutate(file)
  }

  const details = detailProblems({ description, categoryGroup })
  const problems = {
    name: locked ? null : nameProblem(name),
    description: details.find((problem) => problem.field === 'description')?.message ?? null,
    categoryGroup: details.find((problem) => problem.field === 'categoryGroup')?.message ?? null,
    launchUrl: locked ? null : addressProblem(app, launchUrl),
  }
  const shown = tried ? problems : null
  const address = ADDRESS[app.protocol] ?? ADDRESS.bookmark!

  function submit(event: FormEvent) {
    event.preventDefault()
    setFailure(null)
    setTried(true)
    if (Object.values(problems).some(Boolean)) return
    const body: Record<string, unknown> = {
      description,
      categoryGroup: categoryGroup.trim() || null,
    }
    if (!locked) {
      body.name = name.trim()
      // An API service has no page to open.
      if (!service) body.launchUrl = launchUrl.trim() || null
      if (!service) body.hideFromDashboard = hidden
    }
    save.mutate(body)
  }

  const source = hasUploadedIcon ? `/application/${app.slug}/icon?v=${iconVersion}` : hasIconUrl ? app.iconUrl : null
  const busy = save.isPending || upload.isPending || removeIcon.isPending

  return (
    <>
      <DialogHeader>
        <DialogTitle>{app.name} 편집</DialogTitle>
        <DialogDescription>
          식별자 <code className="font-mono text-xs">{app.slug}</code>와 방식은 바꿀 수 없어요.
        </DialogDescription>
      </DialogHeader>
      <form id="application-edit" onSubmit={submit} noValidate>
        <FieldGroup>
          {failure ? (
            <Alert variant="destructive">
              <AlertDescription>{failure}</AlertDescription>
            </Alert>
          ) : null}
          <Field>
            <FieldLabel htmlFor="edit-app-name">이름</FieldLabel>
            <Input id="edit-app-name" value={name} maxLength={128} disabled={locked} aria-invalid={Boolean(shown?.name)} onChange={(event) => setName(event.target.value)} />
            <FieldError>{shown?.name}</FieldError>
            {locked ? <FieldDescription>기본 앱의 이름과 주소는 바꿀 수 없어요.</FieldDescription> : null}
          </Field>
          <Field>
            <FieldLabel htmlFor="edit-app-description">설명</FieldLabel>
            <Textarea id="edit-app-description" rows={2} maxLength={512} value={description} onChange={(event) => setDescription(event.target.value)} />
            <FieldDescription>{service ? '무엇에 쓰는 앱인지 적어 두세요.' : '포털 앱 카드에 보여요.'}</FieldDescription>
            <FieldError>{shown?.description}</FieldError>
          </Field>
          <Field>
            <FieldLabel htmlFor="edit-app-group">분류</FieldLabel>
            <Input id="edit-app-group" maxLength={64} value={categoryGroup} onChange={(event) => setCategoryGroup(event.target.value)} />
            <FieldDescription>{service ? '앱 목록에서 알아보기 쉽게 붙이는 이름이에요.' : '같은 분류의 앱끼리 포털에서 묶여 보여요.'}</FieldDescription>
            <FieldError>{shown?.categoryGroup}</FieldError>
          </Field>
          {service ? null : (
            <Field>
              <FieldLabel htmlFor="edit-app-url">{address.label}</FieldLabel>
              <Input
                id="edit-app-url"
                type="url"
                autoComplete="off"
                spellCheck={false}
                placeholder="https://"
                disabled={locked}
                value={launchUrl}
                aria-invalid={Boolean(shown?.launchUrl)}
                onChange={(event) => setLaunchUrl(event.target.value)}
              />
              {locked ? null : <FieldDescription>{address.description}</FieldDescription>}
              <FieldError>{shown?.launchUrl}</FieldError>
            </Field>
          )}
          <Item variant="outline" size="sm">
            <ItemMedia variant={source ? 'image' : 'icon'}>
              {source ? <img src={source} alt="" /> : <ImageIcon />}
            </ItemMedia>
            <ItemContent className="min-w-0 basis-40">
              <ItemTitle>아이콘</ItemTitle>
              <ItemDescription id="edit-app-icon-rule" className={iconFailure ? 'text-danger-text' : undefined}>
                {iconFailure ?? 'PNG, JPEG, WebP, GIF, SVG, 1MB 이하'}
              </ItemDescription>
              {picked ? (
                <span className="truncate text-xs text-ink-3" title={picked}>
                  {picked}
                </span>
              ) : null}
            </ItemContent>
            <ItemActions>
              <FilePicker
                action={
                  <>
                    <span className="sr-only">아이콘 </span>올리기
                  </>
                }
                icon={upload.isPending ? <Spinner data-icon="inline-start" /> : <UploadIcon data-icon="inline-start" />}
                accept={ICON_TYPES.join(',')}
                disabled={busy}
                invalid={Boolean(iconFailure)}
                describedBy="edit-app-icon-rule"
                onChange={pickFile}
              />
              {source ? (
                <Button type="button" variant="ghost" size="icon-sm" className="size-10" aria-label="아이콘 지우기" disabled={busy} onClick={() => removeIcon.mutate()}>
                  <Trash2Icon />
                </Button>
              ) : null}
            </ItemActions>
          </Item>
          {service ? null : (
            <Item variant="outline" size="sm">
              <ItemContent>
                <ItemTitle>포털에서 숨기기</ItemTitle>
                <ItemDescription>켜 두면 사용자 포털 목록에 나오지 않아요. 접근 권한은 그대로예요.</ItemDescription>
              </ItemContent>
              <ItemActions>
                <Switch aria-label="포털에서 숨기기" checked={hidden} disabled={locked} onCheckedChange={setHidden} />
              </ItemActions>
            </Item>
          )}
        </FieldGroup>
      </form>
      <DialogFooter>
        <Button type="button" variant="outline" onClick={onClose} disabled={save.isPending}>
          취소
        </Button>
        <Button type="submit" form="application-edit" disabled={busy}>
          {save.isPending ? <Spinner data-icon="inline-start" /> : null}
          저장
        </Button>
      </DialogFooter>
    </>
  )
}
