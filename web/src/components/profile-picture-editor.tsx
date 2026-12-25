import { useMutation } from '@tanstack/react-query'
import { ImageIcon, Trash2Icon, ZoomInIcon, ZoomOutIcon } from 'lucide-react'
import { useRef, useState, type ChangeEvent, type FormEvent, type KeyboardEvent } from 'react'
import Cropper from 'react-easy-crop'
import 'react-easy-crop/react-easy-crop.css'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { FilePicker } from '@/components/file-picker'
import { Alert, AlertDescription } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog'
import { Field, FieldDescription, FieldLabel } from '@/components/ui/field'
import { Spinner } from '@/components/ui/spinner'
import { ApiError, apiFetch, noticeRefusal } from '@/lib/api'
import { canOpenPicture, cropToSquareJpeg, PICTURE_PICK_MAX_BYTES, readPictureAsDataUrl, type CropArea } from '@/lib/crop-image'
import { isFieldLocked } from '@/lib/me'

const MIN_ZOOM = 1
const MAX_ZOOM = 3

/** A message that is already Korean and safe to show as it is. */
class PictureError extends Error {}

const UPLOAD_FAILED = '사진을 올리지 못했어요. 잠시 후 다시 시도하세요.'

function explain(error: unknown, fallback: string) {
  if (error instanceof PictureError) return error.message
  return error instanceof ApiError && /[가-힣]/.test(error.message) ? error.message : fallback
}

/** `apiFetch` forces JSON, so the multipart upload has its own request. Only a 200 with a `picture` URL counts as saved. */
async function uploadPicture(endpoint: string, form: FormData) {
  let status = 0
  let body: unknown = null
  try {
    const response = await fetch(endpoint, { method: 'POST', body: form, credentials: 'same-origin', headers: { Accept: 'application/json' } })
    status = response.status
    const text = await response.text()
    try {
      body = JSON.parse(text)
    } catch {
      // Not JSON: the web app's own page or plain text, which is no answer from this feature.
    }
    if (response.ok && typeof (body as { picture?: unknown } | null)?.picture === 'string') return
  } catch {
    throw new PictureError('서버에 연결하지 못했어요. 연결을 확인하고 다시 시도하세요.')
  }
  noticeRefusal(status, body)
  const message = (body as { error?: unknown } | null)?.error
  throw new ApiError(status, typeof message === 'string' ? message : `Request failed (${status})`, body)
}

/**
 * Buttons that change or remove a picture. `endpoint` is `/api/me/picture` or `/api/admin/users/:id/picture`.
 * `onChanged` runs after a change and after a refusal because the field was closed, so the page can show the new state.
 */
export function ProfilePictureActions({ endpoint, hasPicture, onChanged }: { endpoint: string; hasPicture: boolean; onChanged: () => unknown }) {
  const [editing, setEditing] = useState(false)
  const [confirming, setConfirming] = useState(false)

  const remove = useMutation({
    mutationFn: async () => {
      const result = await apiFetch<unknown>(endpoint, { method: 'DELETE' })
      if ((result as { deleted?: unknown } | null)?.deleted !== true) throw new Error('delete')
    },
    onSuccess: async () => {
      toast.success('프로필 사진을 지웠어요.')
      setConfirming(false)
      await onChanged()
    },
    onError: (error) => {
      setConfirming(false)
      toast.error(explain(error, '사진을 지우지 못했어요. 잠시 후 다시 시도하세요.'))
      if (isFieldLocked(error)) void onChanged()
    },
  })

  return (
    <>
      <Button variant="outline" size="sm" onClick={() => setEditing(true)}>
        <ImageIcon data-icon="inline-start" />
        사진 바꾸기
      </Button>
      {hasPicture ? (
        <Button variant="outline" size="sm" onClick={() => setConfirming(true)}>
          <Trash2Icon data-icon="inline-start" />
          사진 지우기
        </Button>
      ) : null}
      <EditorDialog open={editing} onOpenChange={setEditing} endpoint={endpoint} onChanged={onChanged} />
      <ConfirmDialog
        open={confirming}
        title="프로필 사진을 지울까요?"
        description="지운 사진은 되돌릴 수 없고, 이름의 앞 글자가 대신 표시돼요."
        confirmLabel="지우기"
        pending={remove.isPending}
        onConfirm={() => remove.mutate()}
        onCancel={() => setConfirming(false)}
      />
    </>
  )
}

function EditorDialog({ open, onOpenChange, endpoint, onChanged }: { open: boolean; onOpenChange: (open: boolean) => void; endpoint: string; onChanged: () => unknown }) {
  const upload = useMutation({
    mutationFn: async ({ file, area }: { file: File; area: CropArea }) => {
      const blob = await cropToSquareJpeg(file, area).catch(() => {
        throw new PictureError('이 파일은 사진으로 열 수 없어요.')
      })
      const body = new FormData()
      body.set('file', blob, 'picture.jpg')
      await uploadPicture(endpoint, body)
    },
    onSuccess: async () => {
      toast.success('프로필 사진을 저장했어요.')
      await onChanged()
      onOpenChange(false)
    },
    onError: (error) => {
      if (isFieldLocked(error)) void onChanged()
    },
  })

  return (
    <Dialog open={open} onOpenChange={(next) => !upload.isPending && onOpenChange(next)}>
      <DialogContent className="sm:max-w-md">
        {open ? (
          <EditorForm
            pending={upload.isPending}
            onSave={(file, area, onError) => upload.mutate({ file, area }, { onError })}
            onClose={() => onOpenChange(false)}
          />
        ) : null}
      </DialogContent>
    </Dialog>
  )
}

type Source = { file: File; url: string }

function EditorForm({
  pending,
  onSave,
  onClose,
}: {
  pending: boolean
  onSave: (file: File, area: CropArea, onError: (error: unknown) => void) => void
  onClose: () => void
}) {
  const [source, setSource] = useState<Source | null>(null)
  const [crop, setCrop] = useState({ x: 0, y: 0 })
  const [zoom, setZoom] = useState(MIN_ZOOM)
  const [area, setArea] = useState<CropArea | null>(null)
  const [reading, setReading] = useState(false)
  const [picked, setPicked] = useState<string | null>(null)
  const [failure, setFailure] = useState<string | null>(null)
  const latestPick = useRef(0)
  const form = useRef<HTMLFormElement>(null)

  async function choose(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    const pick = ++latestPick.current
    setPicked(file.name)
    setFailure(null)
    if (file.size > PICTURE_PICK_MAX_BYTES) {
      setFailure('15MB 이하의 사진을 고르세요.')
      return
    }
    setReading(true)
    try {
      if (!(await canOpenPicture(file))) throw new Error('decode')
      const url = await readPictureAsDataUrl(file)
      if (pick !== latestPick.current) return
      setCrop({ x: 0, y: 0 })
      setZoom(MIN_ZOOM)
      setArea(null)
      setSource({ file, url })
    } catch {
      if (pick === latestPick.current) setFailure('이 파일은 사진으로 열 수 없어요.')
    } finally {
      if (pick === latestPick.current) setReading(false)
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    if (!source || !area || pending) return
    setFailure(null)
    onSave(source.file, area, (error) => setFailure(explain(error, UPLOAD_FAILED)))
  }

  function confirmWithEnter(event: KeyboardEvent) {
    if (event.key !== 'Enter') return
    event.preventDefault()
    form.current?.requestSubmit()
  }

  return (
    <>
      <DialogHeader>
        <DialogTitle>프로필 사진</DialogTitle>
        <DialogDescription>
          {source ? '정사각형으로 잘라서 올려요. 끌어서 위치를 맞추고 슬라이더로 크기를 조절하세요.' : '사진을 고르면 정사각형으로 잘라서 올려요.'}
        </DialogDescription>
      </DialogHeader>
      <form ref={form} onSubmit={submit} className="flex flex-col gap-4">
        {source ? (
          <>
            <div className="flex flex-col gap-4" onKeyDown={confirmWithEnter}>
              <div role="group" aria-label="사진 자르기" className="relative h-72 w-full overflow-hidden rounded-md bg-tint">
                <Cropper
                  image={source.url}
                  crop={crop}
                  zoom={zoom}
                  aspect={1}
                  minZoom={MIN_ZOOM}
                  maxZoom={MAX_ZOOM}
                  showGrid
                  disableAutomaticStylesInjection
                  mediaProps={{ alt: '자를 사진' }}
                  onCropChange={setCrop}
                  onZoomChange={setZoom}
                  onCropAreaChange={(percent) => setArea(percent)}
                />
              </div>
              <Field>
                <FieldLabel htmlFor="picture-zoom">확대</FieldLabel>
                <div className="flex items-center gap-3">
                  <ZoomOutIcon aria-hidden className="size-4 shrink-0 text-ink-3" />
                  <input
                    id="picture-zoom"
                    type="range"
                    min={MIN_ZOOM}
                    max={MAX_ZOOM}
                    step={0.05}
                    value={zoom}
                    aria-valuetext={`${Math.round(zoom * 100)}%`}
                    disabled={pending}
                    onChange={(event) => setZoom(Number(event.target.value))}
                    className="h-6 w-full accent-primary"
                  />
                  <ZoomInIcon aria-hidden className="size-4 shrink-0 text-ink-3" />
                </div>
                <FieldDescription>사진을 한 번 누른 뒤 방향키로 옮길 수 있고, Enter 키로 저장해요.</FieldDescription>
              </Field>
            </div>
            <div className="flex min-w-0 items-center gap-2">
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="min-h-10"
                disabled={pending}
                onClick={() => {
                  setFailure(null)
                  setSource(null)
                  setPicked(null)
                }}
              >
                다른 사진 고르기
              </Button>
              <span className="min-w-0 truncate text-[13px] text-ink-2" title={source.file.name}>
                {source.file.name}
              </span>
            </div>
          </>
        ) : (
          <div className="flex flex-col gap-2">
            <FilePicker
              variant="zone"
              icon={<ImageIcon />}
              action="사진 고르기"
              accept="image/*"
              hint="JPEG, PNG, WebP 같은 사진 파일을 고르세요. 15MB 이하만 열 수 있어요."
              fileName={picked}
              disabled={reading}
              invalid={Boolean(failure)}
              describedBy={failure ? 'picture-failure' : undefined}
              onChange={choose}
            />
            {reading ? (
              <span role="status" className="flex items-center justify-center gap-2 text-sm text-ink-2">
                <Spinner />
                사진을 여는 중이에요.
              </span>
            ) : null}
          </div>
        )}
        {failure ? (
          <Alert variant="destructive" id="picture-failure">
            <AlertDescription>{failure}</AlertDescription>
          </Alert>
        ) : null}
        <DialogFooter>
          <Button type="button" variant="outline" disabled={pending} onClick={onClose}>
            취소
          </Button>
          <Button type="submit" disabled={!source || !area || pending}>
            {pending ? <Spinner data-icon="inline-start" /> : null}
            저장
          </Button>
        </DialogFooter>
      </form>
    </>
  )
}
