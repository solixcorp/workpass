import { useMutation } from '@tanstack/react-query'
import { ExternalLinkIcon, PencilIcon, PlusIcon, Trash2Icon } from 'lucide-react'
import { useMemo, useState } from 'react'
import { toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { PickAllHead, usePrunePicks } from '@/components/pick'
import { SettingSection } from '@/components/setting-row'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent } from '@/components/ui/dialog'
import { DropdownMenuItem, DropdownMenuSeparator } from '@/components/ui/dropdown-menu'
import { Switch } from '@/components/ui/switch'
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table'
import { OpenRow, RowMenu } from '@/features/admin/list-parts'
import { undoAction } from '@/lib/admin-settings'
import { apiFetch } from '@/lib/api'
import { koreanText } from '@/lib/governance'
import { useSelectAll } from '@/lib/selection'
import { PlacesBulkBar } from './places-bulk-bar'
import { PlaceForm } from './place-form'
import { distance, lastPlaces, placeLoss } from './rules'
import type { LocationView, Place } from './types'
import { savePlace, useRefreshLocation } from './use-location'

const FIRST = 10

const mapUrl = ({ latitude, longitude }: Place) => `https://www.openstreetmap.org/?mlat=${latitude}&mlon=${longitude}#map=15/${latitude}/${longitude}`

function about(place: Place): string {
  const networks = (place.allowedCidrs?.length ?? 0) + (place.allowedAsns?.length ?? 0)
  return `반경 ${distance(place.radiusM)}${networks ? ' · 회사 네트워크 등록됨' : ''}`
}

/** The places people may sign in from. */
export function PlacesSection({ view }: { view: LocationView }) {
  const { places } = view
  const refresh = useRefreshLocation()
  const [all, setAll] = useState(false)
  const [editing, setEditing] = useState<Place | 'new' | null>(null)
  const [touched, setTouched] = useState(false)
  // The change that is asked about, kept while the dialog closes so its words stay.
  const [question, setQuestion] = useState<{ place: Place; how: 'off' | 'delete' } | null>(null)
  const [asking, setAsking] = useState(false)

  const shown = all ? places : places.slice(0, FIRST)
  const ids = useMemo(() => (all ? places : places.slice(0, FIRST)).map((place) => place.id), [all, places])
  useSelectAll(() => ids)
  usePrunePicks(ids)

  const turn = useMutation({
    mutationFn: ({ place, on }: { place: Place; on: boolean; undo?: boolean }) => savePlace({ ...place, enabled: on }),
    onSuccess: async (_answer, { place, on, undo }) => {
      toast.success(undo ? '되돌렸어요.' : `${place.name}: ${on ? '켰어요.' : '껐어요.'}`, {
        id: `place-${place.id}`,
        action: undo ? undefined : undoAction(() => turn.mutate({ place, on: !on, undo: true })),
      })
      await refresh()
    },
    onError: (cause) => toast.error(koreanText(cause, '바꾸지 못했어요. 잠시 후 다시 시도하세요.')),
  })
  const remove = useMutation({
    mutationFn: (place: Place) => apiFetch(`/api/admin/location/places/${place.id}`, { method: 'DELETE' }),
    onSuccess: async () => {
      toast.success('장소를 삭제했어요.')
      await refresh()
    },
    onError: (cause) => toast.error(koreanText(cause, '삭제하지 못했어요. 잠시 후 다시 시도하세요.')),
    onSettled: () => setAsking(false),
  })

  function ask(place: Place, how: 'off' | 'delete') {
    const last = lastPlaces(view, [place.id])
    if (last) return void toast.error(last)
    setQuestion({ place, how })
    setAsking(true)
  }
  function onToggle(place: Place, on: boolean) {
    if (turn.isPending) return
    if (!on && placeLoss(view, [place.id], 'off').length) ask(place, 'off')
    else turn.mutate({ place, on })
  }
  const effects = question ? placeLoss(view, [question.place.id], question.how) : []

  return (
    <SettingSection
      title="장소"
      description={places.length ? undefined : '사무실처럼 로그인을 허용할 곳을 추가해 주세요.'}
      action={
        <Button variant={places.length ? 'outline' : 'default'} size="sm" className="max-sm:min-h-10" onClick={() => setEditing('new')}>
          <PlusIcon data-icon="inline-start" />
          장소 추가
        </Button>
      }
    >
      {places.length ? (
        <Table>
          <TableHeader>
            <TableRow>
              <PickAllHead ids={ids} label="장소 모두 선택" />
              <TableHead>이름</TableHead>
              <TableHead>로그인 허용</TableHead>
              <TableHead className="w-12">
                <span className="sr-only">더 보기</span>
              </TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {shown.map((place) => {
              const saving = turn.isPending && turn.variables.place.id === place.id
              return (
                <OpenRow key={place.id} pickable id={place.id} label={place.name} onOpen={() => setEditing(place)}>
                  <TableCell className="w-full max-w-0">
                    <div className="flex min-w-0 flex-col items-start gap-0.5">
                      <button type="button" className="max-w-full truncate rounded-sm font-medium text-ink underline-offset-4 outline-none hover:underline focus-visible:shadow-(--focus-ring)" onClick={() => setEditing(place)}>
                        {place.name}
                      </button>
                      <span className="max-w-full truncate text-[13px] text-ink-2">{about(place)}</span>
                    </div>
                  </TableCell>
                  <TableCell>
                    <Switch
                      className="max-sm:after:-inset-y-2.5"
                      aria-label={`${place.name}에서 로그인 허용`}
                      checked={saving ? turn.variables.on : place.enabled}
                      aria-busy={saving || undefined}
                      onCheckedChange={(on) => onToggle(place, on)}
                    />
                  </TableCell>
                  <TableCell className="text-right">
                    <RowMenu label={place.name}>
                      <DropdownMenuItem onSelect={() => setEditing(place)}>
                        <PencilIcon />
                        수정
                      </DropdownMenuItem>
                      <DropdownMenuItem asChild>
                        <a href={mapUrl(place)} target="_blank" rel="noopener noreferrer">
                          <ExternalLinkIcon />
                          지도에서 보기
                        </a>
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem variant="destructive" onSelect={() => ask(place, 'delete')}>
                        <Trash2Icon />
                        삭제
                      </DropdownMenuItem>
                    </RowMenu>
                  </TableCell>
                </OpenRow>
              )
            })}
          </TableBody>
        </Table>
      ) : null}
      {places.length > shown.length ? (
        <Button variant="ghost" size="sm" className="self-center max-sm:min-h-10" onClick={() => setAll(true)}>
          {places.length - shown.length}곳 더 보기
        </Button>
      ) : null}

      <Dialog open={editing !== null} onOpenChange={(open) => !open && setEditing(null)}>
        {/* A click beside the form must not lose what was typed into it. */}
        <DialogContent className="sm:max-w-md" onInteractOutside={(event) => touched && event.preventDefault()}>
          {editing ? (
            <PlaceForm
              place={editing === 'new' ? null : editing}
              ip={view.edge.ip}
              onTouched={setTouched}
              onClose={() => setEditing(null)}
            />
          ) : null}
        </DialogContent>
      </Dialog>
      <ConfirmDialog
        open={asking}
        title={question?.how === 'delete' ? '이 장소를 삭제할까요?' : '이 장소를 끌까요?'}
        description={effects.length ? effects.join(' ') : '지금 로그인할 수 있는 사람은 그대로예요.'}
        details={question ? [{ label: '장소', value: question.place.name }] : undefined}
        confirmLabel={question?.how === 'delete' ? '삭제' : '끄기'}
        pending={remove.isPending}
        onConfirm={() => {
          if (!question) return
          if (question.how === 'delete') return remove.mutate(question.place)
          setAsking(false)
          turn.mutate({ place: question.place, on: false })
        }}
        onCancel={() => setAsking(false)}
      />
      <PlacesBulkBar view={view} />
    </SettingSection>
  )
}
