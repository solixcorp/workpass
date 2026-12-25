import { useQueryClient } from '@tanstack/react-query'
import { useCallback, useEffect, useReducer, useRef, useState } from 'react'
import { Dialog } from '@/components/ui/dialog'
import type { ApiError } from '@/lib/api'
import { PAIRING_POLL_MS, pairingApi, pairingFailure, type PairingStatus, type Round } from '@/lib/pairing/api'
import type { ColourFrame } from '@/lib/pairing/colours'
import { createColourPlayer } from '@/lib/pairing/playback'
import { initialPcPairing, isTerminal, pcPhase, reducePcPairing, type PcPhase } from '@/lib/pairing/state'
import { useReverification } from '../reverify'
import { Popup, Stage } from './pc-stage'
import { ALIGNMENT, css, type Ended, type Problem, type StagedStatus } from './pc-shared'

const STAGE: readonly PcPhase[] = ['position_phone', 'start_round', 'playing', 'waiting_for_read', 'finishing']

/**
 * Registering a phone from this computer: the button, the window with the QR code, and once the installed app has
 * the pairing, the dark full-screen stage with the phone's outline where the colours play (docs/design/device-pairing.md).
 */
export function usePcPairing() {
  const queryClient = useQueryClient()
  const reverify = useReverification()
  const [pairing, dispatch] = useReducer(reducePcPairing, initialPcPairing)
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState<'starting' | 'cancelling' | null>(null)
  const [problem, setProblem] = useState<Problem | null>(null)
  /** Set when the server's answer ended the pairing without a status to show it by. */
  const [endedBy, setEndedBy] = useState<Ended | null>(null)
  const status = pairing.status
  const ended: Ended | null = status && isTerminal(status) ? status.state as Ended : endedBy
  const phase = pcPhase(pairing)

  // ── The colours ─────────────────────────────────────────────────────────────────────────────────
  const [field, setField] = useState<{ colour: string; fadeMs: number }>({ colour: ALIGNMENT, fadeMs: 0 })
  const [sent, setSent] = useState<{ key: string; frames: number } | null>(null)
  const sentKey = useRef<string | null>(null)
  const [player] = useState(() => createColourPlayer((frame: ColourFrame) => {
    setField({ colour: css(frame.colour), fadeMs: frame.fadeMs })
    setSent((value) => value && value.key === sentKey.current ? { ...value, frames: value.frames + 1 } : value)
  }))
  const playing = useRef<Promise<unknown>>(Promise.resolve())
  const started = useRef(new Set<string>())
  const stop = useRef(new AbortController())
  /** The pairing whose end has been settled: its last colour was held for its time, so the field may go. */
  const [cleared, setCleared] = useState<string | null>(null)
  const latest = useRef(status)
  useEffect(() => { latest.current = status }, [status])

  const halt = useCallback(async () => {
    stop.current.abort()
    await playing.current.catch(() => undefined)
    await player.settle()
  }, [player])

  const fresh = useCallback(() => {
    stop.current.abort()
    stop.current = new AbortController()
    started.current.clear()
    sentKey.current = null
    setSent(null)
    setField({ colour: ALIGNMENT, fadeMs: 0 })
    setProblem(null)
    setEndedBy(null)
    setCleared(null)
    dispatch({ type: 'reset' })
  }, [])

  const begin = useCallback(async () => {
    fresh()
    setOpen(true)
    setBusy('starting')
    try {
      dispatch({ type: 'started', value: await pairingApi.start() })
    } catch (error) {
      const reason = pairingFailure(error)
      const live = reason === 'live_pairing' ? (error as ApiError).body as { status?: PairingStatus } | null : null
      // Started in this browser before: past the QR code it goes on without the key, which only the QR code needed.
      if (live?.status && live.status.state !== 'waiting_phone' && !isTerminal(live.status)) dispatch({ type: 'status', value: live.status })
      else setProblem({ reason, live: live?.status })
    } finally {
      setBusy(null)
    }
  }, [fresh])

  /** From the button: the fresh password and second check first, then the window. A pairing already open is shown again. */
  const start = useCallback(() => {
    if (status && !ended) { setOpen(true); return }
    void reverify.ask(() => void begin())
  }, [status, ended, reverify, begin])

  const cancel = useCallback(async () => {
    const current = latest.current
    setBusy('cancelling')
    await halt()
    if (!current) { setBusy(null); setOpen(false); return }
    try {
      dispatch({ type: 'status', value: await pairingApi.cancel(current.id) })
    } catch (error) {
      const reason = pairingFailure(error)
      if (reason === 'cancelled' || reason === 'expired' || reason === 'not_found' || reason === 'attempts_exhausted') {
        setEndedBy(reason === 'attempts_exhausted' ? 'failed' : reason === 'cancelled' ? 'cancelled' : 'expired')
      } else setProblem({ reason })
    } finally {
      setBusy(null)
    }
  }, [halt])

  /** The pairing someone left behind in this browser at the QR code: its key is gone, so it can only be cancelled. */
  const replace = useCallback(async (live: PairingStatus) => {
    setBusy('cancelling')
    try { await pairingApi.cancel(live.id) } catch { /* Start tells whether it is still in the way. */ }
    setBusy(null)
    await begin()
  }, [begin])

  // ── Following the server ────────────────────────────────────────────────────────────────────────
  const active = status !== null && !ended
  useEffect(() => {
    if (!status || !active) return
    const id = status.id
    const controller = new AbortController()
    const timer = window.setInterval(() => {
      pairingApi.status(id, controller.signal).then((value) => dispatch({ type: 'status', value }), (error: unknown) => {
        const reason = pairingFailure(error)
        if (reason === 'not_found' || reason === 'expired') setEndedBy('expired')
        else if (reason === 'cancelled') setEndedBy('cancelled')
        else if (reason === 'attempts_exhausted') setEndedBy('failed')
      })
    }, PAIRING_POLL_MS)
    return () => { controller.abort(); window.clearInterval(timer) }
  }, [status?.id, active]) // eslint-disable-line react-hooks/exhaustive-deps

  const retrying = useRef(false)
  const retry = useCallback(async () => {
    const current = latest.current
    if (retrying.current || !current || (current.state !== 'ready' && current.state !== 'reading')) return
    retrying.current = true
    try {
      dispatch({ type: 'status', value: await pairingApi.retry(current.id, current, 'moved') })
    } catch (error) {
      // A read or play may have won the race. Reconcile before allowing another action.
      const value = await pairingApi.status(current.id).catch(() => null)
      if (value) dispatch({ type: 'status', value })
      else setProblem({ reason: pairingFailure(error) })
    } finally {
      retrying.current = false
    }
  }, [])

  const attempt = status?.attempt
  // A poll can skip position if the phone has already aligned again.
  useEffect(() => {
    if (!attempt || attempt === 1 || ended) return
    stop.current.abort()
    stop.current = new AbortController()
  }, [attempt, ended])

  // Each issued round is played once: after any earlier one has settled, with the single reply the server gives.
  useEffect(() => {
    if (!status || status.state !== 'ready' || pairing.playing || ended) return
    const key = `${status.id}:${status.attempt}:${status.round}`
    if (started.current.has(key)) return
    started.current.add(key)
    const round: Round = { attempt: status.attempt, round: status.round }
    const signal = stop.current.signal
    const before = playing.current
    // Leaving `position` changes the field (the artwork or the sentence goes). A second passes before the first colour,
    // so that change never adds to the player's own within any one second.
    const changedAt = performance.now()
    playing.current = (async () => {
      await before.catch(() => undefined)
      await player.settle()
      const gap = changedAt + 1_000 - performance.now()
      if (gap > 0) await new Promise((resolve) => window.setTimeout(resolve, gap))
      if (signal.aborted) return
      const reply = await pairingApi.play(status.id, round, signal).catch(() => null)
      if (!reply || signal.aborted) return
      const played = { attempt: reply.attempt, round: reply.round } as Round
      sentKey.current = key
      setSent({ key, frames: 0 })
      dispatch({ type: 'playing', round: played })
      try {
        await player.play(reply.code, signal)
      } finally {
        dispatch({ type: 'stopped', round: played })
      }
    })()
  }, [status, pairing.playing, ended, player])

  // Back to placing the phone after a missed round: the alignment colour again, once the last one has been held.
  useEffect(() => {
    if (status?.state !== 'position' || field.colour === ALIGNMENT) return
    const before = playing.current
    void before.catch(() => undefined).then(() => player.settle()).then(() => {
      if (latest.current?.state === 'position') setField({ colour: ALIGNMENT, fadeMs: 0 })
    })
  }, [status?.state, status?.attempt, field.colour, player])

  // The end: stop the colours, hold the last one for its time, then take the field away.
  useEffect(() => {
    if (!ended) return
    const id = latest.current?.id ?? ''
    void halt().then(() => setCleared(`${id}:${ended}`))
    if (ended === 'complete') void queryClient.invalidateQueries({ queryKey: ['push'] })
  }, [ended, halt, queryClient])

  useEffect(() => () => { stop.current.abort() }, [])

  // Once the stage is up it stays for the end, so that the result shows where the phone was.
  const [staged, setStaged] = useState(false)
  if (STAGE.includes(phase) && !staged) setStaged(true)
  if (!status && staged) setStaged(false)
  const onStage = staged && status?.phone != null

  const close = useCallback(() => {
    if (ended || problem || !status) { fresh(); setOpen(false); return }
    // The QR code and the install step can be closed and opened again: the pairing goes on.
    if (!onStage) setOpen(false)
  }, [ended, problem, status, onStage, fresh])

  const dialog = (
    <>
      {reverify.dialog}
      <Dialog open={open} onOpenChange={(next) => { if (!next) close() }}>
        {onStage && status?.phone ? (
          <Stage
            status={status as StagedStatus} phase={phase} ended={ended} settled={cleared === `${status.id}:${ended}`} field={field}
            onRetry={() => void retry()}
            sent={sent?.key === `${status.id}:${status.attempt}:${status.round}` ? sent.frames : null}
            busy={busy} onCancel={() => void cancel()} onAgain={() => void reverify.ask(() => void begin())} onClose={close}
          />
        ) : (
          <Popup
            status={status} keyValue={pairing.key} phase={phase} ended={ended} problem={problem} busy={busy}
            onCancel={() => void cancel()} onAgain={() => void reverify.ask(() => void begin())}
            onReplace={(live) => void replace(live)} onClose={close}
          />
        )}
      </Dialog>
    </>
  )

  return { start, retry, dialog, resumable: active && !open }
}
