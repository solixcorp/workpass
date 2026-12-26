import { expect, test } from 'bun:test'
import { lockWhiteBalance, mainRearCamera } from '../../web/src/lib/pairing/camera'
import { ALIGNMENT_COLOUR, COLOUR_PLAYBACK_MS, DATA_SYMBOLS, createColourDecoder, encodeColours } from '../../web/src/lib/pairing/colours'
import { createColourPlayer, safeField } from '../../web/src/lib/pairing/playback'

test('the player never catches up, even across abort, early timers, a blocked thread and restart', async () => {
  let now = 0, timer = 0
  const pending = new Set<number>()
  const fakeWindow = {
    setTimeout(callback: () => void, ms: number) {
      const id = ++timer
      pending.add(id)
      queueMicrotask(() => {
        if (!pending.delete(id)) return
        now += id % 8 === 0 ? 850 : Math.max(1, ms - 35)
        callback()
      })
      return id
    },
    clearTimeout(id: number) { pending.delete(id) },
  }
  const original = ['window', 'document', 'performance'].map(k => [k, Object.getOwnPropertyDescriptor(globalThis, k)] as const)
  try {
    Object.defineProperties(globalThis, {
      window: { configurable: true, value: fakeWindow },
      document: { configurable: true, value: new EventTarget() },
      performance: { configurable: true, value: { now: () => now } },
    })
    const changes: number[] = []
    const abort = new AbortController()
    const player = createColourPlayer(frame => {
      expect(safeField(frame.colour)).toBeTrue()
      changes.push(now)
    })
    const first = player.play('abcdef', abort.signal)
    expect(await player.play('abcdef')).toBe('busy')
    abort.abort()
    expect(await first).toBe('interrupted')
    expect(await player.play('000000')).toBe('finished')
    expect(await player.play('ffffff')).toBe('finished')
    await player.settle()
    changes.push(now)
    for (let i = 3; i < changes.length; i++) expect(changes[i]! - changes[i - 3]!).toBeGreaterThan(1000)
    expect(COLOUR_PLAYBACK_MS).toBeLessThanOrEqual(13200)
    expect(safeField(ALIGNMENT_COLOUR)).toBeTrue()
    for (const c of [[255, 0, 0], [255, 50, 10], [255, 255, 255], [0, 0, 0]] as const) expect(safeField(c)).toBeFalse()
  } finally {
    for (const [k, desc] of original) {
      if (desc) Object.defineProperty(globalThis, k, desc)
      else Reflect.deleteProperty(globalThis, k)
    }
  }
})

test('the next round can start on a held first colour, without an alignment flash', () => {
  const decoder = createColourDecoder()
  for (const code of ['000000', 'ffffff', '030303', 'aaaaaa', 'cf0549']) {
    decoder.reset()
    let start = -500, progress = 0
    const frames = encodeColours(code)
    for (const frame of [{ ...frames[0]!, durationMs: 500 }, ...frames]) {
      for (let t = 0; t < frame.durationMs; t += 45) {
        const result = decoder.sample({ at: start + t, rgb: frame.colour })
        if (result.phase === 'reading') {
          expect(result.symbols).toBeGreaterThanOrEqual(progress)
          progress = result.symbols
        }
      }
      start += frame.durationMs
    }
    expect(progress).toBe(DATA_SYMBOLS)
    expect(decoder.sample({at: start, rgb: ALIGNMENT_COLOUR})).toEqual({phase:'decoded', code})
  }
})

test('physical rear cameras beat localized virtual and ultra-wide names', () => {
  for (const labels of [
    ['전면 카메라', '후면 듀얼 와이드 카메라', '후면 울트라 와이드 카메라', '후면 카메라'],
    ['背面デュアル広角カメラ', '背面超広角カメラ', '背面カメラ'],
    ['后置双摄像头', '后置超广角摄像头', '后置摄像头'],
    ['後置雙鏡頭相機', '後置超廣角相機', '後置相機'],
    ['Caméra arrière double', 'Caméra arrière ultra grand angle', 'Caméra arrière'],
    ['Cámara trasera dual', 'Cámara trasera ultra gran angular', 'Cámara trasera'],
    ['Câmera traseira tripla', 'Câmera traseira'],
    ['Rückkamera (Dreifach)', 'Rückkamera'],
    ['Fotocamera posteriore doppia', 'Fotocamera posteriore'],
  ]) {
    const id = mainRearCamera(labels.map(label => ({ kind: 'videoinput', label, deviceId: label })))
    expect(id).toBe(labels.at(-1)!)
  }
})

test('white balance is optional and does not change exposure or require manual focus', async () => {
  for (const stage of ['unsupported', 'rejected', 'applied']) {
    const events: string[] = [], constraints: unknown[] = []
    const track = {
      getCapabilities: () => ({ whiteBalanceMode: stage === 'unsupported' ? ['continuous'] : ['manual', 'continuous'] }),
      applyConstraints: async (v: unknown) => { constraints.push(v); if (stage === 'rejected') throw new Error('unsupported') },
    } as unknown as MediaStreamTrack
    await lockWhiteBalance(track, e => events.push(e.stage))
    expect(events).toEqual([stage])
    expect(constraints).toEqual(stage === 'unsupported' ? [] : [{advanced:[{whiteBalanceMode:'manual'}]}])
  }
})
