import { expect, test } from 'bun:test'
import trace from './colour-trace.json'
import { fittedCamera } from './colour-camera-model'
import { ALIGNMENT_COLOUR, DATA_SYMBOLS, PAIRING_PALETTE, decodeColours, encodeColours, type ColourFrame, type Rgb } from '../../web/src/lib/pairing/colours'

type Row = [number, number, number, number]
const [shown, camera] = trace as [Row[], Row[]]
const rgb = (row: Row): Rgb => [row[1], row[2], row[3]]
const channels = [0, 1, 2] as const
const mix = (a: Rgb, b: Rgb, t: number) => channels.map(k => a[k] + (b[k] - a[k]) * t) as unknown as Rgb

test('camera fit on the recorded screen sequence, including cross-fades and clipping', () => {
  const display: Row[] = [...shown, ...[-2000, 13200, 28533].map(t => [t, 91, 158, 83] as Row)].sort((a, b) => a[0] - b[0])
  const capture = fittedCamera()
  const squares = [0, 0, 0]
  for (const row of camera) {
    const t = row[0] - 123
    const i = display.findLastIndex(v => v[0] <= t)
    const input = mix(rgb(display[i - 1] ?? display[i]!), rgb(display[i]!), Math.min(1, (t - display[i]![0]) / 78))
    const output = capture(t, input)
    for (const k of channels) squares[k]! += (output[k] - row[k + 1]!) ** 2
  }
  const rms = squares.map(s => Math.sqrt(s / camera.length))
  console.info('Camera fit RGB RMSE', rms.map(x => x.toFixed(1)))
  expect(Math.max(...rms)).toBeLessThan(24)
})

// Offline diagnostic for the retired five-colour format. Each part starts with five distinct fields.
test('recover the old code and both comparison sequences from camera data alone', () => {
  const distance = (a: number[], b: number[]) => channels.reduce((s, k) => s + (a[k]! - b[k]!) ** 2, 0)
  function window(at: number, end: number) {
    const samples = camera.filter(v => v[0] >= at && v[0] < end).map(rgb)
    return channels.map(k => samples.reduce((s, v) => s + 300 * v[k] / (v[0] + v[1] + v[2]), 0) / samples.length)
  }
  const chroma = (row: Row) => rgb(row).map(v => v * 300 / (row[1] + row[2] + row[3]))
  const changes = camera.slice(2).map((row, i) => ({ at: (row[0] + camera[i]![0]) / 2,
    energy: distance(chroma(row), chroma(camera[i]!)) }))
  const edges: number[] = []
  for (const {at, energy} of changes.sort((a, b) => b.energy - a.energy)) {
    if (energy > 15 ** 2 && edges.every(t => Math.abs(t - at) > 250)) edges.push(at)
  }
  const parts: number[][] = [[]]
  for (const t of edges.sort((a,b) => a - b)) {
    if (t - (parts.at(-1)!.at(-1) ?? t) > 1000) parts.push([])
    parts.at(-1)!.push(t)
  }
  expect(parts.map(p => p.length)).toEqual([31, 31, 16])
  for (const [index, times] of parts.entries()) {
    if (index < 2) times.pop() // green field between parts
    const refs = times.slice(0, 5).map(t => window(t + 80, t + 280))
    let paths = [{ ids: [0, 1, 2, 3, 4], score: 0 }]
    for (const t of times.slice(5)) {
      const left = window(t - 150, t - 50), right = window(t + 60, t + 140)
      const delta = channels.map(k => right[k]! - left[k]!)
      const current = window(t + 80, t + 280)
      paths = refs.map((ref, id) => paths.filter(p => p.ids.at(-1) !== id).map(p => {
        const prev = refs[p.ids.at(-1)!]!
        const error = distance(delta, channels.map(k => ref[k]! - prev[k]!))
        return { ids: [...p.ids, id], score: p.score + error + 0.05 * distance(ref, current) }
      }).sort((a, b) => a.score - b.score)[0]!).filter(Boolean)
    }
    const ids = paths.sort((a, b) => a.score - b.score)[0]!.ids
    const part = [shown.slice(0, 30), shown.slice(30, 60), shown.slice(60)][index]!
    expect(ids.map(i => rgb(part[i]!))).toEqual(part.map(rgb))
    if (part[0]![0] === 0) {
      const code = ids.slice(7, 19).reduce((v, id, i) => v * 4 + (id - ids[i + 6]! + 4) % 5, 0)
      expect(code.toString(16)).toBe('cf0549')
    }
  }
})

function simulate(frames: ColourFrame[], seed: number, locked: boolean) {
  const rand = () => ((seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0) / 2 ** 32)
  const fps = [15, 19, 24, 30][seed % 4]!
  const latency = 90 + 170 * rand(), gain = 0.52 + 0.64 * rand(), glare = 32 * rand()
  const tint = [0.82 + 0.36 * rand(), 0.93 + 0.14 * rand(), 0.62 + 0.56 * rand()]
  const drift = rand() * 6.28, camera = fittedCamera(locked)
  const result = []
  let index = 0, start = 0, duration = frames[0]!.durationMs
  for (let t = -800; index < frames.length; t += (1000 / fps) * (0.78 + 0.44 * rand()) * (rand() < 0.028 ? 2 : 1)) {
    if (t >= start + duration) {
      start += duration
      if (++index === frames.length) break
      duration = frames[index]!.durationMs + rand() * 12 + (rand() < 0.02 ? 75 : 0)
    }
    const frame = frames[index]!
    const screen = mix(frames[index - 1]?.colour ?? ALIGNMENT_COLOUR, frame.colour, Math.min(1, Math.max(0, (t - start) / (frame.fadeMs + 6))))
    const colour = camera(t, screen)
    // Residual balance drift is correlated over seconds. Add dimming, moving glare and frame noise.
    const shift = Math.sin(t / 1070 + drift) * (locked ? 6 : 36)
    const light = gain * (1 + 0.14 * Math.cos(t / 1100) + 0.09 * Math.sin(t / 11))
    const measured = channels.map(k => Math.max(0, Math.min(255,
      (colour[k] + [shift, 0.45 * shift, -shift][k]!) * light * tint[k]! + glare * (1 + 0.4 * Math.sin(t / 180)) + 7 * (rand() - 0.5))))
    result.push({ at: t + latency, rgb: measured as unknown as Rgb })
  }
  return decodeColours(result)
}

test('fitted camera with continuous and locked white balance', () => {
  for (const locked of [false, true]) {
    let correct = 0, wrong = 0, invalid = 0
    const misses: Record<string, number> = {}
    const count = 400
    for (let i = 0; i < count; i++) {
      const code = ((i * 7864337) % 2 ** 24).toString(16).padStart(6, '0')
      const frames = encodeColours(code)
      const result = simulate(frames, i * 7381 + 19, locked)
      if (result.phase === 'decoded') result.code === code ? correct++ : wrong++
      else { const reason = result.phase === 'unreadable' ? result.reason : result.phase; misses[reason] = (misses[reason] ?? 0) + 1 }
      const other = encodeColours(((i * 21739 + 938117) % 2 ** 24).toString(16).padStart(6, '0'))
      const splice = [...frames.slice(0, 15), ...other.slice(15)]
      expect(splice.some((v,k) => v.colour !== other[k]!.colour) && splice.some((v,k) => v.colour !== frames[k]!.colour)).toBeTrue()
      if (simulate(splice, i * 8513 + 29, locked).phase === 'decoded') invalid++
    }
    console.info({ locked, correct, count, wrong, invalid, misses })
    expect(wrong + invalid).toBe(0)
    expect(correct).toBeGreaterThanOrEqual(count * 0.95)
  }
})

test('single-field substitutions that preserve cadence, calibration and end digits', () => {
  let recovered = 0, wrong = 0
  for (let i = 0; i < 5000; i++) {
    const code = ((i * 7864337) % 2 ** 24).toString(16).padStart(6, '0')
    const frames = encodeColours(code)
    const j = frames.findIndex(f => f.phase === 'data') + i % (DATA_SYMBOLS - 1)
    const alternatives = PAIRING_PALETTE.filter(c => frames.slice(j - 1, j + 2).every(f => c !== f.colour))
    frames[j]!.colour = alternatives[i % alternatives.length]!
    const result = simulate(frames, i * 9157 + 31, i % 7 === 0)
    if (result.phase === 'decoded') result.code === code ? recovered++ : wrong++
  }
  console.info('Single-field substitutions', {recovered, wrong, total: 5000})
  expect(wrong).toBe(0)
}, 15000)

test('random camera profiles and random payloads with valid start and end markers', () => {
  let seed = 1970486589
  const random = () => (seed = (Math.imul(seed, 22695477) + 1) >>> 0)
  const rates = Array.from({length: 4}, () => ({ correct: 0, missed: 0, wrong: 0, randomAccepted: 0 }))
  for (let i = 0; i < 10000; i++) {
    const code = (random() >>> 8).toString(16).padStart(6, '0')
    const frames = encodeColours(code)
    const profile = random(), rate = rates[profile % 4]!
    const result = simulate(frames, profile, false)
    if (result.phase !== 'decoded') rate.missed++
    else if (result.code === code) rate.correct++
    else rate.wrong++

    let last = 0
    for (const frame of frames) {
      if (frame.phase !== 'data') continue
      last = (last + 1 + random() % 3) % 4
      frame.colour = PAIRING_PALETTE[last]!
    }
    for (const [j, offset] of [2, 3].entries()) {
      last = (last + offset) % 4
      frames[frames.length - 2 + j]!.colour = PAIRING_PALETTE[last]!
    }
    if (simulate(frames, random(), false).phase === 'decoded') rate.randomAccepted++
  }
  console.info('Continuous balance at 15, 19, 24 and 30 fps', rates)
  for (const rate of rates) {
    expect(rate.correct).toBeGreaterThanOrEqual(2375)
    expect(rate.wrong + rate.randomAccepted).toBe(0)
  }
}, 30000)
