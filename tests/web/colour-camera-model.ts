import type { Rgb } from '../../web/src/lib/pairing/colours'

// A local fit around the screen colours in colour-trace.json. Times are in ms.
export function fittedCamera(locked = false) {
  const history: { at: number; rgb: Rgb }[] = []
  let last = -Infinity
  let exposure = 0, red = 0, blue = 0
  return (at: number, rgb: Rgb): Rgb => {
    history.push({ at, rgb })
    while (history.length > 1 && history[1]!.at <= at - 130) history.shift()
    const [r, g, b] = history[0]!.rgb
    const mean = (r + g + b) / 3
    const dt = at - last
    last = at
    exposure += (1 - Math.exp(-dt / 324)) * (-0.007 * (r - 135) - 0.139 * (b - 135) - exposure)
    if (!locked) {
      red += (1 - Math.exp(-dt / 427)) * (-0.071 * (r - mean) - red)
      blue += (1 - Math.exp(-dt / 427)) * (-0.274 * (b - mean) - blue)
    }
    const x = rgb[0] - 135, y = rgb[1] - 135, z = rgb[2] - 135
    const clip = (v: number) => Math.min(254, Math.max(0, v + exposure))
    return [
      clip(165 + 1.523 * x + 0.602 * y - 0.049 * z + red),
      clip(165 + 0.213 * x + 1.884 * y + 0.077 * z),
      clip(192 + 0.023 * x + 0.025 * y + 1.511 * z + blue),
    ]
  }
}
