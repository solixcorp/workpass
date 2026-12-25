import type { IphoneFrameKey } from '@/lib/pairing/iphone-frames'

/**
 * How each iPhone's artwork is drawn around the colour, by where the rear lens falls on it (tests/web/pairing-frames.test.ts
 * measures it from the PNGs):
 * - `art`: the lens, with 6 mm around it for the camera bump and the hand, lies over the clear screen. The artwork stays.
 * - `cover`: the lens itself is over the clear screen, but the 6 mm around it reaches the bezel. The artwork shows
 *   while the phone is placed (alignment needs the lens over the colour), and the colour covers the whole body from
 *   `ready` on, so a hand that drifts during reading still sees only colour.
 * - `mask`: the lens is over the bezel (thick bezels with a home button). The colour fills the whole body throughout,
 *   shaped by the artwork without drawing it.
 */
export type FrameArt = 'art' | 'cover' | 'mask'

const ART: ReadonlySet<IphoneFrameKey> = new Set(['iphone15promax', 'iphone17promax'])
const MASK: ReadonlySet<IphoneFrameKey> = new Set(['iphone8', 'iphone8plus', 'iphonese2'])

export const frameArt = (key: IphoneFrameKey): FrameArt => ART.has(key) ? 'art' : MASK.has(key) ? 'mask' : 'cover'
