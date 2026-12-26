/** The colours read so far in this attempt, as places in PAIRING_PALETTE, for each of the two codes. */
export type Lit = { attempt: number; codes: readonly [readonly number[], readonly number[]] }
export const UNLIT: Lit = { attempt: 0, codes: [[], []] }

export function light(lit: Lit, { attempt, round }: { attempt: number; round: 1 | 2 }, symbols: number, colour: number): Lit {
  const codes: [number[], number[]] = lit.attempt === attempt ? [[...lit.codes[0]], [...lit.codes[1]]] : [[], []]
  // The colours that close a code come after its last step and light nothing.
  codes[round - 1]![symbols - 1] ??= colour
  return { attempt, codes }
}
