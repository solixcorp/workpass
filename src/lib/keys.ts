import type { KeyboardEvent } from 'react';

/** Enter that is not the IME confirming a Hangul/Kana composition. */
export function isEnter(e: KeyboardEvent): boolean {
  return e.key === 'Enter' && !e.nativeEvent.isComposing && e.keyCode !== 229;
}
