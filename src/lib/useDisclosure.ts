import { useCallback, useState } from 'react';

/** Open/close state for a popover, menu or dialog. */
export function useDisclosure(initial = false) {
  const [open, setOpen] = useState(initial);
  const close = useCallback(() => setOpen(false), []);
  const toggle = useCallback(() => setOpen((o) => !o), []);
  return { open, setOpen, close, toggle };
}
