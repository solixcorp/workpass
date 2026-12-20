/**
 * The press that closed a menu or a popover (its event time). It only dismissed that, so a list
 * under it must not also read it as a click on empty space (e.g. one that lets go of picked rows).
 * <Popover> marks its own outside presses; custom menus call markDismissPress themselves.
 */
let dismissedAt = -Infinity;

/** A menu's or popover's outside-press handler calls this with the press that closes it. */
export function markDismissPress(e: Event) {
  dismissedAt = e.timeStamp;
}

/** Whether the press made at `pressedAt` (its pointerdown's time) closed a menu or popover. */
export function closedSomething(pressedAt: number): boolean {
  // The popover hears the mousedown that follows the pointerdown of the same press.
  return dismissedAt >= pressedAt - 16;
}
