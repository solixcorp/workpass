/**
 * "WorkPass 앱으로 자동 확인": a preview of screens for something that does not exist yet. There is no app,
 * no address to open one with and no server support, so all of this folder is for development builds
 * only: login-page.tsx reaches it behind `import.meta.env.DEV` and a production build leaves it out.
 *
 * Turn it on with `?preview=app` on any page of the development server, off with `?preview=off`. It is
 * remembered for the tab, because the way to the sign-in screen does not keep the parameter.
 */
const KEY = 'workpass:preview'

export function appPreviewOn(
  page: { search: string; storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> } = { search: window.location.search, storage: window.sessionStorage },
): boolean {
  try {
    const asked = new URLSearchParams(page.search).get('preview')
    if (asked === 'app') page.storage.setItem(KEY, 'app')
    else if (asked !== null) page.storage.removeItem(KEY)
    return page.storage.getItem(KEY) === 'app'
  } catch {
    return false
  }
}

/** Its row in the list of methods. */
export const APP_METHOD = {
  id: 'app-preview',
  kind: 'app' as const,
  label: 'WorkPass 앱으로 자동 확인',
  description: '이 기기의 앱이 바로 확인해 줘요',
  proceed: 'WorkPass 앱으로 계속',
}

export type AppResult = 'confirmed' | 'not_opened'

/** One try to have the app on this device confirm the person. Real support replaces the preview behind this. */
export type AppConfirmation = {
  /** Never settles once cancelled. */
  result: Promise<AppResult>
  cancel: () => void
}
export type AppConfirmer = { open: () => AppConfirmation }

type Timers = { set: (run: () => void, ms: number) => unknown; clear: (timer: unknown) => void }
const browserTimers: Timers = { set: (run, ms) => setTimeout(run, ms), clear: (timer) => clearTimeout(timer as ReturnType<typeof setTimeout>) }

export const PREVIEW_MS: Record<AppResult, number> = { confirmed: 3200, not_opened: 4500 }

/** Waits, then gives the outcome that was chosen. It opens nothing and asks no server. */
export function previewConfirmer(outcome: () => AppResult, timers: Timers = browserTimers): AppConfirmer {
  return {
    open() {
      let timer: unknown
      const chosen = outcome()
      const result = new Promise<AppResult>((resolve) => {
        timer = timers.set(() => resolve(chosen), PREVIEW_MS[chosen])
      })
      return { result, cancel: () => timers.clear(timer) }
    },
  }
}
