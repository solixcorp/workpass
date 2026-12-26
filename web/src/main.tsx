// The debug setup has to be there before anything that keeps the browser's fetch.
import './features/auth/debug/early'
import { QueryClientProvider } from '@tanstack/react-query'
import { RouterProvider } from '@tanstack/react-router'
import { lazy, StrictMode, Suspense } from 'react'
import { createRoot } from 'react-dom/client'
import { Toaster } from '@/components/ui/sonner'
import { TooltipProvider } from '@/components/ui/tooltip'
import { DesktopAppGate } from '@/features/install/desktop-app-gate'
import { SessionUseReporter } from '@/features/auth/session-use-reporter'
import { SessionAppReporter } from '@/features/install/session-app-reporter'
import { debugOn } from '@/features/auth/debug/link'
import { queryClient, router, inSignedInScreen } from './router'
import { startDeviceHint } from '@/lib/device-hint'
import { startInstall } from '@/lib/install'
import { initTheme } from '@/lib/theme'
import './index.css'

if (import.meta.hot) {
  import.meta.hot.on('workpass:worker-reloaded', async () => {
    await queryClient.invalidateQueries()
    await router.invalidate()
  })
}

initTheme()
startDeviceHint()
startInstall()

/** Development builds only, with ?debug=1 (features/auth/debug/link.ts). */
const DebugPanel = import.meta.env.DEV && debugOn() ? lazy(() => import('@/features/auth/debug/debug-panel')) : null

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <DesktopAppGate>
          <RouterProvider router={router} />
        </DesktopAppGate>
        <SessionAppReporter />
        <SessionUseReporter signedIn={inSignedInScreen} />
        <Toaster />
        {import.meta.env.DEV && DebugPanel ? (
          <Suspense>
            <DebugPanel />
          </Suspense>
        ) : null}
      </TooltipProvider>
    </QueryClientProvider>
  </StrictMode>,
)
