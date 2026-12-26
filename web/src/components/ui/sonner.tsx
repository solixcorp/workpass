"use client"

import { useResolvedTheme } from "@/lib/theme"
import { Toaster as Sonner, type ToasterProps } from "sonner"
import { CircleAlertIcon, CircleCheckIcon, InfoIcon, TriangleAlertIcon } from "lucide-react"
import { useAdminReauth } from "@/lib/admin-reauth"
import { Spinner } from "@/components/ui/spinner"
import { buttonVariants } from "@/components/ui/button"

/**
 * Noon's toast: one quiet floating card at the bottom centre (full width on phones), a plain sentence
 * in 13px/500, a small coloured icon only for success and failure, actions as small buttons.
 */
const Toaster = ({ ...props }: ToasterProps) => {
  const theme = useResolvedTheme()
  // The one screen that asks for a new sign-in says it; the failed requests behind it do not each add a message.
  const reauth = useAdminReauth()
  if (reauth) return null
  return (
    <Sonner
      theme={theme}
      containerAriaLabel="알림"
      position="bottom-center"
      offset={24}
      mobileOffset={16}
      gap={8}
      className="toaster group"
      icons={{
        success: <CircleCheckIcon className="size-4" />,
        info: <InfoIcon className="size-4" />,
        warning: <TriangleAlertIcon className="size-4" />,
        error: <CircleAlertIcon className="size-4" />,
        loading: <Spinner aria-hidden className="size-4" />,
      }}
      style={{ "--width": "400px" } as React.CSSProperties}
      toastOptions={{
        unstyled: true,
        classNames: {
          toast:
            "pointer-events-auto flex w-full items-center gap-2.5 min-h-[52px] rounded-lg bg-surface py-2 pr-2 pl-4 text-[13px] leading-[1.4] text-ink shadow-(--shadow-lg)",
          content: "flex min-w-0 flex-1 flex-col gap-0.5",
          title: "font-medium [overflow-wrap:anywhere]",
          description: "text-xs text-ink-2 [overflow-wrap:anywhere]",
          icon: "flex shrink-0 items-center text-ink-2",
          success: "[&_[data-icon]]:text-ok",
          error: "[&_[data-icon]]:text-danger",
          warning: "[&_[data-icon]]:text-warn",
          actionButton: buttonVariants({ size: "xs" }),
          cancelButton: buttonVariants({ variant: "ghost", size: "xs" }),
          closeButton:
            "order-last flex size-6 shrink-0 items-center justify-center rounded-md text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink [&_svg]:size-3.5",
        },
      }}
      {...props}
    />
  )
}

export { Toaster }
