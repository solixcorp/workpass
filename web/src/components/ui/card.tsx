import * as React from "react"
import { cn } from "cn"
import {
  Card as NoonCard,
  CardAction as NoonCardAction,
  CardContent as NoonCardContent,
  CardDescription as NoonCardDescription,
  CardFooter as NoonCardFooter,
  CardHeader as NoonCardHeader,
  CardTitle as NoonCardTitle,
} from "noon-ui"

/**
 * Noon's card: a hairline and a 16px radius, never a shadow (it rests on the page).
 * Padding is --card-pad (20px; 16px with size="sm"). `interactive` for a card that is a link or button.
 */
function Card({
  className,
  size = "default",
  ...props
}: React.ComponentProps<typeof NoonCard> & { size?: "default" | "sm" }) {
  return (
    <NoonCard
      data-slot="card"
      data-size={size}
      className={cn("text-sm data-[size=sm]:[--card-pad:16px]", className)}
      {...props}
    />
  )
}

function CardHeader({ className, ...props }: React.ComponentProps<"div">) {
  return <NoonCardHeader data-slot="card-header" className={className} {...props} />
}

function CardTitle({ className, ...props }: React.ComponentProps<"h3">) {
  return <NoonCardTitle data-slot="card-title" className={className} {...props} />
}

function CardDescription({ className, ...props }: React.ComponentProps<"p">) {
  return <NoonCardDescription data-slot="card-description" className={className} {...props} />
}

function CardAction({ className, ...props }: React.ComponentProps<"div">) {
  return <NoonCardAction data-slot="card-action" className={className} {...props} />
}

function CardContent({ className, ...props }: React.ComponentProps<"div">) {
  return <NoonCardContent data-slot="card-content" className={className} {...props} />
}

function CardFooter({ className, ...props }: React.ComponentProps<"div">) {
  return <NoonCardFooter data-slot="card-footer" className={cn("flex-wrap", className)} {...props} />
}

export { Card, CardHeader, CardFooter, CardTitle, CardAction, CardDescription, CardContent }
