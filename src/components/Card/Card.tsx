import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import { Slot } from '../../lib/Slot';
import s from './Card.module.css';

export type CardProps = ComponentProps<'div'> & {
  /** Hover tint and focus ring, for cards that are links or buttons (use with `asChild`). */
  interactive?: boolean;
  asChild?: boolean;
};

/** Bordered surface (hairline, 16px radius, no shadow). Inner padding is `--card-pad` (20px). */
export function Card({ className, interactive, asChild, ...rest }: CardProps) {
  const cls = cx(s.card, interactive && s.interactive, className);
  if (asChild) return <Slot className={cls} {...rest} />;
  return <div className={cls} {...rest} />;
}

/** Title and description on the left, a <CardAction> on the right. */
export function CardHeader({ className, ...rest }: ComponentProps<'div'>) {
  return <div className={cx(s.cardHeader, className)} {...rest} />;
}

export function CardTitle({ className, ...rest }: ComponentProps<'h3'>) {
  return <h3 className={cx(s.cardTitle, className)} {...rest} />;
}

export function CardDescription({ className, ...rest }: ComponentProps<'p'>) {
  return <p className={cx(s.cardDescription, className)} {...rest} />;
}

/** Top-right slot in the header (a button, link or badge). */
export function CardAction({ className, ...rest }: ComponentProps<'div'>) {
  return <div className={cx(s.cardAction, className)} {...rest} />;
}

export function CardContent({ className, ...rest }: ComponentProps<'div'>) {
  return <div className={cx(s.cardContent, className)} {...rest} />;
}

export function CardFooter({ className, ...rest }: ComponentProps<'div'>) {
  return <div className={cx(s.cardFooter, className)} {...rest} />;
}
