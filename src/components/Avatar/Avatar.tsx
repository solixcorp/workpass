'use client';

import { useState } from 'react';
import { cx } from '../../lib/cx';
import s from './Avatar.module.css';

export type AvatarSize = 'xs' | 'sm' | 'md' | 'lg' | 'xl';

export interface AvatarProps {
  name?: string | null;
  src?: string | null;
  /** 16 / 24 / 32 (default) / 40 / 64 px. */
  size?: AvatarSize;
  /** Name it for screen readers (role="img") when no text beside it says who it is; hidden otherwise. */
  label?: string;
  className?: string;
}

/**
 * A person's photo, or their initial when they have none (or it fails to load).
 * Photos sit on a muted disc so a transparent logo still reads as round.
 */
export function Avatar({ name, src, size = 'md', label, className }: AvatarProps) {
  const initial = (name ?? '').trim().slice(0, 1).toUpperCase() || '?';
  const [broken, setBroken] = useState<string | null>(null);
  const photo = src && broken !== src ? src : null;
  return (
    <span
      className={cx(s.avatar, className)}
      data-size={size === 'md' ? undefined : size}
      data-photo={photo ? '' : undefined}
      role={label ? 'img' : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    >
      {photo ? <img key={photo} src={photo} alt="" draggable={false} decoding="async" onError={() => setBroken(photo)} /> : initial}
    </span>
  );
}

export interface AvatarStackProps {
  people: { id: string; name?: string | null; src?: string | null }[];
  /** Discs shown before "+N" (the last slot becomes +N when there are more). */
  max?: number;
  size?: 'xs' | 'sm' | 'md';
  /** Name the group for screen readers ("담당 민겸, 지우, 하늘"); hidden otherwise. */
  label?: string;
  className?: string;
}

/**
 * Several people as overlapping discs (task rows, the assignee picker): the first `max` of them,
 * then "+N". Each disc sits on the page colour so the overlap stays crisp.
 */
export function AvatarStack({ people, max = 3, size = 'sm', label, className }: AvatarStackProps) {
  if (!people.length) return null;
  const shown = people.length > max ? people.slice(0, max - 1) : people;
  const rest = people.length - shown.length;
  return (
    <span
      className={cx(s.avatarStack, className)}
      data-size={size === 'md' ? undefined : size}
      role={label ? 'img' : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    >
      {shown.map((p) => (
        <Avatar key={p.id} name={p.name} src={p.src} size={size} />
      ))}
      {rest > 0 && (
        <span className={cx(s.avatar, s.avatarMore)} data-size={size === 'md' ? undefined : size}>
          +{rest}
        </span>
      )}
    </span>
  );
}
