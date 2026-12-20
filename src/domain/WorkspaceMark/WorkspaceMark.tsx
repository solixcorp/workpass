'use client';

import { useState, type ComponentProps } from 'react';
import { Icon, Logo } from '../../icons/Icon';
import { cx } from '../../lib/cx';
import s from './WorkspaceMark.module.css';

const GLYPH_SIZE = { sm: 12, md: 14, lg: 20, xl: 28 } as const;

export type WorkspaceMarkProps = Omit<ComponentProps<'span'>, 'children'> & {
  /**
   * `personal`: the Obelisk logo on a filled disc. `org`: the organization's photo, or its initial
   * on an outlined disc. `all`: 모아보기 (every space at once), a grid on a quiet disc.
   */
  kind: 'personal' | 'org' | 'all';
  /** The organization's name; its first letter is the mark when there is no photo. */
  name?: string;
  /** The organization's photo. A photo that fails to load falls back to the initial. */
  photoUrl?: string | null;
  /** 22 / 24 (default) / 44 / 64 px. */
  size?: 'sm' | 'md' | 'lg' | 'xl';
};

/** The round mark of a space: the personal space keeps the Obelisk logo, an organization shows its photo or initial. */
export function WorkspaceMark({ kind, name = '', photoUrl, size = 'md', className, ...rest }: WorkspaceMarkProps) {
  const org = kind === 'org';
  const [broken, setBroken] = useState<string | null>(null);
  const photo = org && photoUrl && broken !== photoUrl ? photoUrl : null;
  return (
    <span
      className={cx(s.mark, className)}
      data-size={size}
      data-kind={kind}
      data-photo={photo ? '' : undefined}
      aria-hidden="true"
      {...rest}
    >
      {photo ? (
        <img key={photo} src={photo} alt="" draggable={false} decoding="async" onError={() => setBroken(photo)} />
      ) : org ? (
        name.trim().slice(0, 1).toUpperCase() || '?'
      ) : kind === 'all' ? (
        <Icon name="grid" size={GLYPH_SIZE[size]} strokeWidth={2} />
      ) : (
        <Logo size={GLYPH_SIZE[size]} />
      )}
    </span>
  );
}
