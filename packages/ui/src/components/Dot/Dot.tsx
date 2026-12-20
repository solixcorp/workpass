import type { ComponentProps } from 'react';
import { cx } from '../../lib/cx';
import s from './Dot.module.css';

export type DotTone = 'danger' | 'warn' | 'ok' | 'info' | 'muted';

/** The ten project hues (`--c-<name>` tokens). */
export type ProjectColor = 'slate' | 'red' | 'orange' | 'amber' | 'green' | 'teal' | 'blue' | 'indigo' | 'violet' | 'pink';

export const PROJECT_COLORS: ProjectColor[] = ['slate', 'red', 'orange', 'amber', 'green', 'teal', 'blue', 'indigo', 'violet', 'pink'];

export type DotProps = Omit<ComponentProps<'span'>, 'color'> & {
  /** A status circle. */
  tone?: DotTone;
  /** A project swatch (small rounded square) in that project hue. */
  project?: ProjectColor | string;
  /** Any CSS colour for the swatch, when it is not a project hue. */
  color?: string;
};

/**
 * 8px mark. With `tone` it is a status circle; with `project` or `color` it is a project's identity
 * swatch, a rounded square as in the sidebar.
 */
export function Dot({ tone, project, color, className, style, ...rest }: DotProps) {
  const background = project ? `var(--c-${project})` : color;
  return (
    <span
      className={cx(s.dot, className)}
      data-tone={tone}
      style={background ? { background, ...style } : style}
      {...rest}
    />
  );
}
