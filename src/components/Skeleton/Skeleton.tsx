import type { CSSProperties } from 'react';
import { cx } from '../../lib/cx';
import s from './Skeleton.module.css';

/** Still placeholder block in the shape of the content that is loading (no pulse; see the house rules). */
export function Skeleton({ width, height = 16, className, style }: { width?: number | string; height?: number | string; className?: string; style?: CSSProperties }) {
  return <span className={cx(s.skeleton, className)} style={{ width, height, ...style }} aria-hidden="true" />;
}
