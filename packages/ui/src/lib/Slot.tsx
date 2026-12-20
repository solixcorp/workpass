import { Children, cloneElement, isValidElement, type ReactNode, type Ref } from 'react';
import { cx } from './cx';

type AnyProps = Record<string, unknown>;

function composeRefs<T>(...refs: (Ref<T> | undefined)[]) {
  return (node: T | null) => {
    for (const r of refs) {
      if (typeof r === 'function') r(node);
      else if (r && typeof r === 'object') (r as { current: T | null }).current = node;
    }
  };
}

/**
 * `asChild` support: renders the single child element with the slot's props merged in, so a
 * component's look can go on another element (`<Button asChild><Link href="/all">…</Link></Button>`).
 * Classes are joined, styles merged, and event handlers both run (the child's first).
 */
export function Slot({ children, ...slotProps }: AnyProps & { children?: ReactNode }) {
  const child = Children.only(children);
  if (!isValidElement(child)) return null;
  const childProps = child.props as AnyProps;
  const merged: AnyProps = { ...slotProps, ...childProps };
  for (const key of Object.keys(slotProps)) {
    const a = slotProps[key];
    const b = childProps[key];
    if (key === 'className') merged.className = cx(a as string, b as string);
    else if (key === 'style') merged.style = { ...(a as object), ...(b as object) };
    else if (/^on[A-Z]/.test(key) && typeof a === 'function' && typeof b === 'function') {
      merged[key] = (...args: unknown[]) => {
        (b as (...x: unknown[]) => void)(...args);
        (a as (...x: unknown[]) => void)(...args);
      };
    } else if (key === 'ref' && a && b) merged.ref = composeRefs(a as Ref<unknown>, b as Ref<unknown>);
  }
  return cloneElement(child, merged);
}
