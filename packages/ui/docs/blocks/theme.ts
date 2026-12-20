import { useEffect, useState } from 'react';
import { addons } from 'storybook/preview-api';

/* Helpers for the token pages: they read every value from the live CSS, so what the page shows is
   what the stylesheet says, in whichever theme the toolbar picked. */

const THEMES: Record<string, 'light' | 'dark'> = { 라이트: 'light', 다크: 'dark' };

type Globals = Record<string, unknown> | undefined;
type PreviewGlobal = { __STORYBOOK_PREVIEW__?: { storyStoreValue?: { userGlobals?: { get?: () => Globals } } } };

function applyTheme(globals: Globals) {
  const name = typeof globals?.theme === 'string' && globals.theme ? globals.theme : '라이트';
  const value = THEMES[name];
  if (value) document.documentElement.setAttribute('data-theme', value);
}

/**
 * MDX pages render no story, so the toolbar's theme decorator never runs on them. This mirrors the
 * `theme` global onto <html data-theme> the same way, so docs pages follow the toolbar too.
 */
export function useThemeSync() {
  useEffect(() => {
    try {
      applyTheme((window as unknown as PreviewGlobal).__STORYBOOK_PREVIEW__?.storyStoreValue?.userGlobals?.get?.());
    } catch {
      /* the preview internals moved; the channel below still catches the next change */
    }
    const channel = addons.getChannel();
    const onGlobals = (e: { globals?: Globals }) => applyTheme(e?.globals);
    channel.on('globalsUpdated', onGlobals);
    channel.on('setGlobals', onGlobals);
    return () => {
      channel.off('globalsUpdated', onGlobals);
      channel.off('setGlobals', onGlobals);
    };
  }, []);
}

/** Changes whenever the effective light/dark side changes, so blocks can measure again. */
export function useThemeVersion(): number {
  const [version, setVersion] = useState(0);
  useEffect(() => {
    const bump = () => setVersion((n) => n + 1);
    const mo = new MutationObserver(bump);
    mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    mq.addEventListener('change', bump);
    // <ThemeSync> sits above the blocks, so its effect can set data-theme before this observer is
    // attached: measure once more now that it is listening.
    bump();
    return () => {
      mo.disconnect();
      mq.removeEventListener('change', bump);
    };
  }, []);
  return version;
}

/** 'light' or 'dark', as the page is drawn right now. */
export function currentScheme(): 'light' | 'dark' {
  const forced = document.documentElement.getAttribute('data-theme');
  if (forced === 'light' || forced === 'dark') return forced;
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

/** The computed value of a custom property on <html>, e.g. readVar('--fs-sm') → "13px". */
export function readVar(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

/** Split on commas that are not inside parentheses. */
export function splitTopLevel(input: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    if (ch === '(') depth++;
    else if (ch === ')') depth--;
    else if (ch === ',' && depth === 0) {
      parts.push(input.slice(start, i).trim());
      start = i + 1;
    }
  }
  parts.push(input.slice(start).trim());
  return parts;
}

/** The two sides of a `light-dark(a, b)` value, or null when the value is not one. */
export function lightDarkPair(value: string): { light: string; dark: string } | null {
  const v = value.trim();
  if (!v.startsWith('light-dark(') || !v.endsWith(')')) return null;
  const [light, dark] = splitTopLevel(v.slice('light-dark('.length, -1));
  return light && dark ? { light, dark } : null;
}

/** Replace every `light-dark(a, b)` inside a value (a shadow list, say) with the side in use. */
export function resolveLightDark(value: string, scheme: 'light' | 'dark'): string {
  let out = '';
  let i = 0;
  while (i < value.length) {
    const at = value.indexOf('light-dark(', i);
    if (at < 0) {
      out += value.slice(i);
      break;
    }
    out += value.slice(i, at);
    let depth = 0;
    let end = at + 'light-dark'.length;
    for (; end < value.length; end++) {
      if (value[end] === '(') depth++;
      else if (value[end] === ')') {
        depth--;
        if (depth === 0) break;
      }
    }
    const pair = lightDarkPair(value.slice(at, end + 1));
    out += pair ? (scheme === 'dark' ? pair.dark : pair.light) : value.slice(at, end + 1);
    i = end + 1;
  }
  return out.replace(/\s+/g, ' ').trim();
}

type Rgba = { r: number; g: number; b: number; a: number };

export function parseRgb(value: string): Rgba | null {
  const m = value.match(/rgba?\(\s*([\d.]+)[,\s]+([\d.]+)[,\s]+([\d.]+)(?:\s*[,/]\s*([\d.]+%?))?\s*\)/);
  if (!m) return null;
  const alpha = m[4] === undefined ? 1 : m[4].endsWith('%') ? parseFloat(m[4]) / 100 : parseFloat(m[4]);
  return { r: +m[1]!, g: +m[2]!, b: +m[3]!, a: alpha };
}

/** "rgb(13, 13, 13)" → "#0d0d0d"; translucent colours keep their rgba() form. */
export function formatColor(value: string): string {
  const c = parseRgb(value);
  if (!c) return value;
  if (c.a >= 1) return `#${[c.r, c.g, c.b].map((n) => Math.round(n).toString(16).padStart(2, '0')).join('')}`;
  return `rgba(${c.r}, ${c.g}, ${c.b}, ${+c.a.toFixed(3)})`;
}

function luminance({ r, g, b }: Rgba): number {
  const lin = (v: number) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

/** WCAG contrast of two opaque colours, e.g. 4.54. Null when either one is see-through. */
export function contrast(a: string, b: string): number | null {
  const x = parseRgb(a);
  const y = parseRgb(b);
  if (!x || !y || x.a < 1 || y.a < 1) return null;
  const [hi, lo] = [luminance(x), luminance(y)].sort((p, q) => q - p) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}
