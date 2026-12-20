/*
 * dissolve(): an element breaks into dust that drifts off, left to right, and its slot folds shut.
 * Obelisk's one flourish, for a permanent delete in 휴지통 (the house rules otherwise keep motion
 * calm). Like a chat app's "delete for everyone", but from the row's own pixels:
 *
 *   1. paint   the element is redrawn onto a canvas as it looks now: text glyph by glyph at the
 *              browser's own positions, backgrounds, borders, SVG icons and the strike line;
 *   2. sample  every 2px of that picture with ink in it becomes one particle;
 *   3. drift   particles leave in a sweep from the left edge, rising and spreading as they fade,
 *              on one fixed canvas over the page (pointer-events: none);
 *   4. fold    the element (now hidden) closes its height, then the promise resolves — remove the
 *              item from your state then.
 *
 * Elements outside the viewport skip the dust and only fold. With prefers-reduced-motion the element
 * just fades and folds. If the page can't be read back (a cross-origin image taints the canvas), it
 * fades too. Timing runs on timers, so the promise settles even in a background tab.
 */

export interface DissolveOptions {
  /** How long the dust takes to clear, in ms (default 900). */
  duration?: number;
  /** Fold the element's height away afterwards (default true). */
  collapse?: boolean;
  /** Between consecutive elements when dissolving several, in ms (default 45). */
  stagger?: number;
}

interface Particle {
  x: number;
  y: number;
  size: number;
  color: string;
  alpha: number;
  /** ms after the start when it lets go */
  delay: number;
  /** ms it takes to fade out once moving */
  life: number;
  /** px travelled over its life */
  dx: number;
  dy: number;
  /** sideways flutter */
  wobble: number;
  phase: number;
}

const MAX_PARTICLES = 7000;

/* ───────────────────────── timing */

function cssMs(name: string, fallback: number): number {
  if (typeof document === 'undefined') return fallback;
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  if (!v) return fallback;
  const n = parseFloat(v);
  if (Number.isNaN(n)) return fallback;
  return v.endsWith('ms') ? n : n * 1000;
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function reducedMotion(): boolean {
  return typeof matchMedia !== 'undefined' && matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/* ───────────────────────── 1. paint */

type Box = { left: number; top: number; right: number; bottom: number };
type Op = (ctx: CanvasRenderingContext2D) => void;

const transparent = (c: string) => !c || c === 'transparent' || /rgba\([^)]*,\s*0\)$/.test(c);

function intersect(a: Box, b: Box): Box {
  return { left: Math.max(a.left, b.left), top: Math.max(a.top, b.top), right: Math.min(a.right, b.right), bottom: Math.min(a.bottom, b.bottom) };
}

function radiusOf(cs: CSSStyleDeclaration, w: number, h: number): number {
  const r = cs.borderTopLeftRadius;
  if (r.endsWith('%')) return (Math.min(w, h) * parseFloat(r)) / 100;
  return Math.min(parseFloat(r) || 0, w / 2, h / 2);
}

function roundRect(ctx: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
  ctx.beginPath();
  if (r > 0 && typeof ctx.roundRect === 'function') ctx.roundRect(x, y, w, h, r);
  else ctx.rect(x, y, w, h);
}

function clipTo(ctx: CanvasRenderingContext2D, clip: Box) {
  ctx.beginPath();
  ctx.rect(clip.left, clip.top, clip.right - clip.left, clip.bottom - clip.top);
  ctx.clip();
}

const SVG_PROPS = ['fill', 'stroke', 'stroke-width', 'stroke-linecap', 'stroke-linejoin', 'stroke-dasharray', 'stroke-dashoffset', 'opacity', 'fill-opacity', 'stroke-opacity'];

/** An inline SVG as an image, with its computed paint baked in (CSS classes don't travel with it). */
async function svgImage(svg: SVGSVGElement, w: number, h: number): Promise<HTMLImageElement | null> {
  const clone = svg.cloneNode(true) as SVGSVGElement;
  const from = [svg, ...svg.querySelectorAll('*')];
  const to = [clone, ...clone.querySelectorAll('*')];
  from.forEach((node, i) => {
    const cs = getComputedStyle(node);
    const target = to[i] as SVGElement | undefined;
    if (!target) return;
    for (const p of SVG_PROPS) {
      const v = cs.getPropertyValue(p);
      if (v) target.style.setProperty(p, v);
    }
    target.style.setProperty('color', cs.color);
  });
  clone.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
  clone.setAttribute('width', String(w));
  clone.setAttribute('height', String(h));
  const img = new Image();
  img.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(new XMLSerializer().serializeToString(clone))}`;
  try {
    await img.decode();
    return img;
  } catch {
    return null;
  }
}

function sameOrigin(src: string): boolean {
  if (src.startsWith('data:') || src.startsWith('blob:')) return true;
  try {
    return new URL(src, location.href).origin === location.origin;
  } catch {
    return false;
  }
}

/** The ops that redraw `el` as it looks now, in paint order, in viewport coordinates. */
async function paintOps(el: Element, viewport: Box): Promise<Op[]> {
  const ops: Op[] = [];
  const pending: Promise<void>[] = [];

  const walk = (node: Element, parentAlpha: number, clip: Box) => {
    const cs = getComputedStyle(node);
    if (cs.display === 'none' || cs.visibility === 'hidden') return;
    const alpha = parentAlpha * parseFloat(cs.opacity || '1');
    if (alpha < 0.02) return;
    const r = node.getBoundingClientRect();
    const box: Box = { left: r.left, top: r.top, right: r.right, bottom: r.bottom };
    const inner = cs.overflowX !== 'visible' || cs.overflowY !== 'visible' ? intersect(clip, box) : clip;

    if (node instanceof SVGSVGElement) {
      const slot = ops.length;
      ops.push(() => {});
      pending.push(
        svgImage(node, r.width, r.height).then((img) => {
          if (img)
            ops[slot] = (ctx) => {
              ctx.save();
              clipTo(ctx, clip);
              ctx.globalAlpha = alpha;
              ctx.drawImage(img, r.left, r.top, r.width, r.height);
              ctx.restore();
            };
        }),
      );
      return;
    }

    if (node instanceof HTMLImageElement) {
      if (node.complete && node.naturalWidth && sameOrigin(node.currentSrc || node.src)) {
        const rad = radiusOf(cs, r.width, r.height);
        ops.push((ctx) => {
          ctx.save();
          clipTo(ctx, clip);
          roundRect(ctx, r.left, r.top, r.width, r.height, rad);
          ctx.clip();
          ctx.globalAlpha = alpha;
          ctx.drawImage(node, r.left, r.top, r.width, r.height);
          ctx.restore();
        });
      }
      return;
    }

    // the box: background, then a uniform border
    if (r.width > 0 && r.height > 0) {
      const rad = radiusOf(cs, r.width, r.height);
      const bg = cs.backgroundColor;
      if (!transparent(bg)) {
        ops.push((ctx) => {
          ctx.save();
          clipTo(ctx, clip);
          ctx.globalAlpha = alpha;
          ctx.fillStyle = bg;
          roundRect(ctx, r.left, r.top, r.width, r.height, rad);
          ctx.fill();
          ctx.restore();
        });
      }
      const bw = parseFloat(cs.borderTopWidth) || 0;
      if (bw > 0 && cs.borderTopStyle !== 'none' && !transparent(cs.borderTopColor)) {
        const color = cs.borderTopColor;
        ops.push((ctx) => {
          ctx.save();
          clipTo(ctx, clip);
          ctx.globalAlpha = alpha;
          ctx.strokeStyle = color;
          ctx.lineWidth = bw;
          roundRect(ctx, r.left + bw / 2, r.top + bw / 2, r.width - bw, r.height - bw, Math.max(0, rad - bw / 2));
          ctx.stroke();
          ctx.restore();
        });
      }
    }

    // a drawn line in the background (TaskRow's strike): one band across each line box
    const image = cs.backgroundImage;
    if (image.startsWith('linear-gradient')) {
      const color = image.match(/rgba?\([^)]*\)/)?.[0];
      const [sw, sh] = cs.backgroundSize.split(' ');
      const thick = parseFloat(sh ?? '') || 0;
      const shown = sw?.endsWith('%') ? parseFloat(sw) > 0 : (parseFloat(sw ?? '') || 0) > 0;
      if (color && thick > 0 && thick < 6 && shown) {
        const py = cs.backgroundPositionY.endsWith('%') ? parseFloat(cs.backgroundPositionY) / 100 : 0.5;
        const lines = [...node.getClientRects()];
        ops.push((ctx) => {
          ctx.save();
          clipTo(ctx, inner);
          ctx.globalAlpha = alpha;
          ctx.fillStyle = color;
          for (const f of lines) ctx.fillRect(f.left, f.top + (f.height - thick) * py, f.width, thick);
          ctx.restore();
        });
      }
    }

    // its own text, glyph by glyph where the browser put each one
    const font = `${cs.fontStyle} ${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`;
    for (const child of node.childNodes) {
      if (child.nodeType !== Node.TEXT_NODE || !child.textContent?.trim()) continue;
      const text = child.textContent;
      const glyphs: { ch: string; left: number; top: number }[] = [];
      const range = document.createRange();
      let i = 0;
      for (const ch of text) {
        const n = ch.length;
        if (ch.trim()) {
          range.setStart(child, i);
          range.setEnd(child, i + n);
          const g = range.getClientRects()[0];
          // past the ellipsis or outside a clipping box: not on screen
          if (g && g.width > 0 && g.left + g.width / 2 >= inner.left && g.left + g.width / 2 <= inner.right && g.top < inner.bottom && g.bottom > inner.top) {
            glyphs.push({ ch, left: g.left, top: g.top });
          }
        }
        i += n;
      }
      if (!glyphs.length) continue;
      const color = cs.color;
      ops.push((ctx) => {
        ctx.save();
        clipTo(ctx, inner);
        ctx.globalAlpha = alpha;
        ctx.font = font;
        ctx.fillStyle = color;
        ctx.textBaseline = 'alphabetic';
        for (const g of glyphs) {
          const m = ctx.measureText(g.ch);
          const ascent = m.fontBoundingBoxAscent || m.actualBoundingBoxAscent;
          ctx.fillText(g.ch, g.left, g.top + ascent);
        }
        ctx.restore();
      });
    }

    for (const child of node.children) walk(child, alpha, inner);
  };

  walk(el, 1, viewport);
  await Promise.all(pending);
  return ops;
}

/* ───────────────────────── 2. sample */

/** The element as painted (crisp, device pixels), shown where the dust has not let go yet. */
interface Snapshot {
  canvas: HTMLCanvasElement;
  dpr: number;
  /** viewport box the canvas covers */
  left: number;
  top: number;
  width: number;
  height: number;
  /** the sweep: from the element's left edge to its right edge over `sweep` ms */
  edge: number;
  span: number;
  sweep: number;
}

async function particlesOf(el: Element, duration: number): Promise<{ particles: Particle[]; snap: Snapshot | null } | null> {
  const r = el.getBoundingClientRect();
  const viewport: Box = { left: 0, top: 0, right: innerWidth, bottom: innerHeight };
  const vis = intersect(viewport, { left: r.left, top: r.top, right: r.right, bottom: r.bottom });
  if (vis.right <= vis.left || vis.bottom <= vis.top) return { particles: [], snap: null };

  const dpr = Math.min(devicePixelRatio || 1, 2);
  const w = Math.ceil(vis.right - vis.left);
  const h = Math.ceil(vis.bottom - vis.top);
  const canvas = document.createElement('canvas');
  canvas.width = Math.ceil(w * dpr);
  canvas.height = Math.ceil(h * dpr);
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  if (!ctx) return null;
  ctx.scale(dpr, dpr);
  ctx.translate(-vis.left, -vis.top);

  const ops = await paintOps(el, vis);
  for (const op of ops) op(ctx);

  let data: Uint8ClampedArray;
  try {
    data = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
  } catch {
    return null; // tainted
  }

  // 2 CSS px per particle; coarser when the element is large
  let cell = 2;
  const inked = () => {
    let n = 0;
    const s = Math.max(1, Math.round(cell * dpr));
    for (let y = 0; y < canvas.height; y += s) for (let x = 0; x < canvas.width; x += s) if (data[(y * canvas.width + x) * 4 + 3]! > 40) n++;
    return n;
  };
  while (inked() > MAX_PARTICLES && cell < 8) cell += 1;

  const step = Math.max(1, Math.round(cell * dpr));
  const out: Particle[] = [];
  const sweep = duration * 0.42;
  for (let y = 0; y < canvas.height; y += step) {
    for (let x = 0; x < canvas.width; x += step) {
      const k = (y * canvas.width + x) * 4;
      const a = data[k + 3]!;
      if (a <= 40) continue;
      const px = vis.left + x / dpr;
      const py = vis.top + y / dpr;
      const along = (px - r.left) / Math.max(1, r.width);
      const life = duration * (0.38 + Math.random() * 0.24);
      out.push({
        x: px,
        y: py,
        size: cell,
        color: `rgb(${data[k]},${data[k + 1]},${data[k + 2]})`,
        alpha: a / 255,
        delay: along * sweep + Math.random() * duration * 0.06,
        life,
        // up and away, leaning right, some scatter
        dx: (Math.random() * 1.6 - 0.35) * 46,
        dy: -(14 + Math.random() * 52),
        wobble: 2 + Math.random() * 5,
        phase: Math.random() * Math.PI * 2,
      });
    }
  }
  const snap: Snapshot = { canvas, dpr, left: vis.left, top: vis.top, width: w, height: h, edge: r.left, span: Math.max(1, r.width), sweep };
  return { particles: out, snap };
}

/* ───────────────────────── 3. drift (one canvas for every dissolve on the page) */

const field = {
  canvas: null as HTMLCanvasElement | null,
  batches: [] as { start: number; particles: Particle[]; snap: Snapshot | null; end: number }[],
  raf: 0,
};

function ensureCanvas(): CanvasRenderingContext2D | null {
  const dpr = Math.min(devicePixelRatio || 1, 2);
  if (!field.canvas) {
    const c = document.createElement('canvas');
    c.setAttribute('aria-hidden', 'true');
    c.style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh;pointer-events:none;z-index:2147483000';
    document.body.appendChild(c);
    field.canvas = c;
  }
  const c = field.canvas;
  const w = Math.ceil(innerWidth * dpr);
  const h = Math.ceil(innerHeight * dpr);
  if (c.width !== w || c.height !== h) {
    c.width = w;
    c.height = h;
  }
  const ctx = c.getContext('2d');
  ctx?.setTransform(dpr, 0, 0, dpr, 0, 0);
  return ctx;
}

function drawFrame(now: number): boolean {
  const ctx = ensureCanvas();
  if (!ctx) return false;
  ctx.clearRect(0, 0, innerWidth, innerHeight);
  let alive = false;
  for (const b of field.batches) {
    const t = now - b.start;
    // Ahead of the sweep the element is still whole: draw its own crisp picture there.
    let front = -Infinity;
    if (b.snap) {
      const sn = b.snap;
      front = sn.edge + (Math.max(0, t) / sn.sweep) * sn.span;
      const from = Math.max(sn.left, front);
      if (from < sn.left + sn.width) {
        alive = true;
        const sx = (from - sn.left) * sn.dpr;
        ctx.globalAlpha = 1;
        ctx.drawImage(sn.canvas, sx, 0, sn.canvas.width - sx, sn.canvas.height, from, sn.top, sn.left + sn.width - from, sn.height);
      }
    }
    for (const p of b.particles) {
      const u = (t - p.delay) / p.life;
      if (u >= 1) continue;
      alive = true;
      if (u <= 0) {
        // not let go yet: the picture covers it, unless the sweep already passed (its jitter)
        if (p.x >= front) continue;
        ctx.globalAlpha = p.alpha;
        ctx.fillStyle = p.color;
        ctx.fillRect(p.x, p.y, p.size, p.size);
        continue;
      }
      const go = 1 - (1 - u) * (1 - u); // ease-out
      const x = p.x + p.dx * go + Math.sin(p.phase + u * 6) * p.wobble * u;
      const y = p.y + p.dy * go;
      const s = p.size * (1 - u * 0.55);
      ctx.globalAlpha = p.alpha * (1 - u) * (1 - u * 0.4);
      ctx.fillStyle = p.color;
      ctx.fillRect(x, y, s, s);
    }
  }
  ctx.globalAlpha = 1;
  return alive;
}

function tick() {
  const now = performance.now();
  field.batches = field.batches.filter((b) => now < b.end);
  const alive = drawFrame(now);
  if (alive || field.batches.length) field.raf = requestAnimationFrame(tick);
  else stopField();
}

function stopField() {
  cancelAnimationFrame(field.raf);
  field.raf = 0;
  field.batches = [];
  field.canvas?.remove();
  field.canvas = null;
}

function launch(particles: Particle[], snap: Snapshot | null, startAt: number) {
  let last = snap ? snap.sweep : 0;
  for (const p of particles) last = Math.max(last, p.delay + p.life);
  const end = startAt + last + 32;
  field.batches.push({ start: startAt, particles, snap, end });
  drawFrame(performance.now()); // the picture is on screen before the element hides
  if (!field.raf) field.raf = requestAnimationFrame(tick);
  // a background tab gets no frames: clear the canvas on a timer too
  setTimeout(() => {
    if (!field.batches.some((b) => performance.now() < b.end)) stopField();
  }, end - performance.now() + 50);
}

/* ───────────────────────── 4. fold */

async function fold(el: HTMLElement, ms: number) {
  const h = el.getBoundingClientRect().height;
  const s = el.style;
  s.boxSizing = 'border-box';
  s.height = `${h}px`;
  s.overflow = 'hidden';
  void el.offsetHeight;
  const ease = 'cubic-bezier(0.2, 0, 0, 1)';
  s.transition = ['height', 'padding-top', 'padding-bottom', 'margin-top', 'margin-bottom', 'opacity'].map((p) => `${p} ${ms}ms ${ease}`).join(', ');
  s.height = '0px';
  s.paddingTop = '0px';
  s.paddingBottom = '0px';
  s.marginTop = '0px';
  s.marginBottom = '0px';
  await sleep(ms + 20);
}

/* ───────────────────────── public */

/**
 * Break one element (or several, a beat apart) into drifting dust, then fold its space shut.
 * Resolves once the space is closed; remove the item from your state then. The dust may still be
 * settling over the page for a moment after.
 */
export async function dissolve(target: Element | Element[], options: DissolveOptions = {}): Promise<void> {
  if (typeof document === 'undefined') return;
  const els = (Array.isArray(target) ? target : [target]).filter((e): e is HTMLElement => e instanceof HTMLElement && e.isConnected);
  if (!els.length) return;
  const duration = options.duration ?? 900;
  const collapse = options.collapse ?? true;
  const stagger = options.stagger ?? 45;
  const foldMs = cssMs('--dur-mid', 260);

  if (reducedMotion()) {
    for (const el of els) {
      el.style.transition = `opacity ${cssMs('--dur-fast', 120)}ms ease`;
      el.style.opacity = '0';
    }
    await sleep(cssMs('--dur-fast', 120));
    if (collapse) await Promise.all(els.map((el) => fold(el, foldMs)));
    return;
  }

  // Read every picture first, while all of them are still on screen.
  const sets = await Promise.all(els.map((el) => particlesOf(el, duration).catch(() => null)));
  const t0 = performance.now();
  const spread = Math.min(stagger * (els.length - 1), duration * 0.5);
  const gap = els.length > 1 ? spread / (els.length - 1) : 0;

  await Promise.all(
    els.map(async (el, i) => {
      const wait = i * gap;
      if (wait) await sleep(wait);
      const set = sets[i];
      if (!set) {
        // couldn't read it back: a plain fade
        el.style.transition = `opacity ${cssMs('--dur', 180)}ms ease`;
        el.style.opacity = '0';
      } else if (set.particles.length) {
        launch(set.particles, set.snap, t0 + wait);
        el.style.visibility = 'hidden';
      } else {
        el.style.visibility = 'hidden';
      }
      // fold once most of the dust has let go
      await sleep(duration * 0.45);
      if (collapse) await fold(el, foldMs);
    }),
  );
}
