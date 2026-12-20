import { useState, type CSSProperties, type ReactNode } from 'react';
import { Badge, Card, CardDescription, CardHeader, CardTitle, Chip, Dot, Heading, Icon } from '../../src';

/* The "don't" half of the house-rules page: small, labelled samples of what the library never does.
   They are drawn with inline styles on purpose, since no component can produce them. */

const caption: CSSProperties = { fontSize: 'var(--fs-sm)', color: 'var(--text-2)' };

export function ProjectCard({ style }: { style?: CSSProperties }) {
  return (
    <Card style={{ width: 240, ...style }}>
      <CardHeader style={{ paddingBottom: 20 }}>
        <CardTitle>
          <Dot project="blue" /> 제품 런칭
        </CardTitle>
        <CardDescription>남은 작업 12개</CardDescription>
      </CardHeader>
    </Card>
  );
}

/** A white card on a grey page base. */
export function GreyBase() {
  return (
    <div style={{ padding: 16, borderRadius: 'var(--radius-lg)', background: 'var(--surface-3)' }}>
      <ProjectCard style={{ border: 0 }} />
    </div>
  );
}

/** A resting card lifted off the page with a drop shadow. */
export function ShadowedCard() {
  return <ProjectCard style={{ border: 0, boxShadow: 'var(--shadow-xl)' }} />;
}

/** A coloured stripe on the edge of a card. */
export function StripeCard() {
  return <ProjectCard style={{ borderLeft: '4px solid var(--danger)' }} />;
}

/** A pill with a status dot inside. */
export function PillDot({ tone, children }: { tone: 'danger' | 'warn' | 'ok' | 'info'; children: ReactNode }) {
  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 6,
        height: 24,
        padding: '0 10px',
        borderRadius: 'var(--radius-full)',
        background: `var(--${tone}-soft)`,
        color: `var(--${tone}-text)`,
        fontSize: 'var(--fs-xs)',
        fontWeight: 500,
      }}
    >
      <Dot tone={tone} /> {children}
    </span>
  );
}

/** A gradient, glowing violet "AI" button with a sparkle. */
export function SparkleButton() {
  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 8,
        height: 'var(--control)',
        padding: '0 16px',
        borderRadius: 'var(--radius-full)',
        background: 'linear-gradient(135deg, var(--c-violet), var(--c-pink))',
        color: '#fff',
        fontSize: 'var(--fs-sm)',
        fontWeight: 600,
        boxShadow: '0 0 24px var(--c-violet-bg), 0 0 0 1px var(--c-violet-bg)',
      }}
    >
      ✦ AI로 일정 짜기
    </span>
  );
}

/** An icon tile and an all-caps tracked-out kicker above a heading. */
export function IconTileHeading() {
  return (
    <div style={{ display: 'grid', gap: 10, justifyItems: 'start' }}>
      <span
        style={{
          display: 'grid',
          placeItems: 'center',
          width: 44,
          height: 44,
          borderRadius: 'var(--radius)',
          background: 'var(--info-soft)',
          color: 'var(--info)',
        }}
      >
        <Icon name="ripple" size={22} />
      </span>
      <span style={{ fontSize: 'var(--fs-2xs)', fontWeight: 600, letterSpacing: '0.14em', textTransform: 'uppercase', color: 'var(--text-3)' }}>
        Impact overview
      </span>
      <Heading>지금 밀리고 있는 일정</Heading>
    </div>
  );
}

/** Rainbow badges whose colours mean nothing. */
export function RainbowTags() {
  return (
    <>
      <Badge tone="info">디자인</Badge>
      <Badge tone="ok">마케팅</Badge>
      <Badge tone="warn">개발</Badge>
      <Badge tone="danger">운영</Badge>
    </>
  );
}

/** Neutral team chips next to the one badge that means something. */
export function NeutralTags() {
  return (
    <>
      <Chip>디자인</Chip>
      <Chip>마케팅</Chip>
      <Badge tone="danger">2일 지남</Badge>
    </>
  );
}

/** Hover a card: it tints (do) or it jumps up with a shadow (don't). */
export function HoverCard({ lift }: { lift?: boolean }) {
  const [hover, setHover] = useState(false);
  const style: CSSProperties = lift
    ? {
        transform: hover ? 'translateY(-6px) scale(1.02)' : 'none',
        boxShadow: hover ? 'var(--shadow-xl)' : 'none',
        transition: 'transform 0.5s cubic-bezier(0.34, 1.56, 0.64, 1), box-shadow 0.5s',
      }
    : {
        background: hover ? 'var(--tint)' : 'var(--card-bg)',
        borderColor: hover ? 'var(--border-strong)' : 'var(--border)',
        transition: 'background-color var(--dur-fast) var(--ease), border-color var(--dur-fast) var(--ease)',
      };
  return (
    <div onMouseEnter={() => setHover(true)} onMouseLeave={() => setHover(false)} style={{ display: 'grid', gap: 8, justifyItems: 'center' }}>
      <ProjectCard style={style} />
      <span style={caption}>마우스를 올려 보세요</span>
    </div>
  );
}

/** A line of copy as it would appear in the app (a toast-like strip). */
export function Copy({ children }: { children: ReactNode }) {
  return (
    <span
      style={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 8,
        minHeight: 'var(--control)',
        padding: '6px 14px',
        borderRadius: 'var(--radius)',
        background: 'var(--primary)',
        color: 'var(--on-primary)',
        fontSize: 'var(--fs-sm)',
        lineHeight: 1.45,
        maxWidth: 300,
      }}
    >
      {children}
    </span>
  );
}
