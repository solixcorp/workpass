import { useId, useLayoutEffect, useState } from 'react';
import { Button, Icon, Switch } from '../../src';
import { Block } from './Layout';
import s from './docs.module.css';
import { readVar } from './theme';

function useVar(name: string): string {
  const [value, setValue] = useState('');
  useLayoutEffect(() => setValue(readVar(name)), [name]);
  return value;
}

/** A puck that moves across its track once per press, with the given timing, and then stops. */
function Demo({ duration, easing, slow, label }: { duration: string; easing: string; slow: boolean; label: string }) {
  const [at, setAt] = useState(false);
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 12, minWidth: 0 }}>
      <Button variant="outline" size="sm" onClick={() => setAt((v) => !v)} aria-label={`${label} 재생`}>
        <Icon name="play" size={14} /> 재생
      </Button>
      <div className={s.track} style={{ flex: 1 }}>
        <span
          className={s.puck}
          style={{
            left: at ? 'calc(100% - 28px)' : 4,
            transitionProperty: 'left',
            transitionDuration: slow ? `calc(var(${duration}) * 4)` : `var(${duration})`,
            transitionTimingFunction: `var(${easing})`,
          }}
        />
      </div>
    </div>
  );
}

function SlowToggle({ slow, setSlow }: { slow: boolean; setSlow: (v: boolean) => void }) {
  const id = useId();
  return (
    <div className={s.toolbar}>
      <span className={s.note}>재생을 누를 때마다 한 번 움직이고 멈춰요. 동작 줄이기를 켠 기기에서는 바로 끝나요.</span>
      <span className={s.check}>
        <Switch checked={slow} onChange={setSlow} aria-labelledby={id} />
        <span id={id}>4배 느리게 보기</span>
      </span>
    </div>
  );
}

const DURATIONS = [
  { token: '--dur-fast', easing: '--ease', role: '호버, 누름, 색 바꿈. 누르는 즉시 반응한다고 느껴지는 길이' },
  { token: '--dur', easing: '--ease-out', role: '메뉴, 팝오버, 토글, 작은 이동' },
  { token: '--dur-mid', easing: '--ease-out', role: '패널, 대화상자, 토스트, 레이아웃이 바뀔 때' },
  { token: '--dur-slow', easing: '--ease-out', role: '페이지 제목이 처음 나타날 때, 진행 막대가 차오를 때' },
];

function DurationRow({ token, easing, role, slow }: { token: string; easing: string; role: string; slow: boolean }) {
  const value = useVar(token);
  return (
    <div className={s.row}>
      <div className={s.rowLabel}>
        <span className={s.mono}>{token}</span>
        <span className={s.muted}>
          {value} · <code>{easing}</code>
        </span>
        <span className={s.note}>{role}</span>
      </div>
      <Demo duration={token} easing={easing} slow={slow} label={token} />
    </div>
  );
}

/** The four durations, each with a demo that plays once per press. */
export function Durations() {
  const [slow, setSlow] = useState(false);
  return (
    <Block>
      <SlowToggle slow={slow} setSlow={setSlow} />
      <div className={s.rows}>
        {DURATIONS.map((d) => (
          <DurationRow key={d.token} {...d} slow={slow} />
        ))}
      </div>
    </Block>
  );
}

/** The cubic-bezier as a small graph (time across, progress up). */
function Curve({ value }: { value: string }) {
  const m = value.match(/cubic-bezier\(([^)]+)\)/);
  const nums = m ? m[1]!.split(',').map((n) => parseFloat(n)) : null;
  const size = 56;
  const p = (x: number, y: number) => `${(x * size).toFixed(1)} ${(size - y * size).toFixed(1)}`;
  return (
    <svg className={s.curve} width={size + 2} height={size + 2} viewBox={`-1 -1 ${size + 2} ${size + 2}`} aria-hidden="true">
      <rect x={0} y={0} width={size} height={size} fill="none" stroke="var(--border)" />
      {nums && nums.length === 4 && (
        <path d={`M ${p(0, 0)} C ${p(nums[0]!, nums[1]!)} ${p(nums[2]!, nums[3]!)} ${p(1, 1)}`} fill="none" stroke="currentColor" strokeWidth={1.75} />
      )}
    </svg>
  );
}

const EASINGS = [
  { token: '--ease', role: '상태가 바뀔 때(색, 바탕, 테두리, 접고 펴기). 빨리 출발해서 부드럽게 멈춰요' },
  { token: '--ease-out', role: '나타날 때(메뉴, 대화상자, 토스트). 처음 움직임이 크고 끝이 길어요' },
  { token: '--ease-in-out', role: '양쪽이 다 부드러운 움직임. 스켈레톤이 숨 쉬는 곳에만 써요' },
  { token: '--ease-spring', role: '--ease-out의 다른 이름. 이름만 남았고 튀어 오르지 않아요' },
];

function EasingRow({ token, role, slow }: { token: string; role: string; slow: boolean }) {
  const value = useVar(token);
  return (
    <div className={s.row}>
      <div className={s.rowLabel}>
        <span className={s.mono}>{token}</span>
        <span className={s.pair}>{value}</span>
        <span className={s.note}>{role}</span>
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 16, minWidth: 0 }}>
        <Curve value={value} />
        <div style={{ flex: 1, minWidth: 0 }}>
          <Demo duration="--dur-slow" easing={token} slow={slow} label={token} />
        </div>
      </div>
    </div>
  );
}

/** The easings, drawn as curves and played at --dur-slow. */
export function Easings() {
  const [slow, setSlow] = useState(false);
  return (
    <Block>
      <SlowToggle slow={slow} setSlow={setSlow} />
      <div className={s.rows}>
        {EASINGS.map((e) => (
          <EasingRow key={e.token} {...e} slow={slow} />
        ))}
      </div>
    </Block>
  );
}
