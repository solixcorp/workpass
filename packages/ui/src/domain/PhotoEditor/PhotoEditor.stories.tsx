import type { Meta, StoryObj } from '@storybook/react-vite';
import { useEffect, useState } from 'react';
import { fn } from 'storybook/test';
import { Button } from '../../components/Button/Button';
import { PhotoEditor, type PhotoEditorProps } from './PhotoEditor';

type Sample = 'landscape' | 'portrait' | 'broken';

/** Draws a stand-in photo on a canvas (no network): a head and shoulders on a flat backdrop. */
function useSamplePhoto(kind: Sample): File | null {
  const [file, setFile] = useState<File | null>(null);
  useEffect(() => {
    if (kind === 'broken') {
      setFile(new File([new Uint8Array([0, 1, 2, 3])], '손상된 사진.jpg', { type: 'image/jpeg' }));
      return;
    }
    const [w, h] = kind === 'landscape' ? [960, 640] : [600, 900];
    const c = document.createElement('canvas');
    c.width = w;
    c.height = h;
    const ctx = c.getContext('2d')!;
    ctx.fillStyle = '#d9d2c3';
    ctx.fillRect(0, 0, w, h);
    ctx.fillStyle = '#b9ae98';
    ctx.fillRect(0, h * 0.72, w, h * 0.28);
    const cx = w / 2;
    const r = Math.min(w, h) * 0.17;
    ctx.fillStyle = '#3b4a5a';
    ctx.beginPath();
    ctx.ellipse(cx, h * 0.5 + r * 2.4, r * 2, r * 1.6, 0, Math.PI, 0);
    ctx.fill();
    ctx.fillStyle = '#e6c2a2';
    ctx.beginPath();
    ctx.arc(cx, h * 0.5, r, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = '#2b2622';
    ctx.beginPath();
    ctx.arc(cx, h * 0.5 - r * 0.25, r * 1.02, Math.PI * 1.05, Math.PI * 1.95);
    ctx.fill();
    c.toBlob((blob) => blob && setFile(new File([blob], '프로필.png', { type: 'image/png' })), 'image/png');
  }, [kind]);
  return file;
}

/** Opens the editor on a generated photo; 사진 바꾸기 opens it again after it closes. */
function Demo({ sample, ...args }: PhotoEditorProps & { sample: Sample }) {
  const photo = useSamplePhoto(sample);
  const [open, setOpen] = useState(true);
  return (
    <>
      <Button variant="outline" onClick={() => setOpen(true)}>
        사진 바꾸기
      </Button>
      <PhotoEditor
        {...args}
        file={open ? photo : null}
        onClose={() => {
          args.onClose();
          setOpen(false);
        }}
        onSave={async (blob) => {
          await args.onSave(blob);
          setOpen(false);
        }}
      />
    </>
  );
}

const meta = {
  title: '작업 화면/PhotoEditor',
  component: PhotoEditor,
  args: {
    file: null,
    title: '프로필 사진',
    description: '사이드바와 작업 목록에서 이 사진이 보여요.',
    onClose: fn(),
    onPickAnother: fn(),
    onReplace: fn(),
    onSave: fn(() => new Promise<void>((resolve) => setTimeout(resolve, 600))),
    onError: fn(),
  },
  parameters: {
    layout: 'centered',
    docs: {
      story: { inline: false, iframeHeight: 720 },
      description: {
        component:
          '사진을 원 모양으로 자르는 편집기입니다. 끌어서 위치를 맞추고, 두 손가락이나 스크롤, 슬라이더로 확대합니다. 다른 사진을 끌어다 놓거나 붙여 넣으면 바뀝니다. 256px 정사각형(WebP, 안 되면 PNG나 JPEG)을 `onSave`로 넘기고, 열 수 없거나 저장하지 못하면 `onError`로 문구를 넘깁니다(토스트에 연결하세요). 사각형 이미지나 문서 첨부에는 쓰지 마세요.',
      },
    },
  },
  render: (args) => <Demo {...args} sample="landscape" />,
} satisfies Meta<typeof PhotoEditor>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Landscape: Story = { name: '가로 사진' };

export const Portrait: Story = {
  name: '세로 사진 · 조직 사진',
  args: { title: '조직 사진', description: '에이컴퍼니 멤버 모두에게 이 사진이 보여요.' },
  render: (args) => <Demo {...args} sample="portrait" />,
};

export const SlowSave: Story = {
  name: '저장이 오래 걸릴 때',
  args: { onSave: fn(() => new Promise<void>((resolve) => setTimeout(resolve, 4000))) },
};

export const Broken: Story = {
  name: '열 수 없는 사진',
  parameters: {
    docs: { description: { story: '읽을 수 없는 파일이면 `onError`에 문구를 넘기고 바로 닫힙니다.' } },
  },
  render: (args) => <Demo {...args} sample="broken" />,
};
