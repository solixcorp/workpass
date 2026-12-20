import type { Meta, StoryObj } from '@storybook/react-vite';
import { useState } from 'react';
import { fn } from 'storybook/test';
import { Icon } from '../../icons/Icon';
import { Button } from '../Button/Button';
import { Field, HelpText, Label } from '../Field/Field';
import { Input, Select } from '../Input/Input';
import { ConfirmModal, Modal, ModalOverlay, ModalSurface } from './Modal';

/** Open dialogs cover the page, so stories that start open render in their own frame in the docs. */
const inFrame = { docs: { story: { inline: false, height: '560px' } } };

function TaskForm() {
  return (
    <div style={{ display: 'grid', gap: 16 }}>
      <Field>
        <Label htmlFor="m-title">작업 이름</Label>
        <Input id="m-title" defaultValue="디자인 시안" autoFocus />
      </Field>
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <Field>
          <Label htmlFor="m-project">프로젝트</Label>
          <Select id="m-project" defaultValue="launch">
            <option value="launch">제품 런칭</option>
            <option value="interview">고객 인터뷰</option>
          </Select>
        </Field>
        <Field>
          <Label htmlFor="m-due">마감</Label>
          <Input id="m-due" type="date" defaultValue="2026-11-28" />
        </Field>
      </div>
      <HelpText>마감을 정하면 뒤에 이어진 작업의 날짜도 다시 계산해요.</HelpText>
    </div>
  );
}

const meta = {
  title: '컴포넌트/Modal',
  component: Modal,
  args: {
    open: true,
    onClose: fn(),
    title: '새 작업',
    children: null,
  },
  argTypes: {
    children: { control: false },
    footer: { control: false },
    icon: { control: false },
  },
  render: function Render(args) {
    const [open, setOpen] = useState(false);
    const close = () => {
      setOpen(false);
      args.onClose();
    };
    return (
      <>
        <Button variant="primary" onClick={() => setOpen(true)}>
          <Icon name="plus" /> 새 작업
        </Button>
        <Modal
          {...args}
          open={open}
          onClose={close}
          footer={
            <>
              <Button variant="outline" onClick={close}>
                취소
              </Button>
              <Button variant="primary" onClick={close}>
                만들기
              </Button>
            </>
          }
        >
          <TaskForm />
        </Modal>
      </>
    );
  },
  parameters: {
    docs: {
      description: {
        component:
          '화면 위에 뜨는 대화상자. 납작한 어두운 배경 위에 20px 모서리 상자가 올라오고, Esc나 배경을 누르면 닫힙니다. 휴대폰 폭에서는 아래에서 올라오는 시트가 됩니다. 열리면 포커스가 안으로 들어가고(`autoFocus`가 있는 입력칸이 먼저), Tab은 대화상자 안에서만 돌며, 닫으면 연 버튼으로 돌아갑니다. 바닥줄의 주요 동작은 맨 오른쪽에 하나만 둡니다. 되돌릴 수 없는 일을 묻는 대화상자는 `ConfirmModal`을 씁니다. 그 자리에서 고를 수 있는 짧은 선택(날짜, 프로젝트)은 Popover를 쓰고, 결과 알림에는 쓰지 않습니다.',
      },
    },
  },
} satisfies Meta<typeof Modal>;

export default meta;
type Story = StoryObj<typeof meta>;

export const WithTrigger: Story = { name: '버튼으로 열기' };

export const Open: Story = {
  name: '열린 상태',
  render: (args) => (
    <Modal
      {...args}
      description="11월 28일 (토)까지 끝낼 작업을 추가해요."
      footer={
        <>
          <Button variant="outline" onClick={args.onClose}>
            취소
          </Button>
          <Button variant="primary" onClick={args.onClose}>
            만들기
          </Button>
        </>
      }
    >
      <TaskForm />
    </Modal>
  ),
  parameters: inFrame,
};

export const NoTitle: Story = {
  name: '제목 없이',
  args: { title: undefined, 'aria-label': '단축키', width: 420 },
  render: (args) => (
    <Modal {...args}>
      <div style={{ display: 'grid', gap: 8, fontSize: 'var(--fs-base)' }}>
        <span style={{ fontWeight: 600 }}>단축키</span>
        <span style={{ color: 'var(--text-2)' }}>
          새 작업 <kbd>N</kbd> · 하루 미루기 <kbd>D</kbd> · 휴지통으로 <kbd>Delete</kbd>
        </span>
      </div>
    </Modal>
  ),
  parameters: {
    ...inFrame,
    docs: {
      ...inFrame.docs,
      description: { story: '제목이 없으면 머리줄과 닫기 버튼도 없어요. 이때는 `aria-label`로 이름을 줍니다.' },
    },
  },
};

export const LongContent: Story = {
  name: '긴 내용',
  args: { title: '데이터 이전 안내', width: 480 },
  render: (args) => (
    <Modal
      {...args}
      footer={
        <Button variant="primary" onClick={args.onClose}>
          확인
        </Button>
      }
    >
      <div style={{ display: 'grid', gap: 12, fontSize: 'var(--fs-base)', lineHeight: 1.6, color: 'var(--text-2)' }}>
        {Array.from({ length: 8 }, (_, i) => (
          <p key={i}>
            {i + 1}. 작업, 프로젝트, 시간 기록, 휴지통에 있는 항목까지 모두 새 서버로 옮겨요. 옮기는 동안에도 지금 서버에서 계속 일할 수 있고, 끝나면
            바뀐 내용만 한 번 더 맞춰요.
          </p>
        ))}
      </div>
    </Modal>
  ),
  parameters: {
    ...inFrame,
    docs: { ...inFrame.docs, description: { story: '본문이 길면 머리줄과 바닥줄은 그대로 두고 본문만 스크롤돼요.' } },
  },
};

export const Confirm: Story = {
  name: 'ConfirmModal',
  render: function Render() {
    const [open, setOpen] = useState(false);
    const onConfirm = fn();
    return (
      <>
        <Button variant="dangerGhost" onClick={() => setOpen(true)}>
          <Icon name="trash" /> 프로젝트 삭제
        </Button>
        <ConfirmModal
          open={open}
          title={'"제품 런칭" 프로젝트를 지울까요?'}
          body="작업 30개가 함께 휴지통으로 옮겨져요. 30일 안에는 휴지통에서 되살릴 수 있어요."
          confirmLabel="삭제"
          onConfirm={onConfirm}
          onClose={() => setOpen(false)}
        />
      </>
    );
  },
  parameters: {
    docs: {
      description: { story: '빨간 확인 버튼에 먼저 초점이 가요. 무엇이 어떻게 되는지, 되돌릴 수 있는지 본문에 적어 줍니다.' },
    },
  },
};

export const ConfirmOpen: Story = {
  name: 'ConfirmModal (열린 상태)',
  render: (args) => (
    <ConfirmModal
      open
      title="작업 3개를 영구 삭제할까요?"
      body="휴지통에서 지우면 되살릴 수 없어요."
      confirmLabel="영구 삭제"
      onConfirm={fn()}
      onClose={args.onClose}
    />
  ),
  parameters: inFrame,
};

export const Parts: Story = {
  name: 'ModalOverlay · ModalSurface',
  render: () => (
    <ModalOverlay>
      <ModalSurface style={{ maxWidth: 520, padding: 8 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, height: 'var(--control-lg)', padding: '0 12px' }}>
          <Icon name="search" style={{ color: 'var(--text-3)' }} />
          <span style={{ color: 'var(--text-3)', fontSize: 'var(--fs-lg)' }}>작업, 프로젝트, 명령 검색</span>
        </div>
      </ModalSurface>
    </ModalOverlay>
  ),
  parameters: {
    ...inFrame,
    docs: {
      ...inFrame.docs,
      description: { story: '명령 팔레트처럼 스스로 열고 닫는 대화상자는 배경과 상자만 가져다 씁니다. Esc와 초점 처리는 직접 합니다.' },
    },
  },
};
