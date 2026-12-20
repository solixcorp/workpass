import { withThemeByDataAttribute } from '@storybook/addon-themes';
import type { Preview } from '@storybook/react-vite';
import '../src/styles/tokens.css';
import '../src/styles/base.css';
import './preview.css';
import { TooltipLayer } from '../src/components/Tooltip/Tooltip';
import { obeliskTheme } from './theme';

const preview: Preview = {
  tags: ['autodocs'],
  initialGlobals: { theme: '라이트' },
  parameters: {
    layout: 'centered',
    controls: { expanded: true, sort: 'requiredFirst' },
    backgrounds: { disabled: true },
    a11y: { test: 'todo' },
    docs: { theme: obeliskTheme, toc: true },
    options: {
      storySort: {
        order: ['개요', ['시작하기', '하우스 룰'], '토큰', ['색', '글자', '간격과 모서리', '높이와 그림자', '움직임', '아이콘'], '컴포넌트', '작업 화면'],
      },
    },
  },
  decorators: [
    withThemeByDataAttribute({
      themes: { 라이트: 'light', 다크: 'dark' },
      defaultTheme: '라이트',
      attributeName: 'data-theme',
      parentSelector: 'html',
    }),
    (Story) => (
      <>
        <Story />
        <TooltipLayer />
      </>
    ),
  ],
};

export default preview;
