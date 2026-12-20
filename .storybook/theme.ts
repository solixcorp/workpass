import { create } from 'storybook/theming/create';

const font =
  "ui-sans-serif, -apple-system, BlinkMacSystemFont, 'Pretendard Variable', Pretendard, 'Apple SD Gothic Neo', 'Noto Sans KR', 'Segoe UI', Roboto, sans-serif";

/** Storybook's own chrome in Obelisk's look: pure white, ink primary, hairlines. */
export const obeliskTheme = create({
  base: 'light',
  brandTitle: 'Noon',
  brandImage: './noon-wordmark.svg',
  brandTarget: '_self',
  colorPrimary: '#0d0d0d',
  colorSecondary: '#0d0d0d',
  appBg: '#ffffff',
  appContentBg: '#ffffff',
  appPreviewBg: '#ffffff',
  appBorderColor: 'rgba(0, 0, 0, 0.08)',
  appBorderRadius: 10,
  fontBase: font,
  fontCode: "ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace",
  textColor: '#0d0d0d',
  textMutedColor: '#767676',
  textInverseColor: '#ffffff',
  barTextColor: '#4f4f4f',
  barSelectedColor: '#0d0d0d',
  barHoverColor: '#0d0d0d',
  barBg: '#ffffff',
  inputBg: '#ffffff',
  inputBorder: 'rgba(0, 0, 0, 0.13)',
  inputTextColor: '#0d0d0d',
  inputBorderRadius: 10,
});
