import { addons } from 'storybook/manager-api';
import { obeliskTheme } from './theme';

addons.setConfig({ theme: obeliskTheme, sidebar: { showRoots: true } });
