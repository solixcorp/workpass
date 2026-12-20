import type { StorybookConfig } from '@storybook/react-vite';
import type { PluginOption } from 'vite';

const config: StorybookConfig = {
  stories: ['../docs/**/*.mdx', '../src/**/*.stories.@(ts|tsx)'],
  addons: ['@storybook/addon-docs', '@storybook/addon-a11y', '@storybook/addon-themes'],
  framework: { name: '@storybook/react-vite', options: {} },
  staticDirs: ['./public'],
  core: { disableTelemetry: true, disableWhatsNewNotifications: true },
  features: { sidebarOnboardingChecklist: false, menuOnboardingChecklist: false },
  typescript: { reactDocgen: 'react-docgen-typescript' },
  // vite.config.ts is the library build; Storybook only wants its plugins and CSS Modules naming.
  viteFinal(config) {
    const keep = (p: PluginOption): boolean => !(p && typeof p === 'object' && 'name' in p && p.name === 'noon-ui:stylesheets');
    config.plugins = (config.plugins ?? []).flat().filter(keep);
    if (config.build) {
      delete config.build.lib;
      delete config.build.rolldownOptions;
      // Storybook writes the manager first and the preview into the same folder: never empty it.
      config.build.emptyOutDir = false;
    }
    return config;
  },
};

export default config;
