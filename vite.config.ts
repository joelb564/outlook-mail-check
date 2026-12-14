import { defineConfig } from 'vitest/config';
import { withPolicy } from './site-policy';

export default defineConfig({
  base: './',
  // The security policy is added to the published page only; the development server needs live reloading.
  plugins: [{ name: 'panel-security-policy', apply: 'build', transformIndexHtml: (html) => withPolicy(html) }],
  build: {
    outDir: 'dist',
    modulePreload: { polyfill: false },
    rollupOptions: { input: { taskpane: 'taskpane.html' } },
  },
  test: {
    environment: 'happy-dom',
    include: ['tests/**/*.test.ts'],
  },
});
