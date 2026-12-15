import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { fileURLToPath } from 'node:url';

// Local preview of the Custom UI with a mocked bridge. Not used by Forge.
export default defineConfig({
  root: fileURLToPath(new URL('..', import.meta.url)),
  base: './',
  plugins: [react()],
  resolve: { alias: { '@forge/bridge': fileURLToPath(new URL('./bridge-mock.ts', import.meta.url)) } },
  build: { outDir: fileURLToPath(new URL('../../../dist/ui-preview', import.meta.url)), emptyOutDir: true },
});
