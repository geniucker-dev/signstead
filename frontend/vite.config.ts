import { defineConfig } from 'vite';
import { resolve } from 'node:path';

export default defineConfig(({ mode }) => {
  if (mode !== 'console' && mode !== 'auth') {
    throw new Error('Select the console or auth build mode');
  }
  return {
    build: {
      outDir: `dist/${mode}`,
      rollupOptions: { input: resolve(`${mode}.html`) }
    }
  };
});
