import { defineConfig } from 'vite';
import { resolve } from 'node:path';

export default defineConfig(({ mode }) => {
  if (mode !== 'console' && mode !== 'auth') {
    throw new Error('Select the console or auth build mode');
  }
  return {
    build: {
      outDir: resolve(process.env.SIGNSTEAD_FRONTEND_OUT_DIR ?? 'dist', mode),
      rollupOptions: {
        input: resolve(`${mode}.html`),
        onwarn(warning, warn) {
          // These entry points render entirely in the browser. Radix marks its
          // client components for React Server Components consumers.
          if (warning.code === 'MODULE_LEVEL_DIRECTIVE'
            && warning.id?.includes('/node_modules/@radix-ui/')
            && warning.message.includes('"use client"')) return;
          warn(warning);
        },
      },
    }
  };
});
