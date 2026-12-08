import tailwindcss from '@tailwindcss/postcss';
import react from '@vitejs/plugin-react';
import path from 'node:path';
import { defineConfig } from 'vite';

// `pnpm dev` serves the app on its own; /api is proxied to an API started
// with uvicorn (services/api), the way Caddy routes it in the stack.
const apiTarget = process.env.SLEEP_API_URL ?? 'http://127.0.0.1:8000';

export default defineConfig({
  css: { postcss: { plugins: [tailwindcss()] } },
  plugins: [react()],
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, '.'),
    },
  },
  server: {
    proxy: {
      '/api': {
        target: apiTarget,
        rewrite: (url) => url.replace(/^\/api/, ''),
      },
    },
  },
});
