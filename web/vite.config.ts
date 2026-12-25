import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// Port of the dev mock (npm run mock) or of a real `wardori serve`.
const api = process.env.WARDORI_API ?? 'http://127.0.0.1:5199';

export default defineConfig({
  plugins: [react()],
  server: { port: 5198, strictPort: true, host: '127.0.0.1', proxy: { '/api': api } },
  build: {
    outDir: '../internal/server/dist',
    // public/.gitkeep is copied back in, so emptying the directory keeps it.
    emptyOutDir: true,
    // The CSP has no data: source, so every asset stays a file.
    assetsInlineLimit: 0,
  },
});
