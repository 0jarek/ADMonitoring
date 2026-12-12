import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Praca lokalna: ADMON_PANEL=https://<serwer panelu> npm run dev
export default defineConfig({
  plugins: [react()],
  build: { outDir: '../src/ADMonitoring.Server/wwwroot', emptyOutDir: true, assetsInlineLimit: 0 },
  server: { proxy: { '/api': { target: process.env.ADMON_PANEL ?? 'https://localhost', changeOrigin: true, secure: false } } },
});
