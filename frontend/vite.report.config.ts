import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react()],
  define: { 'process.env.NODE_ENV': '"production"' },
  ssr: { noExternal: true },
  build: {
    ssr: 'src/report-renderer.ts',
    outDir: 'dist/renderer',
    minify: 'esbuild',
    rollupOptions: { output: { entryFileNames: 'report-renderer.mjs' } },
  },
});
