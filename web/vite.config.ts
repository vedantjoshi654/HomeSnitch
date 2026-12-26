import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// The production build is embedded into the Go binary (internal/api/webdist).
// During development `npm run dev` proxies the API and WebSocket to a locally
// running daemon on :8080.
export default defineConfig({
  plugins: [react()],
  build: {
    outDir: 'dist',
    target: 'es2020',
    sourcemap: false,
    chunkSizeWarningLimit: 900,
  },
  server: {
    port: 5173,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8080',
        changeOrigin: true,
        ws: true,
      },
    },
  },
})
