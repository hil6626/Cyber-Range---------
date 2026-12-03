import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// 开发态通过代理把 /api 转发到本地后端；生产构建由 Nginx/网关统一处理。
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    host: true,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8000',
        changeOrigin: true,
      },
    },
  },
  build: {
    outDir: 'dist',
    sourcemap: false,
  },
})
