import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'
import tailwind from '@tailwindcss/vite'

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), 'WEBSITE_')
  const proxy = {
    '/api': {
      target: env.WEBSITE_API_URL || 'http://127.0.0.1:8081',
      changeOrigin: true,
    },
  }
  return {
    plugins: [react(), tailwind()],
    server: { host: '127.0.0.1', strictPort: true, proxy },
    preview: { host: '127.0.0.1', proxy },
  }
})
