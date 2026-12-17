import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import { fileURLToPath } from 'node:url'
const mod = p => fileURLToPath(new URL('./node_modules/' + p, import.meta.url))
export default defineConfig({
  plugins: [react()],
  resolve: { alias: { react: mod('react'), 'react-dom': mod('react-dom') } },
  server: { port: 5181, fs: { allow: ['..'] }, proxy: { '/api': 'http://127.0.0.1:18800' } },
})
