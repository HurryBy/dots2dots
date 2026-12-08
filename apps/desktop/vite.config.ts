import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
export default defineConfig({ plugins: [vue()], server: { port: 14320, strictPort: true }, clearScreen: false, build: { target: 'es2020', chunkSizeWarningLimit: 1100 } })
