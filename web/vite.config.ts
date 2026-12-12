/// <reference types="vitest/config" />
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// The API has no /api prefix, so the dashboard uses hash routes (#/incidents/x)
// and dev requests are proxied to uvicorn on :8000.
const api = 'http://localhost:8000'

export default defineConfig({
  plugins: [react()],
  server: {
    proxy: { '/incidents': api, '/datasets': api, '/health': api, '/eval': api },
  },
  test: {
    environment: 'jsdom',
    setupFiles: ['./src/test-setup.ts'],
  },
})
