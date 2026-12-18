import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [react()],
  build: {
    rolldownOptions: {
      // The service worker of downloads (D015) is served as /sw.js, under a
      // name that stays the same from one build to the next.
      input: { index: 'index.html', sw: 'src/sw.ts' },
      output: {
        entryFileNames: (chunk) =>
          chunk.name === 'sw' ? 'sw.js' : 'assets/[name]-[hash].js',
      },
    },
  },
  server: {
    proxy: { '/api': 'http://localhost:8080' },
    // vectors.html reads the test vectors kept beside web/.
    fs: { allow: ['.', '../testdata'] },
  },
  test: {
    include: ['src/**/*.test.{ts,tsx}'],
  },
})
