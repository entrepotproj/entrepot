import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// The build is embedded into the Go binary (web/embed.go). The Go server
// serves /assets/* with immutable caching and falls back to index.html for
// client-side routes.
const backend = process.env.ENTREPOT_URL ?? 'http://localhost:8080';

export default defineConfig({
  plugins: [react()],
  base: '/',
  build: {
    outDir: 'dist',
    assetsDir: 'assets',
    // dist/ is inside the project root; empty it explicitly (postbuild
    // recreates dist/.gitkeep, which go:embed and git rely on).
    emptyOutDir: true,
    chunkSizeWarningLimit: 900,
    rolldownOptions: {
      output: {
        // Long-lived vendor chunks, so a UI change doesn't invalidate them.
        // Each group also takes the modules its packages depend on; react
        // has the higher priority so Mantine's import of React stays there.
        codeSplitting: {
          groups: [
            { name: 'react', test: /[\\/]node_modules[\\/](react|react-dom|scheduler|react-router)[\\/]/, priority: 20 },
            { name: 'mantine', test: /[\\/]node_modules[\\/]@mantine[\\/](core|hooks|notifications)[\\/]/, priority: 10 },
          ],
        },
      },
    },
  },
  server: {
    proxy: {
      '/api': backend,
      '/auth': backend,
      '/repository': backend,
      '/v2': backend,
    },
  },
});
