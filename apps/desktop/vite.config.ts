import { defineConfig, loadEnv, type Plugin } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import process from 'node:process'
import { fileURLToPath, URL } from 'node:url'

const DEFAULT_API_TARGET = 'http://127.0.0.1:8787'
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1'])
const CONFIG_DIR = fileURLToPath(new URL('.', import.meta.url))

/**
 * Dev-proxy target for the demo server.
 *
 * `VITE_DEMO_API_TARGET` may point the proxy at another loopback demo server
 * (for example an isolated test instance). The default stays
 * `http://127.0.0.1:8787`; a non-loopback value is refused so the proxy can
 * never expose the demo server to another network.
 */
function apiTarget(): string {
  const raw = process.env.VITE_DEMO_API_TARGET?.trim()
  if (!raw) return DEFAULT_API_TARGET
  let url: URL
  try {
    url = new URL(raw)
  } catch {
    throw new Error(`VITE_DEMO_API_TARGET must be a valid URL: ${raw}`)
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new Error(`VITE_DEMO_API_TARGET must use http or https: ${raw}`)
  }
  if (!LOOPBACK_HOSTS.has(url.hostname)) {
    throw new Error(`VITE_DEMO_API_TARGET must be a loopback origin: ${raw}`)
  }
  return `${url.protocol}//${url.host}`
}

/**
 * `crypto.randomUUID` is only exposed in secure contexts, so a LAN demo page
 * served over plain `http://<lan-ip>:1420` does not have it. This injects a
 * small Web Crypto based polyfill (the same v4 layout) into the served HTML so
 * the client-generated message ids keep working on that exact opt-in origin.
 */
const UUID_POLYFILL = `(function () {
  var c = globalThis.crypto;
  if (!c || typeof c.randomUUID === 'function' || typeof c.getRandomValues !== 'function') return;
  Object.defineProperty(c, 'randomUUID', {
    configurable: true,
    value: function () {
      var b = c.getRandomValues(new Uint8Array(16));
      b[6] = (b[6] & 15) | 64;
      b[8] = (b[8] & 63) | 128;
      var h = [];
      for (var i = 0; i < 16; i += 1) h.push((b[i] + 256).toString(16).slice(1));
      return h.slice(0, 4).join('') + '-' + h.slice(4, 6).join('') + '-' + h.slice(6, 8).join('') +
        '-' + h.slice(8, 10).join('') + '-' + h.slice(10).join('');
    },
  });
})();`

function insecureOriginUuid(): Plugin {
  return {
    name: 'modern-rtx-insecure-origin-uuid',
    transformIndexHtml() {
      return [
        {
          tag: 'script',
          injectTo: 'head-prepend',
          children: UUID_POLYFILL,
        },
      ]
    },
  }
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, CONFIG_DIR, ['MODERN_RTX_HOST', 'MODERN_RTX_PORT'])
  return {
    envDir: CONFIG_DIR,
    define: {
      'import.meta.env.MODERN_RTX_HOST': JSON.stringify(env.MODERN_RTX_HOST ?? ''),
      'import.meta.env.MODERN_RTX_PORT': JSON.stringify(env.MODERN_RTX_PORT ?? ''),
    },
    plugins: [react(), tailwindcss(), insecureOriginUuid()],
    resolve: {
      alias: {
        '@': fileURLToPath(new URL('./src', import.meta.url)),
      },
    },
    server: {
      host: '127.0.0.1',
      port: 1420,
      strictPort: true,
      proxy: {
        '/health': { target: apiTarget() },
        '/v1': { target: apiTarget(), ws: true },
      },
    },
    preview: {
      host: '127.0.0.1',
      port: 1420,
      strictPort: true,
      proxy: {
        '/health': { target: apiTarget() },
        '/v1': { target: apiTarget(), ws: true },
      },
    },
  }
})
