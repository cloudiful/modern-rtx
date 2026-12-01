/** Endpoint validation for the desktop client. */

export interface ParsedEndpoint {
  http: string
  ws: string
}

export class EndpointError extends Error {}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '[::1]'])

const FALLBACK_ENDPOINT = 'http://127.0.0.1:8787'

/**
 * The context the client resolves its default endpoint from.
 *
 * `pageOrigin` is the actual window origin. `lanOrigin` is the single
 * validated origin configured through `VITE_DEMO_LAN_ORIGIN`; it names the
 * origin the client is expected to ride the same-origin proxy from.
 */
export interface EndpointContext {
  pageOrigin: string | null
  lanOrigin: string | null
}

/**
 * Validate one explicit canonical origin.
 *
 * Accepts only an exact serialized `http`/`https` origin: no userinfo, path,
 * query, fragment, wildcard or the opaque `null` origin. Returns `null` for
 * anything else, so an invalid configuration is simply not honoured.
 */
export function canonicalOrigin(raw: string | null | undefined): string | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!trimmed || trimmed.toLowerCase() === 'null' || trimmed.includes('*')) return null
  try {
    const url = new URL(trimmed)
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null
    if (url.username || url.password) return null
    if (url.search || url.hash) return null
    if (url.pathname !== '/' && url.pathname !== '') return null
    const canonical = `${url.protocol}//${url.host}`
    return canonical === trimmed ? canonical : null
  } catch {
    return null
  }
}

function currentContext(): EndpointContext {
  const pageOrigin = typeof window !== 'undefined' ? (window.location?.origin ?? null) : null
  return {
    pageOrigin,
    lanOrigin: canonicalOrigin(import.meta.env.VITE_DEMO_LAN_ORIGIN),
  }
}

function isLoopbackOrigin(origin: string): boolean {
  try {
    const url = new URL(origin)
    return (
      (url.protocol === 'http:' || url.protocol === 'https:') && LOOPBACK_HOSTS.has(url.hostname)
    )
  } catch {
    return false
  }
}

/**
 * A secure origin: the only transport a remote host may use.
 *
 * Plaintext HTTP is confined to loopback, so a remote endpoint is always
 * `https` (and its event stream `wss`).
 */
function isSecureOrigin(origin: string): boolean {
  try {
    return new URL(origin).protocol === 'https:'
  } catch {
    return false
  }
}

/**
 * Default endpoint for the desktop client.
 *
 * A browser page keeps talking to its own origin whenever that origin is
 * usable: a loopback page rides the local proxy, and an `https` page rides
 * its own secure origin. Any other page (a remote plaintext page, or the
 * `tauri://` window) falls back to the local loopback server, and the
 * operator can point the client elsewhere explicitly.
 */
export function defaultEndpoint(context: EndpointContext = currentContext()): string {
  if (context.lanOrigin && context.pageOrigin === context.lanOrigin && isSecureOrigin(context.lanOrigin)) {
    return context.lanOrigin
  }
  if (context.pageOrigin && (isLoopbackOrigin(context.pageOrigin) || isSecureOrigin(context.pageOrigin))) {
    return context.pageOrigin
  }
  return FALLBACK_ENDPOINT
}

/**
 * Parse and validate a server endpoint.
 *
 * A loopback endpoint may use `http` or `https`. A remote endpoint must use
 * `https`: plaintext HTTP to a remote host is refused, because the session
 * token would travel unencrypted. The value must be one canonical origin —
 * no credentials, query, fragment, path, wildcard or ambiguous spelling — so
 * the endpoint the client dials is exactly the one the operator typed.
 */
export function parseEndpoint(raw: string): ParsedEndpoint {
  const trimmed = raw.trim()
  if (!trimmed) {
    throw new EndpointError('Endpoint is required')
  }
  let url: URL
  try {
    url = new URL(trimmed)
  } catch {
    throw new EndpointError('Endpoint must be a valid URL')
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new EndpointError('Endpoint must use http or https')
  }
  if (url.username || url.password) {
    throw new EndpointError('Endpoint must not contain credentials')
  }
  if (url.hostname.includes('*')) {
    throw new EndpointError('Endpoint must not contain a wildcard')
  }
  if (url.search || url.hash) {
    throw new EndpointError('Endpoint must not contain a query or fragment')
  }
  if (url.pathname !== '/' && url.pathname !== '') {
    throw new EndpointError('Endpoint must not contain a path')
  }
  const origin = `${url.protocol}//${url.host}`
  // The origin must be spelled exactly as the URL parser serializes it, so a
  // host that merely looks like another one (`2130706433`, `EXAMPLE.com`)
  // is refused instead of being silently rewritten.
  const spelled = trimmed.endsWith('/') ? trimmed.slice(0, -1) : trimmed
  if (spelled !== origin) {
    throw new EndpointError(
      'Endpoint must be a canonical origin such as https://modern-rtx.example.com',
    )
  }
  if (!LOOPBACK_HOSTS.has(url.hostname) && url.protocol !== 'https:') {
    throw new EndpointError('Endpoint must use https for a remote host')
  }
  const ws = `${url.protocol === 'https:' ? 'wss:' : 'ws:'}//${url.host}`
  return { http: origin, ws }
}
