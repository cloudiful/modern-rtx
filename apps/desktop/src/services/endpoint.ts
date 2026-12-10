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

function isNativeOrigin(origin: string): boolean {
  return new URL(origin).hostname === 'tauri.localhost'
}

/**
 * Default endpoint for the desktop client.
 *
 * An HTTP or HTTPS browser page keeps talking to its own canonical origin.
 * Packaged native windows and pages without a usable origin fall back to the
 * local loopback server, and the operator can point the client elsewhere
 * explicitly.
 */
export function defaultEndpoint(context: EndpointContext = currentContext()): string {
  const origin = canonicalOrigin(context.pageOrigin)
  if (origin && !isNativeOrigin(origin)) return origin
  return FALLBACK_ENDPOINT
}

/**
 * Parse and validate a server endpoint.
 *
 * A loopback endpoint may use `http` or `https`. A remote endpoint must use
 * `https` unless it is the current HTTP Web page's own origin. Packaged native
 * virtual hosts do not grant that exception. The value must be one canonical origin —
 * no credentials, query, fragment, path, wildcard or ambiguous spelling — so
 * the endpoint the client dials is exactly the one the operator typed.
 */
export function parseEndpoint(
  raw: string,
  context: EndpointContext = currentContext(),
): ParsedEndpoint {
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
  if (
    !LOOPBACK_HOSTS.has(url.hostname) &&
    url.protocol !== 'https:' &&
    (origin !== canonicalOrigin(context.pageOrigin) || isNativeOrigin(origin))
  ) {
    throw new EndpointError('Endpoint must use https for a remote host')
  }
  const ws = `${url.protocol === 'https:' ? 'wss:' : 'ws:'}//${url.host}`
  return { http: origin, ws }
}
