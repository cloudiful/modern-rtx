/** Endpoint validation for the desktop client. */

export interface ParsedEndpoint {
  http: string
  ws: string
}

export class EndpointError extends Error {}

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1'])

const FALLBACK_ENDPOINT = 'http://127.0.0.1:8787'

/**
 * Explicit opt-in LAN context.
 *
 * `lanOrigin` is the single validated origin configured through
 * `VITE_DEMO_LAN_ORIGIN`; `pageOrigin` is the actual window origin. A
 * non-loopback endpoint is accepted only when the page and the requested
 * endpoint both exactly equal the configured origin.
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

/** A configured LAN origin is usable only from, and for, itself. */
function matchesConfiguredOrigin(origin: string, context: EndpointContext): boolean {
  return (
    context.lanOrigin !== null &&
    context.pageOrigin === context.lanOrigin &&
    origin === context.lanOrigin
  )
}

/**
 * Default endpoint for the desktop client.
 *
 * With no explicit LAN configuration the loopback page origin (or the loopback
 * fallback) is used. When `VITE_DEMO_LAN_ORIGIN` names the exact current page
 * origin, that origin is used so the LAN page rides the same-origin proxy
 * instead of silently pointing at the client's own loopback.
 */
export function defaultEndpoint(context: EndpointContext = currentContext()): string {
  if (context.lanOrigin && context.pageOrigin === context.lanOrigin) {
    return context.lanOrigin
  }
  if (context.pageOrigin && isLoopbackOrigin(context.pageOrigin)) {
    return context.pageOrigin
  }
  return FALLBACK_ENDPOINT
}

/**
 * Parse and validate a server endpoint.
 *
 * Loopback `http`/`https` endpoints are always accepted. A non-loopback
 * endpoint is accepted only when it exactly equals the configured
 * `VITE_DEMO_LAN_ORIGIN` and the page itself is served from that origin; every
 * other non-loopback value is rejected. Credentials, query, fragment and path
 * are always rejected.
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
  if (url.search || url.hash) {
    throw new EndpointError('Endpoint must not contain a query or fragment')
  }
  if (url.pathname !== '/' && url.pathname !== '') {
    throw new EndpointError('Endpoint must not contain a path')
  }
  const origin = `${url.protocol}//${url.host}`
  if (!LOOPBACK_HOSTS.has(url.hostname) && !matchesConfiguredOrigin(origin, context)) {
    throw new EndpointError(
      'Endpoint must be loopback (127.0.0.1, localhost or ::1) unless VITE_DEMO_LAN_ORIGIN names this exact origin',
    )
  }
  const ws = `${url.protocol === 'https:' ? 'wss:' : 'ws:'}//${url.host}`
  return { http: origin, ws }
}
