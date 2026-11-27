import { describe, expect, it } from 'vitest'

import {
  canonicalOrigin,
  defaultEndpoint,
  parseEndpoint,
  type EndpointContext,
} from './endpoint'

const LAN = 'http://203.0.113.13:1420'

function context(pageOrigin: string | null, lanOrigin: string | null): EndpointContext {
  return { pageOrigin, lanOrigin }
}

describe('parseEndpoint', () => {
  it('accepts loopback http and derives ws', () => {
    expect(parseEndpoint('http://127.0.0.1:8787')).toEqual({
      http: 'http://127.0.0.1:8787',
      ws: 'ws://127.0.0.1:8787',
    })
  })

  it('accepts localhost and derives wss for https', () => {
    expect(parseEndpoint(' https://localhost:8787 ')).toEqual({
      http: 'https://localhost:8787',
      ws: 'wss://localhost:8787',
    })
  })

  it('rejects credentials, query, fragment, path and non-loopback hosts', () => {
    expect(() => parseEndpoint('http://user:pass@127.0.0.1:8787')).toThrow(/credentials/)
    expect(() => parseEndpoint('http://127.0.0.1:8787?token=secret')).toThrow(/query or fragment/)
    expect(() => parseEndpoint('http://127.0.0.1:8787#x')).toThrow(/query or fragment/)
    expect(() => parseEndpoint('http://127.0.0.1:8787/path')).toThrow(/path/)
    expect(() => parseEndpoint('http://evil.example:8787')).toThrow(/loopback/)
    expect(() => parseEndpoint('ws://127.0.0.1:8787')).toThrow(/http or https/)
    expect(() => parseEndpoint('')).toThrow(/required/)
  })

  it('accepts the configured LAN origin only for the matching page and endpoint', () => {
    const configured = context(LAN, LAN)
    expect(parseEndpoint(LAN, configured)).toEqual({
      http: LAN,
      ws: 'ws://203.0.113.13:1420',
    })
  })

  it('rejects non-loopback endpoints without an exact configured LAN match', () => {
    // No configuration at all.
    expect(() => parseEndpoint(LAN, context(LAN, null))).toThrow(/loopback/)
    // A different host or port is never implied by the configured origin.
    expect(() => parseEndpoint('http://203.0.113.14:1420', context(LAN, LAN))).toThrow(/loopback/)
    expect(() => parseEndpoint('http://203.0.113.13:1421', context(LAN, LAN))).toThrow(/loopback/)
    // The page itself must be served from the configured origin.
    expect(() =>
      parseEndpoint(LAN, context('http://127.0.0.1:1420', LAN)),
    ).toThrow(/loopback/)
    // A trailing slash is the same origin and is normalized away.
    expect(parseEndpoint(`${LAN}/`, context(LAN, LAN))).toEqual({
      http: LAN,
      ws: 'ws://203.0.113.13:1420',
    })
  })

  it('honours a valid configured origin only for its own page origin', () => {
    expect(defaultEndpoint(context(LAN, LAN))).toBe(LAN)
    // Configured but not the current page origin: keep loopback behaviour.
    expect(defaultEndpoint(context('http://127.0.0.1:1420', LAN))).toBe('http://127.0.0.1:1420')
    // Loopback page without configuration keeps the loopback page origin.
    expect(defaultEndpoint(context('http://localhost:1420', null))).toBe('http://localhost:1420')
    // No page origin at all falls back to the fixed loopback endpoint.
    expect(defaultEndpoint(context(null, LAN))).toBe('http://127.0.0.1:8787')
    expect(defaultEndpoint(context('http://203.0.113.13:1420', null))).toBe(
      'http://127.0.0.1:8787',
    )
  })
})

describe('canonicalOrigin', () => {
  it('accepts exact canonical http/https origins', () => {
    expect(canonicalOrigin(LAN)).toBe(LAN)
    expect(canonicalOrigin('https://example.com')).toBe('https://example.com')
    expect(canonicalOrigin(' http://203.0.113.13:1420 ')).toBe(LAN)
  })

  it('rejects non-canonical, wildcard, opaque and non-http values', () => {
    for (const bad of [
      '',
      'null',
      '*',
      'http://*',
      `${LAN}/`,
      `${LAN}/path`,
      `${LAN}?x=1`,
      `${LAN}#f`,
      'http://user@203.0.113.13:1420',
      'ws://203.0.113.13:1420',
      '203.0.113.13:1420',
      'http://EXAMPLE.com',
    ]) {
      expect(canonicalOrigin(bad)).toBeNull()
    }
    expect(canonicalOrigin(undefined)).toBeNull()
    expect(canonicalOrigin(null)).toBeNull()
  })
})
