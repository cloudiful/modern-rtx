import { describe, expect, it } from 'vitest'

import {
  canonicalOrigin,
  defaultEndpoint,
  parseEndpoint,
  type EndpointContext,
} from './endpoint'

const LAN = 'http://203.0.113.13:1420'
const REMOTE = 'https://modern-rtx.example.com'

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

  it('rejects credentials, query, fragment, path and unsupported schemes', () => {
    expect(() => parseEndpoint('http://user:pass@127.0.0.1:8787')).toThrow(/credentials/)
    expect(() => parseEndpoint('http://127.0.0.1:8787?token=secret')).toThrow(/query or fragment/)
    expect(() => parseEndpoint('http://127.0.0.1:8787#x')).toThrow(/query or fragment/)
    expect(() => parseEndpoint('http://127.0.0.1:8787/path')).toThrow(/path/)
    expect(() => parseEndpoint('ws://127.0.0.1:8787')).toThrow(/http or https/)
    expect(() => parseEndpoint('')).toThrow(/required/)
  })

  it('accepts a remote https origin and derives wss', () => {
    expect(parseEndpoint(REMOTE)).toEqual({
      http: REMOTE,
      ws: 'wss://modern-rtx.example.com',
    })
    expect(parseEndpoint(`${REMOTE}/`)).toEqual({
      http: REMOTE,
      ws: 'wss://modern-rtx.example.com',
    })
    expect(parseEndpoint('https://modern-rtx.example.com:8443')).toEqual({
      http: 'https://modern-rtx.example.com:8443',
      ws: 'wss://modern-rtx.example.com:8443',
    })
  })

  it('accepts remote plaintext http only for the current page origin', () => {
    expect(() => parseEndpoint('http://modern-rtx.example.com')).toThrow(/https/)
    expect(parseEndpoint(LAN, context(LAN, null))).toEqual({
      http: LAN,
      ws: 'ws://203.0.113.13:1420',
    })
  })

  it('refuses an ambiguous or non-canonical spelling', () => {
    expect(() => parseEndpoint('https://EXAMPLE.com')).toThrow(/canonical/)
    expect(() => parseEndpoint('http://2130706433:8787')).toThrow(/canonical/)
    expect(() => parseEndpoint('https://modern-rtx.example.com:443')).toThrow(/canonical/)
  })
})

describe('defaultEndpoint', () => {
  it('keeps the page origin when it is loopback or secure', () => {
    // A loopback page rides the local proxy.
    expect(defaultEndpoint(context('http://localhost:1420', null))).toBe('http://localhost:1420')
    // A secure page rides its own origin.
    expect(defaultEndpoint(context(REMOTE, null))).toBe(REMOTE)
  })

  it('uses the HTTP page origin or falls back when no origin is available', () => {
    // No page origin at all.
    expect(defaultEndpoint(context(null, null))).toBe('http://127.0.0.1:8787')
    // A remote plaintext page uses its own origin.
    expect(defaultEndpoint(context(LAN, null))).toBe(LAN)
    // The configured LAN origin does not change the same-origin default.
    expect(defaultEndpoint(context(LAN, LAN))).toBe(LAN)
  })

  it('honours a configured secure origin only for its own page origin', () => {
    expect(defaultEndpoint(context(REMOTE, REMOTE))).toBe(REMOTE)
    // Configured but not the current page origin: keep the page behaviour.
    expect(defaultEndpoint(context('http://127.0.0.1:1420', REMOTE))).toBe('http://127.0.0.1:1420')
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
