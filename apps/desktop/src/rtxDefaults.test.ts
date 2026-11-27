import { describe, expect, it } from 'vitest'

import {
  FALLBACK_RTX_HOST,
  FALLBACK_RTX_PORT,
  RTX_DEFAULT_HOST,
  RTX_DEFAULT_PORT,
  RTX_DEFAULT_SERVER,
  resolveRtxDefaults,
} from './rtxDefaults'

describe('rtx defaults', () => {
  it('exposes one fixed server string', () => {
    expect(RTX_DEFAULT_SERVER).toBe(`${RTX_DEFAULT_HOST}:${RTX_DEFAULT_PORT}`)
    expect(RTX_DEFAULT_PORT).toBeGreaterThan(0)
  })

  it('accepts a well-formed build override', () => {
    expect(resolveRtxDefaults('rtx.example', '9001')).toEqual({ host: 'rtx.example', port: 9001 })
    expect(resolveRtxDefaults('[::1]', '9001')).toEqual({ host: '[::1]', port: 9001 })
  })

  it('falls back to the default host for a URL, a path or a padded value', () => {
    for (const host of ['http://rtx.example', 'rtx.example/path', ' rtx.example', '', 'a@b']) {
      expect(resolveRtxDefaults(host, '8000').host).toBe(FALLBACK_RTX_HOST)
    }
  })

  it('falls back to the default port for anything outside 1-65535', () => {
    for (const port of ['0', '65536', 'eighty', '', '-1']) {
      expect(resolveRtxDefaults('rtx.example', port).port).toBe(FALLBACK_RTX_PORT)
    }
  })
})
