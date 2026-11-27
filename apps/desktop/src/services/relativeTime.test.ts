import { describe, expect, it } from 'vitest'

import {
  dayKey,
  formatDayLabel,
  formatTimeOfDay,
  relativeTime,
} from './relativeTime'

/** Builds an instant from a **local** wall clock, the way the UI reads it. */
function local(year: number, month: number, day: number, hour = 0, minute = 0): string {
  return new Date(year, month - 1, day, hour, minute).toISOString()
}

const NOW = new Date(2026, 9, 30, 15, 0) // 2026-10-30 15:00 local

describe('formatTimeOfDay', () => {
  it('renders local time only, never the raw RFC 3339 string', () => {
    expect(formatTimeOfDay(local(2026, 10, 30, 14, 30))).toBe('14:30')
    expect(formatTimeOfDay('2026-10-30T08:45:13.711244Z')).not.toContain('T')
  })

  it('pads the hour and the minute', () => {
    expect(formatTimeOfDay(local(2026, 10, 30, 9, 5))).toBe('09:05')
  })

  it('returns an empty string for a value that is not an instant', () => {
    expect(formatTimeOfDay('not-a-timestamp')).toBe('')
  })

  it('uses the browser local zone rather than UTC', () => {
    // The same instant reads differently in UTC and locally; the function must
    // agree with `Date`'s local getters, which is the only stable expectation
    // across machines.
    const iso = '2026-10-30T23:30:00.000Z'
    const date = new Date(iso)
    const expected = `${`${date.getHours()}`.padStart(2, '0')}:${`${date.getMinutes()}`.padStart(2, '0')}`
    expect(formatTimeOfDay(iso)).toBe(expected)
  })
})

describe('formatDayLabel', () => {
  it('labels the same local day 今天', () => {
    expect(formatDayLabel(local(2026, 10, 30, 0, 5), NOW)).toBe('今天')
  })

  it('labels the previous local day 昨天', () => {
    expect(formatDayLabel(local(2026, 10, 29, 23, 55), NOW)).toBe('昨天')
  })

  it('uses M月D日 earlier in the same year', () => {
    expect(formatDayLabel(local(2026, 3, 8, 12, 0), NOW)).toBe('3月8日')
  })

  it('includes the year when it differs', () => {
    expect(formatDayLabel(local(2025, 12, 31, 12, 0), NOW)).toBe('2025年12月31日')
  })

  it('compares local days, not UTC days', () => {
    // 00:30 local belongs to today locally even if its UTC date is yesterday.
    const early = new Date(2026, 9, 30, 0, 30)
    expect(formatDayLabel(early.toISOString(), NOW)).toBe('今天')
  })
})

describe('dayKey', () => {
  it('groups by local calendar day', () => {
    expect(dayKey(local(2026, 10, 30, 0, 1))).toBe('2026-10-30')
    expect(dayKey(local(2026, 10, 30, 23, 59))).toBe('2026-10-30')
    expect(dayKey(local(2026, 10, 31, 0, 1))).not.toBe(dayKey(local(2026, 10, 30, 23, 59)))
  })
})

describe('relativeTime', () => {
  it('keeps the existing short sidebar wording', () => {
    expect(relativeTime(local(2026, 10, 30, 14, 59), NOW)).toBe('1 分钟前')
    expect(relativeTime(local(2026, 10, 30, 13, 0), NOW)).toBe('2 小时前')
    expect(relativeTime(local(2026, 10, 28, 15, 0), NOW)).toBe('2 天前')
  })
})
