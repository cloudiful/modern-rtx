/**
 * Human-readable times for the chat surface.
 *
 * Every function here works in the **browser's local time zone**: a message
 * sent at 23:30 local time must read 23:30 even though the server stored it in
 * UTC. Only the stored instant is parsed; formatting goes through `Date`'s
 * local getters, never the ISO string.
 */

function parse(iso: string): Date | null {
  const value = new Date(iso)
  return Number.isNaN(value.getTime()) ? null : value
}

function pad(value: number): string {
  return `${value}`.padStart(2, '0')
}

/** Local calendar key (`YYYY-M-D`), used to group messages by day. */
export function dayKey(iso: string): string {
  const value = parse(iso)
  if (!value) return ''
  return `${value.getFullYear()}-${value.getMonth() + 1}-${value.getDate()}`
}

/**
 * Time of day, `14:30`.
 *
 * Returns an empty string for an unparsable instant rather than echoing the
 * raw value back to the user.
 */
export function formatTimeOfDay(iso: string): string {
  const value = parse(iso)
  if (!value) return ''
  return `${pad(value.getHours())}:${pad(value.getMinutes())}`
}

/**
 * Day label for a separator: `今天`, `昨天`, `10月29日`, `2025年10月29日`.
 *
 * The year is added only when it differs from the reference day's year, so a
 * thread that spans a year boundary stays unambiguous without repeating the
 * year on every row.
 */
export function formatDayLabel(iso: string, now: Date = new Date()): string {
  const value = parse(iso)
  if (!value) return ''

  const today = new Date(now.getFullYear(), now.getMonth(), now.getDate())
  const target = new Date(value.getFullYear(), value.getMonth(), value.getDate())
  const diffDays = Math.round((today.getTime() - target.getTime()) / 86_400_000)
  if (diffDays === 0) return '今天'
  if (diffDays === 1) return '昨天'

  const monthDay = `${target.getMonth() + 1}月${target.getDate()}日`
  return target.getFullYear() === now.getFullYear()
    ? monthDay
    : `${target.getFullYear()}年${monthDay}`
}

/**
 * Short relative time for conversation rows.
 *
 * Below a day the sidebar says how long ago the newest message arrived; older
 * threads fall back to the calendar date, which stays readable at a glance.
 */
export function relativeTime(iso: string, now: Date = new Date()): string {
  const then = parse(iso)
  if (!then) return ''
  const seconds = Math.floor((now.getTime() - then.getTime()) / 1000)
  if (seconds < 60) return '刚刚'
  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) return `${minutes} 分钟前`
  const hours = Math.floor(minutes / 60)
  if (hours < 24) return `${hours} 小时前`
  const days = Math.floor(hours / 24)
  if (days < 7) return `${days} 天前`
  return `${then.getFullYear()}-${pad(then.getMonth() + 1)}-${pad(then.getDate())}`
}
