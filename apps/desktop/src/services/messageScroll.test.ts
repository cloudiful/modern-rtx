import { describe, expect, it } from 'vitest'

import {
  NEAR_BOTTOM_PX,
  isNearBottom,
  scrollIntent,
  type ScrollWindow,
} from './messageScroll'

const SELF = 'me'

function window(
  peer: string | null,
  rows: readonly { id: string; from?: string; client?: string }[] = [],
  pending: readonly string[] = [],
): ScrollWindow {
  return {
    peer,
    messages: rows.map((row) => ({
      message_id: row.id,
      client_message_id: row.client ?? `client-${row.id}`,
      sender_id: row.from ?? 'peer-a',
    })),
    pending: pending.map((clientMessageId) => ({ clientMessageId })),
  }
}

function observe(
  previous: ScrollWindow | null,
  next: ScrollWindow,
  following = true,
) {
  return scrollIntent({ previous, next, self: SELF, following })
}

describe('isNearBottom', () => {
  it('counts the last pixel window as following and anything further up as not', () => {
    expect(isNearBottom({ scrollHeight: 1000, scrollTop: 300, clientHeight: 700 })).toBe(true)
    const atEdge = 300 - NEAR_BOTTOM_PX
    expect(isNearBottom({ scrollHeight: 1000, scrollTop: atEdge, clientHeight: 700 })).toBe(
      true,
    )
    expect(
      isNearBottom({ scrollHeight: 1000, scrollTop: atEdge - 1, clientHeight: 700 }),
    ).toBe(false)
  })
})

describe('scrollIntent', () => {
  it('starts a conversation at the newest row', () => {
    expect(observe(null, window('peer-a', [{ id: 'm1' }]))).toBe('bottom')
  })

  it('starts a peer switch at the newest row even while reading older rows', () => {
    const previous = window('peer-a', [{ id: 'm1' }, { id: 'm2' }])
    expect(observe(previous, window('peer-b', [{ id: 'n1' }]), false)).toBe('bottom')
  })

  it('treats the emptied window of a history reload as a fresh start', () => {
    const previous = window('peer-a', [{ id: 'm1' }, { id: 'm2' }])
    expect(observe(previous, window('peer-a'), false)).toBe('bottom')
    // The rows loaded after that clear are shown at the bottom, so selecting
    // the same peer again lands on the newest row.
    expect(observe(window('peer-a'), window('peer-a', [{ id: 'm1' }]), false)).toBe(
      'bottom',
    )
  })

  it('shows a new own pending send even while reading older rows', () => {
    const rows = [{ id: 'm1' }, { id: 'm2', from: SELF }]
    expect(observe(window('peer-a', rows), window('peer-a', rows, ['p1']), false)).toBe(
      'bottom',
    )
  })

  it('shows a genuinely new own row even while reading older rows', () => {
    // A send this window never showed as pending (another client, another
    // device): it is new content, so it is shown.
    const previous = window('peer-a', [{ id: 'm1' }], ['p1'])
    const next = window('peer-a', [
      { id: 'm1' },
      { id: 'm2', from: SELF, client: 'elsewhere' },
    ])
    expect(observe(previous, next, false)).toBe('bottom')
  })

  it('does not pull a reader back down when their own send settles', () => {
    // `p1` was already on screen as the pending bubble; the canonical row with
    // that client id replaces it, so it is the same visible row.
    const previous = window('peer-a', [{ id: 'm1' }], ['p1'])
    const next = window('peer-a', [
      { id: 'm1' },
      { id: 'm2', from: SELF, client: 'p1' },
    ])
    expect(observe(previous, next, false)).toBe('hold')
    expect(observe(previous, next, true)).toBe('bottom')
  })

  it('does not pull a reader back down for an incoming message', () => {
    const previous = window('peer-a', [{ id: 'm1' }])
    const next = window('peer-a', [{ id: 'm1' }, { id: 'm2' }])
    expect(observe(previous, next, false)).toBe('hold')
    expect(observe(previous, next, true)).toBe('bottom')
  })

  it('re-pins layout changes for a follower but not for someone reading history', () => {
    const rows = [{ id: 'm1' }, { id: 'm2', from: SELF }]
    const previous = window('peer-a', rows)
    // An unrelated update (image loaded, contact refresh): the newest row is
    // ours, but no row is new, so a reader who scrolled up keeps their place.
    expect(observe(previous, window('peer-a', rows), false)).toBe('hold')
    expect(observe(previous, window('peer-a', rows), true)).toBe('bottom')
  })

  it('treats an edited status of an existing pending row as no new send', () => {
    const previous = window('peer-a', [{ id: 'm1' }], ['p1'])
    expect(observe(previous, window('peer-a', [{ id: 'm1' }], ['p1']), false)).toBe('hold')
  })
})
