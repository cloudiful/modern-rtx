import type { PendingMessage } from '@/services/chatService'
import type { Message } from '@/services/types'

/**
 * How close to the bottom still counts as "following the conversation".
 *
 * A reader who is within this distance sees new arrivals without scrolling, so
 * the list keeps following; anyone further up is reading older rows and is
 * never pulled back down by an incoming message.
 */
export const NEAR_BOTTOM_PX = 64

/** The scroll-relevant part of one rendered chat window. */
export interface ScrollWindow {
  readonly peer: string | null
  readonly messages: readonly Pick<
    Message,
    'message_id' | 'client_message_id' | 'sender_id'
  >[]
  readonly pending: readonly Pick<PendingMessage, 'clientMessageId'>[]
}

/** What the list knew before this update and what it renders now. */
export interface ScrollObservation {
  /** The window as of the previous render, or `null` before the first one. */
  readonly previous: ScrollWindow | null
  readonly next: ScrollWindow
  /** The signed-in account, so a row's author can be classified. */
  readonly self: string
  /** Whether the reader was at (or near) the bottom before this update. */
  readonly following: boolean
}

/** `bottom` pins the new content; `hold` leaves the scroll position alone. */
export type ScrollIntent = 'bottom' | 'hold'

/** Whether the viewport is at or near the end of the scrollable content. */
export function isNearBottom(metrics: {
  scrollHeight: number
  scrollTop: number
  clientHeight: number
}): boolean {
  return metrics.scrollHeight - metrics.scrollTop - metrics.clientHeight <= NEAR_BOTTOM_PX
}

/**
 * Decides whether one update should pin the list to the newest row.
 *
 * The rules are about *what changed*, never about the shape of the last row:
 *
 * 1. the first render and a peer switch start at the newest row;
 * 2. an empty window at either end of a selection (the history clear, then the
 *    rows it loads) starts a fresh conversation;
 * 3. a new row authored by us is an explicit send, so it is shown even when the
 *    reader had scrolled up. A canonical row that settles one of our pending
 *    sends is *not* new: it replaces the bubble already on screen, so the
 *    reader's current position decides;
 * 4. anything else (an incoming message, an image finishing its load, an
 *    unrelated snapshot update) only pins while the reader is following.
 *
 * Comparing row identities against the previous window is what keeps an
 * unrelated update from re-pinning just because the newest row happens to be
 * ours.
 */
export function scrollIntent(observation: ScrollObservation): ScrollIntent {
  const { previous, next, self, following } = observation
  if (previous === null) return 'bottom'
  if (previous.peer !== next.peer) return 'bottom'
  const wasEmpty =
    previous.messages.length === 0 && previous.pending.length === 0
  const isEmpty = next.messages.length === 0 && next.pending.length === 0
  // The two halves of a selection: the clear, then the rows it loads. An empty
  // window has no scroll position worth keeping either way.
  if (wasEmpty !== isEmpty) return 'bottom'
  if (carriesNewOwnRow(previous, next, self)) return 'bottom'
  return following ? 'bottom' : 'hold'
}

/**
 * Whether the update appended a pending item or a genuinely new stored row of
 * ours.
 *
 * A canonical row whose `client_message_id` matches a pending send the previous
 * window already showed is a settlement of that same visible bubble, not a new
 * one, so it must not pull a reader who scrolled up while the request ran.
 */
function carriesNewOwnRow(
  previous: ScrollWindow,
  next: ScrollWindow,
  self: string,
): boolean {
  const seenPending = new Set(previous.pending.map((item) => item.clientMessageId))
  for (const item of next.pending) {
    if (!seenPending.has(item.clientMessageId)) return true
  }
  const seenMessages = new Set(previous.messages.map((message) => message.message_id))
  for (const message of next.messages) {
    if (message.sender_id !== self) continue
    if (seenMessages.has(message.message_id)) continue
    if (seenPending.has(message.client_message_id)) continue
    return true
  }
  return false
}
