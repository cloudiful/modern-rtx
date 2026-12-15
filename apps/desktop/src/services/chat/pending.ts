import type { Message } from '../types'
import type { ChatSnapshot, PendingMessage } from './snapshot'

/**
 * Retire own pending sends that a canonical message proves the server accepted.
 *
 * Pending entries are always the current session's own sends, so only a
 * canonical message from the current sender to the current peer with the same
 * `client_message_id` settles one. Unmatched pending entries and another
 * sender's message that merely shares a client id are preserved.
 */
export function retirePending(snapshot: ChatSnapshot, canonical: Message[], pending: PendingMessage[]): PendingMessage[] {
  const me = snapshot.session?.user.user_id
  const peer = snapshot.peer
  if (!me || !peer) return pending
  const settled = new Set<string>()
  for (const message of canonical) {
    if (message.sender_id === me && message.recipient_id === peer) {
      settled.add(message.client_message_id)
    }
  }
  if (settled.size === 0) return pending
  return pending.filter((item) => !settled.has(item.clientMessageId))
}
