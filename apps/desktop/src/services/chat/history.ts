import type { Message } from '../types'
import type { ChatSnapshot } from './snapshot'
import { retirePending } from './pending'

export function isRelevant(snapshot: ChatSnapshot, message: Message): boolean {
  const me = snapshot.session?.user.user_id
  const other = snapshot.peer
  if (!me || !other) return false
  return (
    (message.sender_id === me && message.recipient_id === other) ||
    (message.sender_id === other && message.recipient_id === me)
  )
}

/**
 * Union canonical history with live events, dedupe by server id, and retire
 * own pending sends that the history proves were accepted.
 */
export function mergeHistory(snapshot: ChatSnapshot, loaded: Message[]) {
  const byId = new Map<string, Message>()
  for (const message of snapshot.messages) byId.set(message.message_id, message)
  for (const message of loaded) {
    if (!isRelevant(snapshot, message)) continue
    const existing = byId.get(message.message_id)
    // A history snapshot can be older than a live attachment-ready
    // announcement for the same row. Keep the image or file that already
    // arrived; history never carries one.
    const merged: Message =
      existing?.image && !message.image
        ? { ...message, image: existing.image }
        : existing?.file && !message.file
          ? { ...message, file: existing.file }
          : message
    byId.set(message.message_id, merged)
  }
  const messages = [...byId.values()].sort((a, b) => a.created_at.localeCompare(b.created_at))
  const pending = retirePending(snapshot, loaded, snapshot.pending)
  return { messages, pending }
}
