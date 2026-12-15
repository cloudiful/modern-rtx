import type { AdapterCapabilities, ConnectionState, Contact, ConversationSummary, DirectoryStatus, Message, SendMessageFile, SendMessageImage, SessionInfo } from '../types'

/** A locally queued message the server has not (yet) accepted. */
export interface PendingMessage {
  clientMessageId: string
  recipientId: string
  body: string
  image?: SendMessageImage
  file?: SendMessageFile
  /**
   * Decoded length of `file.data_base64`, captured once when the entry is
   * queued. The wire payload carries only the base64 text, and the card must
   * not decode it per render; `undefined` means the payload was not a whole
   * standard-base64 string, so the UI omits the size instead of guessing.
   */
  fileBytes?: number
  status: 'sending' | 'failed'
  error?: string
}

/**
 * The conversation a send was composed for.
 *
 * Captured before any asynchronous work (reading an image file) so a peer or
 * account switch in between cannot deliver the message somewhere else.
 */
export interface SendTarget {
  /** Bearer token of the session the draft was written in. */
  token: string
  /** Peer the draft was addressed to. */
  peer: string
}

/** Immutable view of the application state consumed by the UI. */
export interface ChatSnapshot {
  endpoint: string
  state: ConnectionState
  detail: string
  session: SessionInfo | null
  contacts: Contact[]
  conversations: ConversationSummary[]
  peer: string | null
  messages: Message[]
  pending: PendingMessage[]
  error: string
  catchUpError: string
  capabilities: AdapterCapabilities
  signedIn: boolean
  /** Whether the server currently holds a live RTX connection for this account. */
  sessionConnected: boolean
  /** A persisted session is being revalidated; the sign-in form is not shown yet. */
  restoring: boolean
  /**
   * Bumped whenever the server reports that the account's RTX directory
   * snapshot changed, so an open directory view refetches its first page.
   */
  directoryRevision?: number
  /**
   * Display names the directory reported, keyed by account.
   *
   * A full listing replaces them, so a member the directory dropped loses its
   * label; a search page only adds the members it matched.
   */
  directoryLabels?: Record<string, string>
  /** The sync status the last directory read reported, when one ran. */
  directoryStatus?: DirectoryStatus
}
