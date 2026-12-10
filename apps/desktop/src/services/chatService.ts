import { nativeAdapter } from './adapters'
import { chatCopy, errorCopy } from '../copy'
import { browserSessionStore, type SessionStore } from '../sessionStorage'
import { defaultEndpoint, parseEndpoint } from './endpoint'
import { ApiError } from './nativeAdapter'
import { signInErrorMessage } from './signIn'
import type {
  AdapterCapabilities,
  ChatAdapter,
  ConnectionState,
  Contact,
  ConversationSummary,
  DirectoryResponse,
  DirectoryStatus,
  Message,
  RtxCredentials,
  SendMessageFile,
  SendMessageImage,
  SessionIdentity,
  SessionInfo,
} from './types'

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

/** Whole standard base64: no embedded padding or stray characters. */
const STANDARD_BASE64 = /^[A-Za-z0-9+/]*={0,2}$/

/**
 * Decoded byte length of a standard-base64 payload, from its shape alone.
 *
 * Base64 groups four characters into three bytes; only trailing padding
 * shortens the last group. A payload that is not whole standard base64 is
 * reported as `undefined` rather than given a wrong size.
 */
function decodedBase64Bytes(data: string): number | undefined {
  if (data === '') return 0
  if (data.length % 4 !== 0 || !STANDARD_BASE64.test(data)) return undefined
  const padding = data.endsWith('==') ? 2 : data.endsWith('=') ? 1 : 0
  return (data.length / 4) * 3 - padding
}

/** Queued-file size for `file`, or `undefined` when it cannot be derived. */
function pendingFileBytes(file?: SendMessageFile): number | undefined {
  return file ? decodedBase64Bytes(file.data_base64) : undefined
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

function describeError(error: unknown): string {
  if (error instanceof ApiError) return `${error.code} (${error.status})`
  return errorCopy.unknown
}

/**
 * Framework-neutral application service. It owns the session, contacts,
 * conversation, optimistic messages, history merge and connection state, and
 * is driven by a compile-time `ChatAdapter`.
 */
export class ChatService {
  private snapshot: ChatSnapshot
  private readonly listeners = new Set<() => void>()
  private readonly adapter: ChatAdapter
  private readonly storage: SessionStore
  private unsubscribe: (() => void) | null = null
  private generation = 0
  private readonly imageUrls = new Map<string, string>()
  private readonly imageLoads = new Map<
    string,
    { generation: number; promise: Promise<string | null> }
  >()
  private historySeq = 0
  private contactsSeq = 0
  private appliedContactsSeq = 0
  private conversationsSeq = 0
  private appliedConversationsSeq = 0
  /** Identifies the newest directory listing; a page of an older one is stale. */
  private directoryCohort = 0
  /** Identifies the newest intent to publish the shared directory status. */
  private directoryStatusIntent = 0
  /** The partial full-list scan whose pages are being accumulated into labels. */
  private directoryScan: {
    generation: number
    nextOffset: number
    labels: Record<string, string>
  } | null = null
  private wasConnected = false

  constructor(adapter: ChatAdapter = nativeAdapter, storage: SessionStore = browserSessionStore) {
    this.adapter = adapter
    this.storage = storage
    this.snapshot = {
      endpoint: defaultEndpoint(),
      state: 'idle',
      detail: '',
      session: null,
      contacts: [],
      conversations: [],
      peer: null,
      messages: [],
      pending: [],
      error: '',
      catchUpError: '',
      capabilities: adapter.capabilities,
      signedIn: false,
      sessionConnected: false,
      restoring: false,
      directoryRevision: 0,
      directoryLabels: {},
      directoryStatus: undefined,
    }
  }

  getSnapshot = (): ChatSnapshot => this.snapshot

  /**
   * The conversation a message written right now would go to.
   *
   * Callers capture it before asynchronous work and pass it back to
   * [`ChatService.send`], which refuses a send composed for another conversation.
   */
  currentTarget(): SendTarget | null {
    const session = this.snapshot.session
    const peer = this.snapshot.peer
    return session && peer ? { token: session.token, peer } : null
  }

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener)
    return () => {
      this.listeners.delete(listener)
    }
  }

  private update(patch: Partial<ChatSnapshot>): void {
    this.snapshot = { ...this.snapshot, ...patch }
    for (const listener of this.listeners) listener()
  }

  private stopSubscription(): void {
    this.unsubscribe?.()
    this.unsubscribe = null
  }

  private isRelevant(message: Message): boolean {
    const me = this.snapshot.session?.user.user_id
    const other = this.snapshot.peer
    if (!me || !other) return false
    return (
      (message.sender_id === me && message.recipient_id === other) ||
      (message.sender_id === other && message.recipient_id === me)
    )
  }

  /** Merge a canonical server message; dedupe by server id and clear the matching pending entry. */
  private applyMessage(message: Message): void {
    const pending = this.retirePending([message], this.snapshot.pending)
    const index = this.snapshot.messages.findIndex(
      (existing) => existing.message_id === message.message_id,
    )
    if (index >= 0) {
      // The server re-announces a stored message when its image arrives, with
      // the same id and a new `image`. Replace the row instead of dropping the
      // update, and never let a later copy erase an image or a file that is
      // already known.
      const existing = this.snapshot.messages[index]
      const merged: Message = {
        ...message,
        image: message.image ?? existing.image,
        file: message.file ?? existing.file,
      }
      const messages = this.snapshot.messages.slice()
      messages[index] = merged
      this.update({ messages, pending })
      return
    }
    if (!this.isRelevant(message)) {
      this.update({ pending })
      return
    }
    const messages = [...this.snapshot.messages, message].sort((a, b) =>
      a.created_at.localeCompare(b.created_at),
    )
    this.update({ messages, pending })
  }

  /**
   * Retire own pending sends that a canonical message proves the server accepted.
   *
   * Pending entries are always the current session's own sends, so only a
   * canonical message from the current sender to the current peer with the same
   * `client_message_id` settles one. Unmatched pending entries and another
   * sender's message that merely shares a client id are preserved.
   */
  private retirePending(canonical: Message[], pending: PendingMessage[]): PendingMessage[] {
    const me = this.snapshot.session?.user.user_id
    const peer = this.snapshot.peer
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

  /**
   * A pending connection is superseded by a new endpoint intent: bump the
   * generation, tear down any socket/timer/fetch, and drop the stale identity.
   */
  private cancelPendingLogin(): void {
    this.generation += 1
    this.stopSubscription()
    this.wasConnected = false
    void this.adapter.disconnect()
    this.directoryCohort += 1
    this.update({
      state: 'idle',
      detail: '',
      error: '',
      session: null,
      signedIn: false,
      directoryRevision: 0,
      directoryLabels: {},
      directoryStatus: undefined,
    })
  }

  private endpointStillMatches(activeEndpoint: string): boolean {
    try {
      return parseEndpoint(this.snapshot.endpoint).http === activeEndpoint
    } catch {
      return false
    }
  }

  /**
   * Union canonical history with live events, dedupe by server id, and retire
   * own pending sends that the history proves were accepted.
   */
  private mergeHistory(loaded: Message[]): void {
    const byId = new Map<string, Message>()
    for (const message of this.snapshot.messages) byId.set(message.message_id, message)
    for (const message of loaded) {
      if (!this.isRelevant(message)) continue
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
    const pending = this.retirePending(loaded, this.snapshot.pending)
    this.update({ messages, pending })
  }

  setEndpoint(value: string): void {
    if (this.snapshot.signedIn) return
    if (this.snapshot.state === 'connecting') this.cancelPendingLogin()
    this.update({ endpoint: value })
  }

  /**
   * Sign in with real RTX credentials.
   *
   * The RTX account name is the web identity, so it is passed as the user id.
   * The password is only forwarded to the adapter's request body; the service
   * snapshot never holds it.
   */
  async loginWithRtx(userId: string, credentials: RtxCredentials): Promise<void> {
    if (this.snapshot.state === 'connecting') return
    this.stopSubscription()
    this.wasConnected = false
    const active = this.adapter
    if (!active.capabilities.available) {
      this.update({
        state: 'error',
        error: errorCopy.capabilityUnavailable(active.capabilities.label),
      })
      return
    }
    let parsed
    try {
      parsed = parseEndpoint(this.snapshot.endpoint)
    } catch (cause) {
      this.update({ state: 'error', error: describeError(cause) })
      return
    }
    this.update({ state: 'connecting', detail: '', error: '', catchUpError: '' })
    const gen = ++this.generation
    try {
      const created = await active.connect({
        endpoint: parsed.http,
        userId,
        credentials,
      })
      if (!(await this.adoptSession(created, gen))) return
      this.storage.saveSession({
        endpoint: created.endpoint,
        token: created.token,
        user: created.user,
        expiresAt: created.expiresAt,
        sessionConnected: created.sessionConnected,
      })
      this.storage.saveRtxAccount(userId)
    } catch (cause) {
      if (gen !== this.generation) return
      this.update({
        session: null,
        signedIn: false,
        state: 'error',
        error: signInErrorMessage(cause),
      })
    }
  }

  /**
   * Revalidate a persisted session and reconnect the event stream.
   *
   * The stored token is only a candidate: the server may have restarted and
   * forgotten in-memory sessions, so `GET /v1/session` decides. A rejected or
   * unusable token is cleared and the sign-in screen is shown; the stored token
   * is refreshed with the identity the server returned.
   *
   * The password is never persisted, so restoring never replays a credential.
   */
  async restore(): Promise<boolean> {
    const stored = this.storage.loadSession()
    if (!stored) return false
    if (this.snapshot.signedIn || this.snapshot.state === 'connecting') return false

    let parsed
    try {
      parsed = parseEndpoint(stored.endpoint)
      const current = parseEndpoint(this.snapshot.endpoint).http
      if (parsed.http !== current) throw new Error('stored session belongs to another endpoint')
    } catch {
      this.storage.clearSession()
      return false
    }

    this.update({ restoring: true, state: 'connecting', detail: '', error: '' })
    const gen = ++this.generation
    try {
      const identity: SessionIdentity = await this.adapter.restoreSession(parsed.http, stored.token)
      if (gen !== this.generation) return false
      // A restored session cannot rebuild the RTX connection, so an account
      // whose connection is gone would be signed in but deaf and mute.
      // Discard it like an expired token instead of asking the user to sign out.
      if (identity.sessionConnected === false) {
        this.storage.clearSession()
        this.reset()
        this.update({ state: 'idle', restoring: false, error: '' })
        return false
      }
      const restored: SessionInfo = {
        endpoint: parsed.http,
        token: stored.token,
        user: identity.user,
        expiresAt: identity.expiresAt,
        generation: gen,
        sessionConnected: identity.sessionConnected,
      }
      if (!(await this.adoptSession(restored, gen))) {
        this.storage.clearSession()
        return false
      }
      this.storage.saveSession({
        endpoint: restored.endpoint,
        token: restored.token,
        user: restored.user,
        expiresAt: restored.expiresAt,
        sessionConnected: restored.sessionConnected,
      })
      return true
    } catch (cause) {
      if (gen !== this.generation) return false
      if (this.isUnauthorized(cause)) {
        // The server rejected the token: forget it.
        this.storage.clearSession()
        this.reset()
        this.update({ state: 'idle', restoring: false, error: '' })
      } else {
        // An unreachable server does not prove the token invalid, so keep it
        // for a later boot, but this run starts signed out.
        this.reset()
        this.update({ state: 'idle', restoring: false, error: errorCopy.unknown })
      }
      return false
    }
  }

  /**
   * Turn a freshly issued or revalidated session into the signed-in state.
   *
   * Contacts are loaded before the socket subscription starts, and every step
   * stays generation-guarded so a superseded attempt cannot install itself.
   */
  private async adoptSession(created: SessionInfo, gen: number): Promise<boolean> {
    if (gen !== this.generation) return false
    if (!this.endpointStillMatches(created.endpoint)) {
      void this.adapter.disconnect()
      return false
    }
    const previous = this.snapshot.session
    // A different account never inherits the previous account's directory.
    const replaced = previous?.user.user_id !== created.user.user_id
    if (replaced) this.directoryCohort += 1
    if (previous && (replaced || previous.token !== created.token)) this.releaseImages()
    this.update({
      session: created,
      signedIn: true,
      restoring: false,
      sessionConnected: created.sessionConnected,
      ...(replaced
        ? { directoryRevision: 0, directoryLabels: {}, directoryStatus: undefined }
        : {}),
    })
    if (replaced) this.directoryScan = null
    this.contactsSeq = 0
    this.appliedContactsSeq = 0
    this.conversationsSeq = 0
    this.appliedConversationsSeq = 0
    const initial = ++this.contactsSeq
    const loaded = await this.loadSidebarContacts(created)
    if (gen !== this.generation) return false
    if (!this.endpointStillMatches(created.endpoint)) {
      void this.adapter.disconnect()
      this.reset()
      this.update({ state: 'idle' })
      return false
    }
    if (initial > this.appliedContactsSeq) {
      this.appliedContactsSeq = initial
      this.update({ contacts: loaded })
    }
    const initialConversations = ++this.conversationsSeq
    try {
      const conversations = await this.adapter.listConversations(created)
      if (gen !== this.generation) return false
      if (initialConversations > this.appliedConversationsSeq) {
        this.appliedConversationsSeq = initialConversations
        this.update({ conversations })
      }
    } catch (cause) {
      if (gen !== this.generation) return false
      if (this.isUnauthorized(cause)) {
        void this.expire()
        return false
      }
      // The sidebar starts without conversations rather than failing the login.
    }
    this.unsubscribe = this.adapter.subscribe(created, {
      onMessage: (message) => {
        if (gen !== this.generation) return
        this.applyMessage(message)
        // The thread list and previews always change; a sender not yet in the
        // sidebar was recorded server-side as a peer, so the contact group is
        // refetched too.
        void this.refreshConversations(gen)
        if (!this.snapshot.contacts.some((contact) => contact.user_id === message.sender_id)) {
          void this.refreshContacts(gen)
        }
      },
      onContactsChanged: () => {
        if (gen === this.generation) void this.refreshContacts(gen)
      },
      onDirectoryChanged: () => {
        if (gen === this.generation) this.invalidateDirectory()
      },
      onState: (next) => {
        if (gen !== this.generation) return
        const wasConnected = this.wasConnected
        if (next === 'connected') this.wasConnected = true
        const detail =
          next === 'offline'
            ? chatCopy.reconnecting
            : next === 'error'
              ? chatCopy.connectionError
              : ''
        this.update({ state: next, detail })
        if (next === 'connected') {
          // The directory may have changed while the socket was down, and the
          // process may have restarted, so the RTX connection is re-read too.
          // A completion that happened during the gap has no event to deliver,
          // so every ready connection invalidates the directory as well.
          this.invalidateDirectory()
          void this.refreshContacts(gen)
          void this.refreshConversations(gen)
          void this.refreshSessionConnection(gen)
          if (wasConnected && this.snapshot.peer) {
            void this.catchUp(this.snapshot.peer, gen)
          }
        }
      },
      onExpired: () => {
        if (gen === this.generation) void this.expire()
      },
      onAccessRevoked: () => {
        if (gen === this.generation) void this.revoked()
      },
    })
    return true
  }

  /**
   * Mark the stored directory listing stale.
   *
   * A new snapshot invalidates a partially accumulated listing, and a ready
   * socket is the only way to learn about a snapshot written while it was down.
   * Bumping one revision keeps a hidden view from fetching: it reloads when it
   * is shown again, because its retained revision no longer matches.
   */
  private invalidateDirectory(): void {
    this.directoryScan = null
    this.update({ directoryRevision: (this.snapshot.directoryRevision ?? 0) + 1 })
  }

  /**
   * One bounded page of the account's RTX directory.
   *
   * The request is pinned to the session it was composed for and to the listing
   * it belongs to: a page that resolves after a sign-out, a sign-in, a token
   * replacement, an abort or a newer listing is discarded before it can touch
   * the labels or the status. A `401` only ends the session that made the
   * request. An adapter without directory support yields `null`.
   */
  async loadDirectory(
    query: string,
    offset: number,
    limit: number,
    signal?: AbortSignal,
  ): Promise<DirectoryResponse | null> {
    const session = this.snapshot.session
    const getDirectory = this.adapter.getDirectory?.bind(this.adapter)
    if (!session || !getDirectory) return null
    const gen = this.generation
    const sessionGeneration = session.generation
    const trimmed = query.trim()
    // A first page starts a listing; later pages join the newest one, so a page
    // of an older listing can never extend or prune the current roster.
    if (offset === 0) this.directoryCohort += 1
    const cohort = this.directoryCohort
    // Every page and refresh is a *new* intent to publish the status, so an
    // older one that resolves later cannot replace the newer status they agreed
    // on.
    const statusIntent = ++this.directoryStatusIntent
    try {
      const page = await getDirectory(
        session,
        { offset, limit, ...(trimmed ? { q: trimmed } : {}) },
        signal,
      )
      if (cohort !== this.directoryCohort) return null
      if (!this.directoryRequestCurrent(gen, sessionGeneration, session.token, signal)) return null
      const labels = { ...(this.snapshot.directoryLabels ?? {}) }
      for (const entry of page.entries) labels[entry.account] = entry.display_name
      const statusCurrent = this.directoryStatusCurrent(statusIntent)
      this.update({
        directoryLabels: this.applyDirectoryPage(sessionGeneration, trimmed, offset, page, labels),
        ...(statusCurrent ? { directoryStatus: page.status } : {}),
      })
      return page
    } catch (cause) {
      if (this.directoryRequestCurrent(gen, sessionGeneration, session.token, signal)) {
        if (this.isUnauthorized(cause)) void this.expire()
      }
      return null
    }
  }

  /**
   * Whether a status write still describes the newest status intent.
   *
   * Labels belong to a listing and keep their own cohort; the status is shared
   * by every page and refresh, so the newest started intent owns it.
   */
  private directoryStatusCurrent(intent: number): boolean {
    return intent === this.directoryStatusIntent
  }

  /**
   * Whether a directory response or failure still belongs to the session that
   * started it.
   *
   * Both halves are checked: the service generation catches a sign-out or a
   * sign-in, and the session generation and token catch a replacement that kept
   * the generation, so a stale answer never ends the new account's session.
   */
  private directoryRequestCurrent(
    gen: number,
    sessionGeneration: number,
    token: string,
    signal?: AbortSignal,
  ): boolean {
    return (
      gen === this.generation &&
      this.snapshot.session?.generation === sessionGeneration &&
      this.snapshot.session?.token === token &&
      !signal?.aborted
    )
  }

  /**
   * Maintains the directory labels from the pages of one full listing.
   *
   * A search page only names the members it matched, so it adds labels and says
   * nothing about who the directory dropped. A full listing that reaches every
   * member of the stored snapshot *is* the roster, so its labels replace the
   * previous set and a deleted member loses its label. A page that does not
   * continue the open scan (a gap, another session) abandons it instead of
   * treating a partial list as complete.
   */
  private applyDirectoryPage(
    sessionGeneration: number,
    query: string,
    offset: number,
    page: DirectoryResponse,
    labels: Record<string, string>,
  ): Record<string, string> {
    if (query !== '') {
      this.directoryScan = null
      return labels
    }
    const current = this.directoryScan
    const scan =
      offset === 0
        ? { generation: sessionGeneration, nextOffset: 0, labels: {} as Record<string, string> }
        : current &&
            current.generation === sessionGeneration &&
            current.nextOffset === offset
          ? current
          : null
    if (!scan) {
      this.directoryScan = null
      return labels
    }
    for (const entry of page.entries) scan.labels[entry.account] = entry.display_name
    scan.nextOffset = offset + page.entries.length
    if (scan.nextOffset < page.status.member_count) {
      this.directoryScan = scan
      return labels
    }
    this.directoryScan = null
    return { ...scan.labels }
  }

  /**
   * Ask the server for a directory sync and return the status it reports.
   *
   * The response is pinned to the session and to the listing that were current
   * when it was sent: a superseded or aborted request reports `null` and leaves
   * the stored status alone, so an older answer cannot replace a newer one. A
   * failed or absent adapter reports `null` too; the view then keeps the last
   * status instead of inventing one.
   */
  async requestDirectoryRefresh(signal?: AbortSignal): Promise<DirectoryStatus | null> {
    const session = this.snapshot.session
    const refreshDirectory = this.adapter.refreshDirectory?.bind(this.adapter)
    if (!session || !refreshDirectory) return null
    const gen = this.generation
    const sessionGeneration = session.generation
    const cohort = this.directoryCohort
    const statusIntent = ++this.directoryStatusIntent
    try {
      const response = await refreshDirectory(session, signal)
      if (cohort !== this.directoryCohort) return null
      if (!this.directoryRequestCurrent(gen, sessionGeneration, session.token, signal)) return null
      if (!this.directoryStatusCurrent(statusIntent)) return null
      this.update({ directoryStatus: response.status })
      return response.status
    } catch (cause) {
      if (this.directoryRequestCurrent(gen, sessionGeneration, session.token, signal)) {
        if (this.isUnauthorized(cause)) void this.expire()
      }
      return null
    }
  }

  /** The display name the directory reported for one account, if any. */
  directoryLabel(account: string): string | null {
    return this.snapshot.directoryLabels?.[account] ?? null
  }

  /**
   * Refetch the account directory.
   *
   * The refresh is generation-guarded and replaces only the contact list, so the
   * selected conversation and its history are never clobbered by it. A request
   * sequence keeps an older response from overwriting a newer one, so a
   * directory snapshot taken before an activation cannot revert the state.
   */
  private async refreshContacts(gen: number): Promise<void> {
    const current = this.snapshot.session
    if (!current) return
    const request = ++this.contactsSeq
    try {
      const loaded = await this.loadSidebarContacts(current)
      if (gen !== this.generation) return
      if (this.snapshot.session?.generation !== current.generation) return
      if (request <= this.appliedContactsSeq) return
      this.appliedContactsSeq = request
      this.update({ contacts: loaded })
    } catch (cause) {
      // A failed directory refresh is not fatal; a 401 still ends the session.
      if (this.isUnauthorized(cause)) void this.expire()
      // The next readiness or event retries.
    }
  }

  /**
   * The sidebar's contact set: the realm-aware contact list merged with the
   * traffic-derived peers.
   *
   * An account's contacts *are* its peers; merging both means a name recorded
   * only by inbound traffic still appears, and no name appears twice.
   */
  private async loadSidebarContacts(session: SessionInfo): Promise<Contact[]> {
    const [contacts, peers] = await Promise.all([
      this.adapter.listContacts(session),
      this.adapter.listPeers(session),
    ])
    const byId = new Map<string, Contact>()
    for (const user of [...contacts, ...peers]) {
      if (!byId.has(user.user_id)) byId.set(user.user_id, user)
    }
    return [...byId.values()]
  }

  /**
   * Refetch the conversation list after a send, an inbound event, a reconnect
   * or a binding change. Ordered and deduplicated by the server.
   */
  private async refreshConversations(gen: number): Promise<void> {
    const current = this.snapshot.session
    if (!current) return
    const request = ++this.conversationsSeq
    try {
      const loaded = await this.adapter.listConversations(current)
      if (gen !== this.generation) return
      if (this.snapshot.session?.generation !== current.generation) return
      if (request <= this.appliedConversationsSeq) return
      this.appliedConversationsSeq = request
      this.update({ conversations: loaded })
    } catch (cause) {
      if (this.isUnauthorized(cause)) void this.expire()
    }
  }

  /**
   * Re-read the caller's live RTX connection state.
   *
   * The server reports it on `GET /v1/session`; the event stream has no state
   * frame of its own, so every socket (re)connect is the refresh point. A
   * failed read keeps the last known value instead of guessing, and a `401`
   * still ends the session.
   */
  private async refreshSessionConnection(gen: number): Promise<void> {
    const current = this.snapshot.session
    if (!current) return
    try {
      const identity = await this.adapter.restoreSession(current.endpoint, current.token)
      if (gen !== this.generation) return
      if (this.snapshot.session?.generation !== current.generation) return
      this.update({
        session: { ...current, sessionConnected: identity.sessionConnected },
        sessionConnected: identity.sessionConnected,
      })
    } catch (cause) {
      if (gen !== this.generation) return
      if (this.isUnauthorized(cause)) void this.expire()
    }
  }

  /** Refresh both sidebar groups after an action outside the message path. */
  refreshSidebar(): void {
    if (!this.snapshot.session) return
    const gen = this.generation
    void this.refreshContacts(gen)
    void this.refreshConversations(gen)
  }

  /**
   * Re-read the live connection flag.
   *
   * Used by the development-only mock controls after they change the simulated
   * state; the production UI refreshes it on each socket (re)connect.
   */
  refreshConnection(): void {
    if (!this.snapshot.session) return
    void this.refreshSessionConnection(this.generation)
  }

  /**
   * Add a manual contact.
   *
   * `409` means the name is already a traffic-derived contact: the server
   * refuses rather than promoting a protocol-owned entry, and the message says
   * so instead of pretending the add worked.
   */
  async addContact(peerId: string, remark?: string): Promise<boolean> {
    const current = this.snapshot.session
    const name = peerId.trim()
    if (!current || !name) return false
    const gen = this.generation
    try {
      await this.adapter.addContact(current, name, remark?.trim() || undefined)
      if (gen !== this.generation) return false
      this.update({ error: '' })
      this.refreshSidebar()
      return true
    } catch (cause) {
      if (gen !== this.generation) return false
      if (this.isUnauthorized(cause)) {
        void this.expire()
        return false
      }
      this.update({
        error:
          cause instanceof ApiError && cause.status === 409
            ? errorCopy.contactExists
            : describeError(cause),
      })
      return false
    }
  }

  /** Set or clear a manual contact's local remark. */
  async setContactRemark(peer: string, remark: string | null): Promise<boolean> {
    const current = this.snapshot.session
    if (!current) return false
    const gen = this.generation
    try {
      await this.adapter.updateContact(current, peer, remark?.trim() || null)
      if (gen !== this.generation) return false
      this.update({ error: '' })
      this.refreshSidebar()
      return true
    } catch (cause) {
      if (gen !== this.generation) return false
      if (this.isUnauthorized(cause)) {
        void this.expire()
        return false
      }
      this.update({
        error:
          cause instanceof ApiError && cause.status === 409
            ? errorCopy.contactReadOnly
            : describeError(cause),
      })
      return false
    }
  }

  /** Remove a manual contact; its messages stay readable. */
  async removeContact(peer: string): Promise<boolean> {
    const current = this.snapshot.session
    if (!current) return false
    const gen = this.generation
    try {
      await this.adapter.deleteContact(current, peer)
      if (gen !== this.generation) return false
      this.update({ error: '' })
      this.refreshSidebar()
      return true
    } catch (cause) {
      if (gen !== this.generation) return false
      if (this.isUnauthorized(cause)) {
        void this.expire()
        return false
      }
      this.update({
        error:
          cause instanceof ApiError && cause.status === 409
            ? errorCopy.contactReadOnly
            : describeError(cause),
      })
      return false
    }
  }

  /**
   * Delete the caller's own copy of one conversation.
   *
   * The server removes only rows the caller participates in; the peer's copy
   * and the address-book entry stay. A selected thread is cleared rather than
   * left showing messages that no longer exist.
   */
  async removeConversation(peer: string): Promise<boolean> {
    const current = this.snapshot.session
    if (!current) return false
    const gen = this.generation
    try {
      await this.adapter.deleteConversation(current, peer)
      if (gen !== this.generation) return false
      const selected = this.snapshot.peer === peer
      this.update({
        error: '',
        ...(selected ? { peer: null, messages: [], pending: [], catchUpError: '' } : {}),
      })
      this.refreshSidebar()
      return true
    } catch (cause) {
      if (gen !== this.generation) return false
      if (this.isUnauthorized(cause)) {
        void this.expire()
        return false
      }
      this.update({ error: describeError(cause) })
      return false
    }
  }

  /**
   * Reconnect catch-up: refetch canonical history for the selected peer and
   * merge it, so messages sent while the socket was down reappear. Failures stay
   * actionable and retryable without dropping already-visible messages.
   */
  private async catchUp(peer: string, gen: number): Promise<void> {
    const current = this.snapshot.session
    if (!current || this.snapshot.peer !== peer) return
    // A brand-new typed name has no stored history yet; the history endpoint
    // answers 400 for a peer with no rows, so there is nothing to catch up on.
    if (!this.isKnownPeer(peer)) {
      this.update({ catchUpError: '' })
      return
    }
    this.update({ catchUpError: '' })
    try {
      const loaded = await this.adapter.loadMessages(current, peer)
      if (gen !== this.generation || this.snapshot.peer !== peer) return
      this.mergeHistory(loaded)
    } catch (cause) {
      if (gen !== this.generation || this.snapshot.peer !== peer) return
      if (this.isUnauthorized(cause)) {
        void this.expire()
        return
      }
      this.update({ catchUpError: describeError(cause) })
    }
  }

  /** Retry a failed reconnect catch-up without clearing visible messages. */
  retryCatchUp(): void {
    const peer = this.snapshot.peer
    if (peer) void this.catchUp(peer, this.generation)
  }

  private isUnauthorized(cause: unknown): boolean {
    return cause instanceof ApiError && cause.status === 401
  }

  private async expire(): Promise<void> {
    this.generation += 1
    this.stopSubscription()
    void this.adapter.disconnect()
    this.storage.clearSession()
    this.reset()
    this.update({ state: 'idle', error: errorCopy.sessionExpired })
  }

  /** Public entry point for a component that observed a `401` itself. */
  async sessionExpired(): Promise<void> {
    await this.expire()
  }

  /**
   * The server revoked this client's session (another client signed the
   * account out). The socket frame is authoritative, so the local session is
   * cleared without a further request.
   */
  private async revoked(): Promise<void> {
    this.clearLocalSession()
    this.update({ state: 'idle', error: errorCopy.accessRevoked })
  }

  /**
   * Sign the account out everywhere.
   *
   * The remote logout is awaited: only a confirmed revocation clears the local
   * session, so a failed request never claims the account is signed out. A
   * `401` is itself a confirmed revocation (the token no longer exists). A
   * newer session created meanwhile is left alone.
   */
  async logout(): Promise<void> {
    const current = this.snapshot.session
    if (!current) {
      this.clearLocalSession()
      this.update({ state: 'idle', error: '' })
      return
    }
    let outcome
    try {
      outcome = await this.adapter.logout(current)
    } catch (cause) {
      if (this.snapshot.session !== current) return
      if (cause instanceof ApiError && cause.status === 401) {
        this.clearLocalSession()
        this.update({ state: 'idle', error: errorCopy.accessRevoked })
        return
      }
      // Honest failure: the server did not confirm, so this machine stays
      // signed in and says so.
      this.update({ error: errorCopy.logoutFailed })
      return
    }
    // A newer session (or an expiry) raced this logout; it is not ours to drop.
    if (this.snapshot.session !== current) return
    this.clearLocalSession()
    this.update({
      state: 'idle',
      error: outcome.signed_out ? '' : errorCopy.logoutRaced,
    })
  }

  /** Tear down the transport and local session without any remote call. */
  private clearLocalSession(): void {
    this.generation += 1
    this.stopSubscription()
    void this.adapter.disconnect()
    this.storage.clearSession()
    this.reset()
  }

  private releaseImages(): void {
    for (const url of this.imageUrls.values()) URL.revokeObjectURL(url)
    this.imageUrls.clear()
  }

  private reset(): void {
    this.wasConnected = false
    this.historySeq += 1
    this.contactsSeq = 0
    this.appliedContactsSeq = 0
    this.conversationsSeq = 0
    this.appliedConversationsSeq = 0
    this.directoryScan = null
    // A session change makes every in-flight directory answer stale.
    this.directoryCohort += 1
    this.releaseImages()
    this.update({
      session: null,
      signedIn: false,
      sessionConnected: false,
      contacts: [],
      conversations: [],
      peer: null,
      messages: [],
      pending: [],
      detail: '',
      catchUpError: '',
      restoring: false,
      directoryRevision: 0,
      directoryLabels: {},
      directoryStatus: undefined,
    })
  }

  async selectPeer(next: string): Promise<void> {
    const current = this.snapshot.session
    if (!current) return
    const requestId = ++this.historySeq
    this.update({ peer: next, messages: [], pending: [], error: '', catchUpError: '' })
    const gen = this.generation
    try {
      const loaded = await this.adapter.loadMessages(current, next)
      if (gen !== this.generation) return
      if (requestId !== this.historySeq) return
      if (this.snapshot.peer !== next) return
      this.mergeHistory(loaded)
    } catch (cause) {
      if (gen !== this.generation) return
      if (requestId !== this.historySeq) return
      if (this.snapshot.peer !== next) return
      if (this.isUnauthorized(cause)) {
        void this.expire()
        return
      }
      this.update({ error: describeError(cause) })
    }
  }

  /**
   * Address a recipient by name.
   *
   * A known account — a contact row or a directory member — goes through the
   * ordinary selection, so its history loads. Any other name is a typed
   * unknown: the server routes a recipient that is not an enrolled native
   * account to the legacy gateway, so it is selected without a contact row and
   * without a history request, which would fail for a peer with no rows.
   */
  async composePeer(name: string): Promise<void> {
    const current = this.snapshot.session
    const trimmed = name.trim()
    if (!current || !trimmed) return
    if (this.isKnownPeer(trimmed)) {
      await this.selectPeer(trimmed)
      return
    }
    // Invalidate any in-flight history request so its answer cannot land in
    // this conversation.
    this.historySeq += 1
    this.update({ peer: trimmed, messages: [], pending: [], error: '', catchUpError: '' })
  }

  /** Whether the account is one the client knows: a contact or a directory member. */
  private isKnownPeer(peer: string): boolean {
    return (
      this.snapshot.contacts.some((contact) => contact.user_id === peer) ||
      Object.prototype.hasOwnProperty.call(this.snapshot.directoryLabels ?? {}, peer)
    )
  }

  async send(
    body: string,
    image?: SendMessageImage,
    file?: SendMessageFile,
    target?: SendTarget,
  ): Promise<boolean> {
    const current = this.snapshot.session
    const recipient = this.snapshot.peer
    if (!current || !recipient) return false
    // A send belongs to the conversation it was composed for. An image or a
    // file is read asynchronously, so the user may switch peer or account while
    // the bytes load; refusing here keeps the message out of the wrong thread
    // and account.
    if (target && (target.peer !== recipient || target.token !== current.token)) return false
    const trimmed = body.trim()
    if (!trimmed && !image && !file) return false
    if (this.snapshot.sessionConnected === false) {
      this.update({
        pending: [
          ...this.snapshot.pending,
          {
            clientMessageId: crypto.randomUUID(),
            recipientId: recipient,
            body: trimmed,
            image,
            file,
            fileBytes: pendingFileBytes(file),
            status: 'failed',
            error: errorCopy.rtxDisconnected,
          },
        ],
      })
      return true
    }
    if (this.snapshot.state !== 'connected') {
      this.update({
        pending: [
          ...this.snapshot.pending,
          {
            clientMessageId: crypto.randomUUID(),
            recipientId: recipient,
            body: trimmed,
            image,
            file,
            fileBytes: pendingFileBytes(file),
            status: 'failed',
            error: errorCopy.notConnected,
          },
        ],
      })
      return true
    }
    await this.deliver(current, recipient, trimmed, crypto.randomUUID(), image, file)
    return true
  }

  /** Retry a failed pending message with the same client id (no silent new UUID). */
  async retry(clientMessageId: string): Promise<void> {
    const current = this.snapshot.session
    const item = this.snapshot.pending.find((p) => p.clientMessageId === clientMessageId)
    if (!current || !item) return
    if (this.snapshot.sessionConnected === false) {
      this.update({
        pending: this.snapshot.pending.map((p) =>
          p.clientMessageId === clientMessageId
            ? { ...p, status: 'failed' as const, error: errorCopy.rtxDisconnected }
            : p,
        ),
      })
      return
    }
    if (this.snapshot.state !== 'connected') {
      this.update({
        pending: this.snapshot.pending.map((p) =>
          p.clientMessageId === clientMessageId
            ? { ...p, status: 'failed' as const, error: errorCopy.notConnected }
            : p,
        ),
      })
      return
    }
    this.update({
      pending: this.snapshot.pending.map((p) =>
        p.clientMessageId === clientMessageId
          ? { ...p, status: 'sending' as const, error: undefined }
          : p,
      ),
    })
    await this.deliver(current, item.recipientId, item.body, clientMessageId, item.image, item.file)
  }

  /**
   * Object URL for one message's inline image, or `null` when it cannot be
   * loaded.
   *
   * The bytes are fetched with the session token, so the URL is a short-lived
   * blob URL held by this service and revoked when the session ends.
   */
  async loadMessageImage(messageId: string): Promise<string | null> {
    const cached = this.imageUrls.get(messageId)
    if (cached) return cached
    const session = this.snapshot.session
    if (!session) return null
    const gen = this.generation
    const pending = this.imageLoads.get(messageId)
    if (pending?.generation === gen) return pending.promise
    const entry = {
      generation: gen,
      promise: (async () => {
        try {
          const blob = await this.adapter.loadMessageImage(session, messageId)
          if (!this.isSameSession(gen, session)) return null
          const url = URL.createObjectURL(blob)
          this.imageUrls.set(messageId, url)
          return url
        } catch {
          return null
        }
      })(),
    }
    this.imageLoads.set(messageId, entry)
    try {
      return await entry.promise
    } finally {
      if (this.imageLoads.get(messageId) === entry) this.imageLoads.delete(messageId)
    }
  }

  /**
   * The stored bytes of one message's ordinary file, for an explicit download.
   *
   * Unlike images there is no object-URL cache: the caller saves the blob
   * directly, so nothing is held and nothing needs revoking.
   *
   * The request is pinned to the session it started under: if the account is
   * signed out or switched while the bytes are in flight, the result is dropped
   * (`null`) instead of being handed to a caller that may already belong to a
   * different identity. The optional signal lets a caller abort the fetch when
   * the requesting component goes away.
   */
  async loadMessageFile(messageId: string, signal?: AbortSignal): Promise<Blob | null> {
    const session = this.snapshot.session
    if (!session) return null
    const gen = this.generation
    try {
      const blob = await this.adapter.loadMessageFile(session, messageId, signal)
      if (!this.isSameSession(gen, session)) return null
      return blob
    } catch {
      return null
    }
  }

  /** Whether `gen` and `session` still describe the installed identity. */
  private isSameSession(gen: number, session: SessionInfo): boolean {
    if (gen !== this.generation) return false
    const current = this.snapshot.session
    return (
      current !== null &&
      current.token === session.token &&
      current.user.user_id === session.user.user_id
    )
  }

  private async deliver(
    session: SessionInfo,
    recipientId: string,
    body: string,
    clientMessageId: string,
    image?: SendMessageImage,
    file?: SendMessageFile,
  ): Promise<void> {
    if (!this.snapshot.pending.some((p) => p.clientMessageId === clientMessageId)) {
      this.update({
        pending: [
          ...this.snapshot.pending,
          { clientMessageId, recipientId, body, image, file, fileBytes: pendingFileBytes(file), status: 'sending' },
        ],
      })
    }
    const gen = this.generation
    try {
      const accepted = await this.adapter.sendMessage(session, {
        client_message_id: clientMessageId,
        recipient_id: recipientId,
        body,
        ...(image ? { image } : {}),
        ...(file ? { file } : {}),
      })
      if (gen !== this.generation) return
      this.applyMessage(accepted)
      // The recipient may have been activated in the meantime; keep the
      // per-contact route label honest and let a newly addressed name appear
      // in the sidebar without a reload.
      void this.refreshContacts(gen)
      void this.refreshConversations(gen)
    } catch (cause) {
      if (gen !== this.generation) return
      if (this.isUnauthorized(cause)) {
        void this.expire()
        return
      }
      this.update({
        pending: this.snapshot.pending.map((item) =>
          item.clientMessageId === clientMessageId
            ? { ...item, status: 'failed' as const, error: describeError(cause) }
            : item,
        ),
      })
    }
  }
}

export function createChatService(adapter: ChatAdapter = nativeAdapter): ChatService {
  return new ChatService(adapter)
}
