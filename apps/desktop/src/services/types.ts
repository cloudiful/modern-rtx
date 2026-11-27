import type { components } from '../generated/native-api'

export type User = components['schemas']['User']
export type Message = components['schemas']['Message']
export type MessageImageInfo = components['schemas']['MessageImageInfo']
export type MessageFileInfo = components['schemas']['MessageFileInfo']
export type SendMessageRequest = components['schemas']['SendMessageRequest']
export type SendMessageImage = components['schemas']['SendMessageImage']
export type SendMessageFile = components['schemas']['SendMessageFile']
export type CreateSessionRequest = components['schemas']['CreateSessionRequest']
export type CreateSessionResponse = components['schemas']['CreateSessionResponse']
export type ErrorResponse = components['schemas']['ErrorResponse']
export type ServerFrame = components['schemas']['ServerFrame']
export type Realm = components['schemas']['Realm']
export type Route = components['schemas']['Route']
export type GatewayOutcome = components['schemas']['GatewayOutcome']
export type LogoutResponse = components['schemas']['LogoutResponse']
export type SessionResponse = components['schemas']['SessionResponse']
export type ConversationSummary = components['schemas']['ConversationSummary']
export type ConversationsResponse = components['schemas']['ConversationsResponse']
export type PeersResponse = components['schemas']['PeersResponse']
export type Contact = components['schemas']['Contact']
export type ContactSource = components['schemas']['ContactSource']
export type AddContactRequest = components['schemas']['AddContactRequest']
export type UpdateContactRequest = components['schemas']['UpdateContactRequest']
export type DeleteContactResponse = components['schemas']['DeleteContactResponse']
export type DeleteConversationResponse = components['schemas']['DeleteConversationResponse']
export type DirectoryEntry = components['schemas']['DirectoryEntry']
export type DirectoryStatus = components['schemas']['DirectoryStatus']
export type DirectoryResponse = components['schemas']['DirectoryResponse']
export type DirectoryRefreshResponse = components['schemas']['DirectoryRefreshResponse']

/** One bounded directory page request. */
export interface DirectoryQuery {
  offset: number
  limit: number
  /** Case-insensitive substring over account and display name. */
  q?: string
}

/** Connection lifecycle exposed to the UI. */
export type ConnectionState = 'idle' | 'connecting' | 'connected' | 'offline' | 'error'

/** Honest capability report for the transport adapter. */
export interface AdapterCapabilities {
  label: string
  available: boolean
  supportsText: boolean
}

/** Live session handed out by an adapter. */
export interface SessionInfo {
  endpoint: string
  token: string
  user: User
  expiresAt: string
  /** Monotonic token used to ignore results from superseded sessions. */
  generation: number
  /**
   * Whether a live legacy RTX session is held for the account.
   *
   * A credential sign-in holds the session whose LOGIN verified the password;
   * a session issued without a live connection reports `false`.
   */
  sessionConnected: boolean
}

/** RTX credentials carried only in the sign-in request body. */
export interface RtxCredentials {
  serverHost: string
  serverPort: number
  password: string
}

/** Options of one session request. */
export interface ConnectOptions {
  endpoint: string
  userId: string
  /**
   * The RTX server address and password, carried in the JSON body only.
   */
  credentials: RtxCredentials
}

/** Identity and expiry returned when an existing token is revalidated. */
export interface SessionIdentity {
  endpoint: string
  user: User
  expiresAt: string
  /** Whether a live legacy RTX session is held for the account. */
  sessionConnected: boolean
}

export interface SubscriptionHandlers {
  onMessage(message: Message): void
  /** The server activated an account; the directory must be refetched. */
  onContactsChanged(): void
  /**
   * The account's RTX directory snapshot was replaced; the open directory view
   * refetches its first page. Optional so a test double may ignore it.
   */
  onDirectoryChanged?(): void
  onState(state: ConnectionState, detail?: string): void
  onExpired(): void
  /**
   * The server revoked this client's session account-wide.
   *
   * It is sent before the socket closes, so the UI can clear the local
   * session instead of believing it is still signed in.
   */
  onAccessRevoked(): void
}

/**
 * The address book and the conversation-deletion endpoints.
 *
 * The server enforces the rights: `rtx` entries are read-only and answer `409`,
 * `manual` entries can be edited and deleted.
 */
export interface ContactApi {
  /** Add a manual contact (`POST /v1/contacts`). */
  addContact(session: SessionInfo, peerId: string, remark?: string): Promise<Contact>
  /** Set or clear a manual contact's local remark (`PATCH /v1/contacts/{peer}`). */
  updateContact(session: SessionInfo, peer: string, remark: string | null): Promise<Contact>
  /** Remove a manual contact; its messages stay (`DELETE /v1/contacts/{peer}`). */
  deleteContact(session: SessionInfo, peer: string): Promise<DeleteContactResponse>
  /** Delete only the caller's messages with one peer (`DELETE /v1/conversations/{peer}`). */
  deleteConversation(session: SessionInfo, peer: string): Promise<DeleteConversationResponse>
}

/**
 * Compile-time transport boundary. The application service depends only on this
 * interface; the native adapter implements HTTP plus the authenticated
 * WebSocket. There is a single transport: the server API.
 */
export interface ChatAdapter extends ContactApi {
  capabilities: AdapterCapabilities
  connect(options: ConnectOptions): Promise<SessionInfo>
  /**
   * Revalidate a token persisted earlier and return the identity the server
   * reports for it.
   *
   * A `401` (or any transport failure) means the token is no longer usable and
   * the caller must forget it.
   */
  restoreSession(endpoint: string, token: string): Promise<SessionIdentity>
  /**
   * Sign the account out everywhere (`POST /v1/logout`).
   *
   * The server revokes every web session of the account and stops the live RTX
   * session; the caller clears local state only after this resolves. A failure
   * means the server did not confirm the sign-out, so the caller must not claim
   * the account is signed out.
   */
  logout(session: SessionInfo): Promise<LogoutResponse>
  disconnect(): Promise<void>
  listContacts(session: SessionInfo): Promise<Contact[]>
  /**
   * One bounded page of the read-only RTX directory (`GET /v1/directory`).
   *
   * Optional so an existing test double stays valid; the service degrades to an
   * empty directory when the adapter does not implement it.
   */
  getDirectory?(
    session: SessionInfo,
    query: DirectoryQuery,
    signal?: AbortSignal,
  ): Promise<DirectoryResponse>
  /** Start a directory sync and read the status (`POST /v1/directory/refresh`). */
  refreshDirectory?(session: SessionInfo, signal?: AbortSignal): Promise<DirectoryRefreshResponse>
  /** The caller's traffic-derived peers and manual contacts (`GET /v1/peers`). */
  listPeers(session: SessionInfo): Promise<Contact[]>
  /** The caller's conversations, newest first (`GET /v1/conversations`). */
  listConversations(session: SessionInfo): Promise<ConversationSummary[]>
  loadMessages(session: SessionInfo, peer: string): Promise<Message[]>
  /**
   * The stored bytes of one message's inline image.
   *
   * The route is authenticated, so the bytes are fetched with the session
   * token instead of being put in an `<img src>` URL. A missing or forbidden
   * image rejects like any other HTTP error.
   */
  loadMessageImage(session: SessionInfo, messageId: string): Promise<Blob>
  /**
   * The stored bytes of one message's inline ordinary file.
   *
   * The route is authenticated the same way; the caller decides what to do with
   * the blob (saving it). A missing or forbidden file rejects like any other
   * HTTP error. `signal` aborts the request when the requesting view goes away.
   */
  loadMessageFile(session: SessionInfo, messageId: string, signal?: AbortSignal): Promise<Blob>
  sendMessage(session: SessionInfo, request: SendMessageRequest): Promise<Message>
  subscribe(session: SessionInfo, handlers: SubscriptionHandlers): () => void
}
