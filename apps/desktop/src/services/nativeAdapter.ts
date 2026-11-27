import type {
  AdapterCapabilities,
  ChatAdapter,
  ConnectionState,
  Contact,
  ConversationSummary,
  DeleteContactResponse,
  DeleteConversationResponse,
  DirectoryQuery,
  DirectoryRefreshResponse,
  DirectoryResponse,
  SessionIdentity,
  SessionInfo,
  SubscriptionHandlers,
} from './types'
import type {
  CreateSessionRequest,
  CreateSessionResponse,
  ErrorResponse,
  LogoutResponse,
  Message,
  SendMessageRequest,
  ServerFrame,
  SessionResponse,
} from './types'
import { parseEndpoint } from './endpoint'
import { browserSessionStore } from '../sessionStorage'

/** Minimal injected WebSocket surface (keeps the adapter testable in Node). */
export interface WebSocketLike {
  send(data: string): void
  close(): void
  readyState: number
  onopen: (() => void) | null
  onmessage: ((event: { data: unknown }) => void) | null
  onerror: ((event: unknown) => void) | null
  onclose: (() => void) | null
}

export interface NativeAdapterOptions {
  fetchImpl?: typeof fetch
  webSocketFactory?: (url: string) => WebSocketLike
  reconnectDelaysMs?: number[]
  /** How long a socket may stay unopened or unready before it is recycled. */
  webSocketHandshakeTimeoutMs?: number
}

/** HTTP error carrying the server's bounded protocol code. */
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message?: string,
  ) {
    super(message ?? code)
    this.name = 'ApiError'
  }
}

const CAPABILITIES: AdapterCapabilities = {
  label: '服务器 API',
  available: true,
  supportsText: true,
}

async function readBody(response: Response): Promise<unknown> {
  const text = await response.text()
  if (!text) return undefined
  try {
    return JSON.parse(text)
  } catch {
    return text
  }
}

function toApiError(response: Response, body: unknown): ApiError {
  const error = body as ErrorResponse | undefined
  return new ApiError(response.status, error?.code ?? 'http_error', error?.message)
}

/** Create the native HTTP + authenticated WebSocket adapter. */
export function createNativeAdapter(options: NativeAdapterOptions = {}): ChatAdapter {
  const fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis)
  const createSocket =
    options.webSocketFactory ??
    ((url: string) => new WebSocket(url) as unknown as WebSocketLike)
  const reconnectDelays = options.reconnectDelaysMs ?? [500, 1000, 2000, 5000]
  const handshakeTimeoutMs = options.webSocketHandshakeTimeoutMs ?? 10_000

  // Only `connect` and `disconnect` advance this counter. A restored session
  // never passes through `connect`, so the subscription must not compare a
  // caller-supplied generation against it: that mismatch left a restored page
  // stuck on "connecting" with no socket at all.
  let connectGeneration = 0
  let socket: WebSocketLike | null = null
  let reconnectTimer: ReturnType<typeof setTimeout> | null = null
  let handshakeTimer: ReturnType<typeof setTimeout> | null = null
  let connectController: AbortController | null = null
  let attempt = 0
  let disposed = true
  let session: SessionInfo | null = null
  let handlers: SubscriptionHandlers | null = null

  function request<T>(url: string, init: RequestInit & { token?: string }): Promise<T> {
    const headers = new Headers(init.headers)
    if (init.token) headers.set('authorization', `Bearer ${init.token}`)
    return fetchImpl(url, { ...init, headers }).then(async (response) => {
      const body = await readBody(response)
      if (!response.ok) {
        // Any authenticated endpoint answering 401 means the persisted token
        // is no longer usable; drop it rather than retrying with it later.
        if (response.status === 401) browserSessionStore.clearSession()
        throw toApiError(response, body)
      }
      return body as T
    })
  }

  function current(gen: number): boolean {
    return !disposed && session?.generation === gen
  }

  function clearReconnect(): void {
    if (reconnectTimer !== null) {
      clearTimeout(reconnectTimer)
      reconnectTimer = null
    }
  }

  function clearHandshakeTimer(): void {
    if (handshakeTimer !== null) {
      clearTimeout(handshakeTimer)
      handshakeTimer = null
    }
  }

  function openSocket(gen: number): void {
    if (!session || !handlers || !current(gen)) return
    const { ws } = parseEndpoint(session.endpoint)
    const created = createSocket(`${ws}/v1/events`)
    socket = created
    // A socket that never opens (a proxy that accepts TCP but never answers the
    // upgrade) or opens but never sends `ready` used to leave the UI on
    // "connecting" forever. Recycle it and let the normal backoff recover.
    let timedOut = false
    clearHandshakeTimer()
    handshakeTimer = setTimeout(() => {
      if (!current(gen) || socket !== created) return
      timedOut = true
      handshakeTimer = null
      socket = null
      handlers?.onState('offline', 'reconnecting')
      try {
        created.close()
      } catch {
        // A socket that cannot close is already unusable.
      }
      scheduleReconnect(gen)
    }, handshakeTimeoutMs)
    created.onopen = () => {
      if (!current(gen) || socket !== created || !session) return
      created.send(
        JSON.stringify({
          type: 'authenticate',
          token: session.token,
          protocol_version: 1,
        }),
      )
    }
    created.onmessage = (event) => {
      if (!current(gen) || socket !== created || !handlers) return
      const frame = parseServerFrame(event.data)
      if (!frame) return
      if (frame.type === 'ready') {
        clearHandshakeTimer()
        attempt = 0
        handlers.onState('connected')
      } else if (frame.type === 'message') {
        handlers.onMessage(frame.message)
      } else if (frame.type === 'contacts_changed') {
        handlers.onContactsChanged()
      } else if (frame.type === 'directory_changed') {
        handlers.onDirectoryChanged?.()
      } else if (frame.type === 'access_revoked') {
        // The server is about to close this socket: the account was signed out
        // elsewhere, so the local session must be cleared rather than kept as
        // if it were still valid.
        handlers.onAccessRevoked()
      } else {
        handlers.onState('error', frame.message)
        if (frame.code === 'unauthorized') {
          handlers.onExpired()
        }
      }
    }
    created.onerror = () => {
      if (current(gen)) handlers?.onState('error', 'connection error')
    }
    created.onclose = () => {
      clearHandshakeTimer()
      if (socket === created) socket = null
      if (!current(gen) || !handlers) return
      if (disposed || timedOut) return
      handlers.onState('offline', 'reconnecting')
      scheduleReconnect(gen)
    }
  }

  function scheduleReconnect(gen: number): void {
    if (!current(gen)) return
    clearReconnect()
    const delay = reconnectDelays[Math.min(attempt, reconnectDelays.length - 1)] ?? 5000
    attempt += 1
    reconnectTimer = setTimeout(() => {
      reconnectTimer = null
      if (current(gen)) openSocket(gen)
    }, delay)
  }

  return {
    capabilities: CAPABILITIES,

    async connect({ endpoint, userId, credentials }): Promise<SessionInfo> {
      const parsed = parseEndpoint(endpoint)
      const gen = ++connectGeneration
      disposed = false
      const controller = new AbortController()
      connectController = controller
      try {
        // The password appears only in this JSON body: the URL carries nothing
        // but the route, and no header is built from it.
        const request: CreateSessionRequest = {
          user_id: userId,
          server_host: credentials.serverHost,
          server_port: credentials.serverPort,
          password: credentials.password,
        }
        const response = await fetchImpl(`${parsed.http}/v1/sessions`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(request),
          signal: controller.signal,
        })
        const body = await readBody(response)
        if (!response.ok) throw toApiError(response, body)
        if (connectGeneration !== gen) {
          throw new ApiError(0, 'superseded', 'Session superseded by a newer connection')
        }
        const data = body as CreateSessionResponse
        return {
          endpoint: parsed.http,
          token: data.token,
          user: data.user,
          expiresAt: data.expires_at,
          generation: gen,
          sessionConnected: data.session_connected,
        }
      } finally {
        if (connectController === controller) connectController = null
      }
    },

    async restoreSession(endpoint: string, token: string): Promise<SessionIdentity> {
      const parsed = parseEndpoint(endpoint)
      const body = await request<SessionResponse>(`${parsed.http}/v1/session`, {
        method: 'GET',
        token,
      })
      return {
        endpoint: parsed.http,
        user: body.user,
        expiresAt: body.expires_at,
        sessionConnected: body.session_connected,
      }
    },

    async disconnect(): Promise<void> {
      connectGeneration += 1
      disposed = true
      connectController?.abort()
      connectController = null
      clearReconnect()
      clearHandshakeTimer()
      const closing = socket
      socket = null
      closing?.close()
      session = null
      handlers = null
    },

    async listContacts(target: SessionInfo): Promise<Contact[]> {
      const body = await request<{ contacts: Contact[] }>(`${target.endpoint}/v1/contacts`, {
        method: 'GET',
        token: target.token,
      })
      return body.contacts
    },

    async listPeers(target: SessionInfo): Promise<Contact[]> {
      const body = await request<{ peers: Contact[] }>(`${target.endpoint}/v1/peers`, {
        method: 'GET',
        token: target.token,
      })
      return body.peers
    },

    async getDirectory(
      target: SessionInfo,
      query: DirectoryQuery,
      signal?: AbortSignal,
    ): Promise<DirectoryResponse> {
      const params = new URLSearchParams({
        offset: String(query.offset),
        limit: String(query.limit),
      })
      if (query.q) params.set('q', query.q)
      return request<DirectoryResponse>(`${target.endpoint}/v1/directory?${params.toString()}`, {
        method: 'GET',
        token: target.token,
        signal,
      })
    },

    async refreshDirectory(
      target: SessionInfo,
      signal?: AbortSignal,
    ): Promise<DirectoryRefreshResponse> {
      return request<DirectoryRefreshResponse>(`${target.endpoint}/v1/directory/refresh`, {
        method: 'POST',
        token: target.token,
        signal,
      })
    },

    async listConversations(target: SessionInfo): Promise<ConversationSummary[]> {      const body = await request<{ conversations: ConversationSummary[] }>(
        `${target.endpoint}/v1/conversations`,
        { method: 'GET', token: target.token },
      )
      return body.conversations
    },

    async loadMessages(target: SessionInfo, peer: string): Promise<Message[]> {
      const query = new URLSearchParams({ peer })
      const body = await request<{ messages: Message[] }>(
        `${target.endpoint}/v1/messages?${query.toString()}`,
        { method: 'GET', token: target.token },
      )
      return body.messages
    },

    async loadMessageImage(target: SessionInfo, messageId: string): Promise<Blob> {
      const response = await fetchImpl(
        `${target.endpoint}/v1/messages/${encodeURIComponent(messageId)}/image`,
        { method: 'GET', headers: { authorization: `Bearer ${target.token}` } },
      )
      if (!response.ok) {
        if (response.status === 401) browserSessionStore.clearSession()
        throw toApiError(response, await readBody(response))
      }
      return response.blob()
    },

    async loadMessageFile(
      target: SessionInfo,
      messageId: string,
      signal?: AbortSignal,
    ): Promise<Blob> {
      const response = await fetchImpl(
        `${target.endpoint}/v1/messages/${encodeURIComponent(messageId)}/file`,
        {
          method: 'GET',
          headers: { authorization: `Bearer ${target.token}` },
          signal,
        },
      )
      if (!response.ok) {
        if (response.status === 401) browserSessionStore.clearSession()
        throw toApiError(response, await readBody(response))
      }
      return response.blob()
    },

    async sendMessage(target: SessionInfo, payload: SendMessageRequest): Promise<Message> {
      return request<Message>(`${target.endpoint}/v1/messages`, {
        method: 'POST',
        token: target.token,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      })
    },

    async logout(target: SessionInfo): Promise<LogoutResponse> {
      return request<LogoutResponse>(`${target.endpoint}/v1/logout`, {
        method: 'POST',
        token: target.token,
      })
    },

    async addContact(target: SessionInfo, peerId: string, remark?: string): Promise<Contact> {
      // The optional remark is omitted rather than sent empty so the server
      // stores "no label" instead of a blank one.
      const body = await request<{ contact: Contact }>(`${target.endpoint}/v1/contacts`, {
        method: 'POST',
        token: target.token,
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(remark === undefined ? { peer_id: peerId } : { peer_id: peerId, remark }),
      })
      return body.contact
    },

    async updateContact(
      target: SessionInfo,
      peer: string,
      remark: string | null,
    ): Promise<Contact> {
      const body = await request<{ contact: Contact }>(
        `${target.endpoint}/v1/contacts/${encodeURIComponent(peer)}`,
        {
          method: 'PATCH',
          token: target.token,
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ remark }),
        },
      )
      return body.contact
    },

    async deleteContact(target: SessionInfo, peer: string): Promise<DeleteContactResponse> {
      return request<DeleteContactResponse>(
        `${target.endpoint}/v1/contacts/${encodeURIComponent(peer)}`,
        { method: 'DELETE', token: target.token },
      )
    },

    async deleteConversation(
      target: SessionInfo,
      peer: string,
    ): Promise<DeleteConversationResponse> {
      return request<DeleteConversationResponse>(
        `${target.endpoint}/v1/conversations/${encodeURIComponent(peer)}`,
        { method: 'DELETE', token: target.token },
      )
    },

    subscribe(target: SessionInfo, subscriptionHandlers: SubscriptionHandlers): () => void {
      session = target
      handlers = subscriptionHandlers
      disposed = false
      attempt = 0
      const gen = target.generation
      subscriptionHandlers.onState('connecting')
      openSocket(gen)
      return () => {
        if (session?.generation === gen) {
          disposed = true
        }
        clearReconnect()
        clearHandshakeTimer()
        const closing = socket
        socket = null
        closing?.close()
      }
    },
  }
}

function parseServerFrame(data: unknown): ServerFrame | null {
  if (typeof data !== 'string') return null
  let parsed: unknown
  try {
    parsed = JSON.parse(data)
  } catch {
    return null
  }
  if (typeof parsed !== 'object' || parsed === null) return null
  const frame = parsed as {
    type?: unknown
    user?: unknown
    message?: unknown
    code?: unknown
    protocol_version?: unknown
  }
  switch (frame.type) {
    case 'ready':
      return typeof frame.protocol_version === 'number' && typeof frame.user === 'object'
        ? (parsed as ServerFrame)
        : null
    case 'message':
      return typeof frame.message === 'object' ? (parsed as ServerFrame) : null
    case 'contacts_changed':
      return parsed as ServerFrame
    case 'directory_changed':
      return parsed as ServerFrame
    case 'access_revoked':
      return parsed as ServerFrame
    case 'error':
      return typeof frame.message === 'string' ? (parsed as ServerFrame) : null
    default:
      return null
  }
}

/** Connection state re-export for consumers that only import the adapter. */
export type { ConnectionState }
