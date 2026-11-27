import { beforeEach, describe, expect, it } from 'vitest'

import { defaultEndpoint } from './endpoint'
import { ChatService } from './chatService'
import { ApiError, createNativeAdapter, type WebSocketLike } from './nativeAdapter'
import type { SessionStore, StoredSession } from '../sessionStorage'
import { SESSION_STORAGE_KEY } from '../sessionStorage'
import type {
  ChatAdapter,
  Contact,
  SessionIdentity,
  SessionInfo,
  SubscriptionHandlers,
  User,
} from './types'

const USER: User = {
  user_id: 'account-a',
  display_name: 'account-a',
  realm: 'rtx',
  native_enrolled: true,
}

const STORED: StoredSession = {
  endpoint: defaultEndpoint(),
  token: 'stored-token',
  user: USER,
  expiresAt: '2036-01-01T00:00:00Z',
  sessionConnected: true,
}

class MemoryStore implements SessionStore {
  session: StoredSession | null = null
  account: string | null = null
  saves = 0

  loadSession(): StoredSession | null {
    return this.session
  }
  saveSession(session: StoredSession): void {
    this.saves += 1
    this.session = session
  }
  clearSession(): void {
    this.session = null
  }
  loadRtxAccount(): string | null {
    return this.account
  }
  saveRtxAccount(account: string): void {
    this.account = account
  }
}

class FakeSocket implements WebSocketLike {
  static instances: FakeSocket[] = []
  sent: string[] = []
  readyState = 0
  onopen: (() => void) | null = null
  onmessage: ((event: { data: unknown }) => void) | null = null
  onerror: ((event: unknown) => void) | null = null
  onclose: (() => void) | null = null

  constructor(readonly url: string) {
    FakeSocket.instances.push(this)
  }

  send(data: string): void {
    this.sent.push(data)
  }

  close(): void {
    this.readyState = 3
  }

  open(): void {
    this.readyState = 1
    this.onopen?.()
  }

  emit(data: unknown): void {
    this.onmessage?.({ data })
  }
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

interface FakeOptions {
  restore?: (endpoint: string, token: string) => Promise<SessionIdentity>
  contacts?: () => Promise<Contact[]>
  messages?: () => Promise<never[]>
}

function fakeAdapter(options: FakeOptions = {}): ChatAdapter {
  return {
    capabilities: { label: '测试服务', available: true, supportsText: true },
    connect: async (): Promise<SessionInfo> => {
      throw new Error('connect is not used by restore tests')
    },
    restoreSession:
      options.restore ??
      (async (endpoint) => ({
        endpoint,
        user: USER,
        expiresAt: STORED.expiresAt,
        sessionConnected: true,
      })),
    disconnect: async () => {},
    logout: async () => ({ revoked_sessions: 1, signed_out: true }),
    listPeers: async () => [],
    listConversations: async () => [],
    listContacts: options.contacts ?? (async () => []),
    loadMessages: options.messages ?? (async () => []),
    loadMessageImage: async () => {
      throw new Error('unused')
    },
    loadMessageFile: async () => {
      throw new Error('unused')
    },
    sendMessage: async () => {
      throw new Error('unused')
    },
    addContact: async () => {
      throw new Error('unused')
    },
    updateContact: async () => {
      throw new Error('unused')
    },
    deleteContact: async () => ({ removed: false }),
    deleteConversation: async () => ({ removed: 0 }),
    subscribe: (_session: SessionInfo, _handlers: SubscriptionHandlers) => () => {},
  }
}

describe('session restore', () => {
  let store: MemoryStore

  beforeEach(() => {
    store = new MemoryStore()
    store.session = { ...STORED }
  })

  it('restores a persisted token into the signed-in state without the sign-in form', async () => {
    const service = new ChatService(fakeAdapter(), store)

    await expect(service.restore()).resolves.toBe(true)

    const snapshot = service.getSnapshot()
    expect(snapshot.signedIn).toBe(true)
    expect(snapshot.restoring).toBe(false)
    expect(snapshot.session?.token).toBe('stored-token')
    expect(snapshot.session?.user.user_id).toBe('account-a')
    expect(snapshot.session?.sessionConnected).toBe(true)
    // The identity the server returned is what gets re-persisted.
    expect(store.session?.user.user_id).toBe('account-a')
  })

  it('discards a restored session whose RTX connection is gone', async () => {
    const service = new ChatService(
      fakeAdapter({
        restore: async (endpoint) => ({
          endpoint,
          user: USER,
          expiresAt: STORED.expiresAt,
          sessionConnected: false,
        }),
      }),
      store,
    )

    await expect(service.restore()).resolves.toBe(false)

    const snapshot = service.getSnapshot()
    expect(store.session).toBeNull()
    expect(snapshot.signedIn).toBe(false)
    expect(snapshot.session).toBeNull()
    expect(snapshot.restoring).toBe(false)
    expect(snapshot.state).toBe('idle')
    expect(snapshot.error).toBe('')
  })

  it('restores a session that reports a live RTX connection', async () => {
    const service = new ChatService(fakeAdapter(), store)

    await expect(service.restore()).resolves.toBe(true)

    const snapshot = service.getSnapshot()
    expect(snapshot.signedIn).toBe(true)
    expect(snapshot.sessionConnected).toBe(true)
    expect(store.session?.token).toBe('stored-token')
  })

  it('restores over the real adapter and reaches the connected event stream', async () => {
    FakeSocket.instances = []
    const adapter = createNativeAdapter({
      fetchImpl: (async (input: RequestInfo | URL) => {
        const url = String(input)
        if (url.endsWith('/v1/session')) {
          return jsonResponse({
            user: USER,
            expires_at: STORED.expiresAt,
            protocol_version: 1,
            session_connected: true,
          })
        }
        if (url.endsWith('/v1/contacts')) return jsonResponse({ contacts: [] })
        if (url.endsWith('/v1/peers')) return jsonResponse({ peers: [] })
        if (url.endsWith('/v1/conversations')) return jsonResponse({ conversations: [] })
        return jsonResponse({ code: 'not_found' }, 404)
      }) as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })
    const service = new ChatService(adapter, store)

    await expect(service.restore()).resolves.toBe(true)
    expect(service.getSnapshot().signedIn).toBe(true)
    expect(service.getSnapshot().state).toBe('connecting')
    expect(FakeSocket.instances).toHaveLength(1)

    const socket = FakeSocket.instances[0]!
    socket.open()
    socket.emit(JSON.stringify({ type: 'ready', user: USER, protocol_version: 1 }))
    expect(service.getSnapshot().state).toBe('connected')
  })

  it('clears a token the server rejects and lands on the sign-in screen', async () => {
    const service = new ChatService(
      fakeAdapter({
        restore: async () => {
          throw new ApiError(401, 'unauthorized', 'invalid or expired token')
        },
      }),
      store,
    )

    await expect(service.restore()).resolves.toBe(false)

    const snapshot = service.getSnapshot()
    expect(store.session).toBeNull()
    expect(snapshot.signedIn).toBe(false)
    expect(snapshot.session).toBeNull()
    expect(snapshot.restoring).toBe(false)
  })

  it('drops the token when an authenticated API call answers 401', async () => {
    const service = new ChatService(
      fakeAdapter({
        messages: async () => {
          throw new ApiError(401, 'unauthorized', 'expired')
        },
      }),
      store,
    )
    await service.restore()
    expect(service.getSnapshot().signedIn).toBe(true)

    await service.composePeer('peer-account')
    await service.selectPeer('peer-account')

    expect(store.session).toBeNull()
    expect(service.getSnapshot().signedIn).toBe(false)
  })

  it('keeps a stored token when the server is merely unreachable', async () => {
    const service = new ChatService(
      fakeAdapter({
        restore: async () => {
          throw new Error('network down')
        },
      }),
      store,
    )

    await expect(service.restore()).resolves.toBe(false)
    expect(store.session?.token).toBe('stored-token')
    expect(service.getSnapshot().signedIn).toBe(false)
  })

  it('never writes the password to storage on an RTX sign-in', async () => {
    const service = new ChatService(
      {
        ...fakeAdapter(),
        connect: async (options) => ({
          endpoint: options.endpoint,
          token: 'fresh-token',
          user: USER,
          expiresAt: STORED.expiresAt,
          generation: 1,
          sessionConnected: true,
        }),
      },
      store,
    )

    await service.loginWithRtx('account-a', {
      serverHost: '192.0.2.10',
      serverPort: 8000,
      password: 'synthetic-pw',
    })

    expect(service.getSnapshot().signedIn).toBe(true)
    const persisted = JSON.stringify(store.session)
    expect(persisted).not.toContain('synthetic-pw')
    expect(persisted).not.toContain('password')
    expect(persisted).not.toContain('credential')
    expect(store.account).toBe('account-a')
  })

  it('stores only the token, identity and account name in localStorage', async () => {
    localStorage.clear()
    const service = new ChatService({
      ...fakeAdapter(),
      connect: async (options) => ({
        endpoint: options.endpoint,
        token: 'fresh-token',
        user: USER,
        expiresAt: STORED.expiresAt,
        generation: 1,
        sessionConnected: true,
      }),
    })

    await service.loginWithRtx('account-a', {
      serverHost: '192.0.2.10',
      serverPort: 8000,
      password: 'synthetic-pw',
    })

    const persisted = Object.keys(localStorage)
      .map((key) => `${key}=${localStorage.getItem(key) ?? ''}`)
      .join('\n')
    expect(persisted).toContain('fresh-token')
    expect(persisted).toContain('account-a')
    expect(persisted).not.toContain('synthetic-pw')
    expect(persisted).not.toContain('password')
    expect(persisted).not.toContain('credential')
    expect(persisted).not.toContain('digest')

    const session = JSON.parse(localStorage.getItem(SESSION_STORAGE_KEY) ?? '{}')
    expect(Object.keys(session).sort()).toEqual(
      ['endpoint', 'expiresAt', 'sessionConnected', 'token', 'user'].sort(),
    )
  })
})
