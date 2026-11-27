import { describe, expect, it, vi } from 'vitest'

import { createNativeAdapter, ApiError, type WebSocketLike } from './nativeAdapter'
import { SESSION_STORAGE_KEY } from '../sessionStorage'
import type { ChatAdapter, SessionInfo } from './types'

class FakeSocket implements WebSocketLike {
  static instances: FakeSocket[] = []
  sent: string[] = []
  closed = false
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
    if (this.closed) return
    this.closed = true
    this.readyState = 3
    this.onclose?.()
  }

  open(): void {
    this.readyState = 1
    this.onopen?.()
  }

  emit(data: unknown): void {
    this.onmessage?.({ data })
  }

  drop(): void {
    this.onclose?.()
  }
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

const SESSION_BODY = {
  token: 'token-1',
  user: { user_id: 'zhangsan', display_name: 'Zhangsan', realm: 'rtx', native_enrolled: true },
  expires_at: '2036-01-01T00:00:00Z',
  protocol_version: 1,
  session_connected: true,
}

const CREDENTIALS = {
  serverHost: 'rtx.example',
  serverPort: 8000,
  password: 'synthetic-pw',
}

function makeAdapter(reconnectDelaysMs: number[] = [1]): ChatAdapter {
  FakeSocket.instances = []
  return createNativeAdapter({
    fetchImpl: (async () => jsonResponse(SESSION_BODY)) as unknown as typeof fetch,
    webSocketFactory: (url) => new FakeSocket(url),
    reconnectDelaysMs,
  })
}

async function connected(adapter: ChatAdapter): Promise<SessionInfo> {
  return adapter.connect({
    endpoint: 'http://127.0.0.1:8787',
    userId: 'zhangsan',
    credentials: CREDENTIALS,
  })
}

describe('nativeAdapter', () => {
  it('rejects a failed session with the protocol error code', async () => {
    const fetchImpl = vi.fn(async () =>
      jsonResponse({ code: 'not_found', message: 'unknown user' }, 404),
    )
    const adapter = createNativeAdapter({
      fetchImpl: fetchImpl as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })
    await expect(
      adapter.connect({
        endpoint: 'http://127.0.0.1:8787',
        userId: 'mallory',
        credentials: CREDENTIALS,
      }),
    ).rejects.toMatchObject({ code: 'not_found', status: 404 })
  })

  it('rejects a non-loopback endpoint before any request', async () => {
    const fetchImpl = vi.fn()
    const adapter = createNativeAdapter({
      fetchImpl: fetchImpl as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })
    await expect(
      adapter.connect({
        endpoint: 'http://evil.example',
        userId: 'zhangsan',
        credentials: CREDENTIALS,
      }),
    ).rejects.toThrow(/loopback/)
    expect(fetchImpl).not.toHaveBeenCalled()
  })

  it('does not bypass loopback validation for a configured-looking LAN origin', async () => {
    const fetchImpl = vi.fn()
    const adapter = createNativeAdapter({
      fetchImpl: fetchImpl as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })
    await expect(
      adapter.connect({
        endpoint: 'http://203.0.113.13:1420',
        userId: 'zhangsan',
        credentials: CREDENTIALS,
      }),
    ).rejects.toThrow(/loopback/)
    expect(fetchImpl).not.toHaveBeenCalled()
  })

  it('sends the authenticate frame and surfaces ready/message frames', async () => {
    const adapter = makeAdapter()
    const session = await connected(adapter)
    const messages: unknown[] = []
    const states: string[] = []
    adapter.subscribe(session, {
      onMessage: (message) => messages.push(message),
      onContactsChanged: () => {},
      onState: (state) => states.push(state),
      onExpired: () => states.push('expired'),
      onAccessRevoked: () => states.push('revoked'),
    })

    const socket = FakeSocket.instances.at(-1)!
    socket.open()
    expect(JSON.parse(socket.sent[0]!)).toEqual({
      type: 'authenticate',
      token: 'token-1',
      protocol_version: 1,
    })

    socket.emit(JSON.stringify({ type: 'ready', user: SESSION_BODY.user, protocol_version: 1 }))
    expect(states.at(-1)).toBe('connected')

    socket.emit(
      JSON.stringify({
        type: 'message',
        message: {
          message_id: 'm1',
          client_message_id: 'c1',
          sender_id: 'lisi',
          recipient_id: 'zhangsan',
          conversation: 'native',
          body: 'hi',
          created_at: '2026-01-01T00:00:00Z',
          route: 'native',
          gateway_outcome: 'not_applicable',
        },
      }),
    )
    expect(messages).toHaveLength(1)
  })

  it('revalidates a stored token with GET /v1/session and no token in the URL', async () => {
    const fetchImpl = vi.fn(async () =>
      jsonResponse({
        user: SESSION_BODY.user,
        expires_at: SESSION_BODY.expires_at,
        protocol_version: 1,
        session_connected: true,
      }),
    )
    const adapter = createNativeAdapter({
      fetchImpl: fetchImpl as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })

    const identity = await adapter.restoreSession('http://127.0.0.1:8787', 'stored-token')

    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('http://127.0.0.1:8787/v1/session')
    expect(url).not.toContain('stored-token')
    expect(new Headers(init.headers).get('authorization')).toBe('Bearer stored-token')
    expect(identity.user.user_id).toBe('zhangsan')
    expect(identity.expiresAt).toBe(SESSION_BODY.expires_at)
    expect(identity.sessionConnected).toBe(true)
  })

  it('opens the event socket for a restored session (no connect-generation desync)', async () => {
    FakeSocket.instances = []
    const adapter = createNativeAdapter({
      fetchImpl: (async () =>
        jsonResponse({
          user: SESSION_BODY.user,
          expires_at: SESSION_BODY.expires_at,
          protocol_version: 1,
          session_connected: true,
        })) as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })
    const identity = await adapter.restoreSession('http://127.0.0.1:8787', 'stored-token')
    const states: string[] = []
    // `restore` never calls `connect`, so the caller's generation cannot match a
    // counter only `connect` advances. The socket must still open.
    const unsubscribe = adapter.subscribe(
      { ...identity, token: 'stored-token', generation: 7 },
      {
        onMessage: () => {},
        onContactsChanged: () => {},
        onState: (state) => states.push(state),
        onExpired: () => states.push('expired'),
        onAccessRevoked: () => states.push('revoked'),
      },
    )

    expect(states).toEqual(['connecting'])
    expect(FakeSocket.instances).toHaveLength(1)
    const socket = FakeSocket.instances[0]!
    expect(socket.url).toBe('ws://127.0.0.1:8787/v1/events')
    socket.open()
    expect(JSON.parse(socket.sent[0]!)).toMatchObject({ type: 'authenticate' })
    socket.emit(JSON.stringify({ type: 'ready', user: SESSION_BODY.user, protocol_version: 1 }))
    expect(states.at(-1)).toBe('connected')
    unsubscribe()
  })

  it('recycles a socket that never opens or never becomes ready', async () => {
    vi.useFakeTimers()
    try {
      FakeSocket.instances = []
      const adapter = createNativeAdapter({
        fetchImpl: (async () => jsonResponse(SESSION_BODY)) as unknown as typeof fetch,
        webSocketFactory: (url) => new FakeSocket(url),
        reconnectDelaysMs: [1],
        webSocketHandshakeTimeoutMs: 50,
      })
      const session = await connected(adapter)
      const states: string[] = []
      const unsubscribe = adapter.subscribe(session, {
        onMessage: () => {},
        onContactsChanged: () => {},
        onState: (state) => states.push(state),
        onExpired: () => {},
        onAccessRevoked: () => {},
      })
      const first = FakeSocket.instances[0]!
      expect(states).toEqual(['connecting'])

      await vi.advanceTimersByTimeAsync(50)
      expect(states).toContain('offline')
      expect(first.closed).toBe(true)

      await vi.advanceTimersByTimeAsync(1)
      expect(FakeSocket.instances).toHaveLength(2)
      unsubscribe()
    } finally {
      vi.useRealTimers()
    }
  })

  it('drops the persisted token when an authenticated request answers 401', async () => {
    localStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify({ token: 'stale-token' }))
    const fetchImpl = vi.fn(async () =>
      jsonResponse({ code: 'unauthorized', message: 'invalid or expired token' }, 401),
    )
    const adapter = createNativeAdapter({
      fetchImpl: fetchImpl as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })

    await expect(
      adapter.restoreSession('http://127.0.0.1:8787', 'stale-token'),
    ).rejects.toMatchObject({ status: 401 })
    expect(localStorage.getItem(SESSION_STORAGE_KEY)).toBeNull()
  })

  it('sends the RTX address and password only in the JSON body', async () => {
    const fetchImpl = vi.fn(async () =>
      jsonResponse({ ...SESSION_BODY, session_connected: true }),
    )
    const adapter = createNativeAdapter({
      fetchImpl: fetchImpl as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })
    const session = await adapter.connect({
      endpoint: 'http://127.0.0.1:8787',
      userId: 'account-a',
      credentials: {
        serverHost: 'rtx.example',
        serverPort: 8000,
        password: 'synthetic-pw',
      },
    })

    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit]
    expect(url).toBe('http://127.0.0.1:8787/v1/sessions')
    expect(url).not.toContain('synthetic-pw')
    expect(url).not.toContain('rtx.example')
    const headers = new Headers(init.headers)
    expect(headers.get('authorization')).toBeNull()
    for (const value of headers.values()) {
      expect(value).not.toContain('synthetic-pw')
    }
    expect(JSON.parse(String(init.body))).toEqual({
      user_id: 'account-a',
      server_host: 'rtx.example',
      server_port: 8000,
      password: 'synthetic-pw',
    })
    expect(session.sessionConnected).toBe(true)
  })

  it('surfaces a contacts_changed frame as a directory invalidation', async () => {
    const adapter = makeAdapter()
    const session = await connected(adapter)
    let changes = 0
    adapter.subscribe(session, {
      onMessage: () => {},
      onContactsChanged: () => {
        changes += 1
      },
      onState: () => {},
      onExpired: () => {},
      onAccessRevoked: () => {},
    })
    const socket = FakeSocket.instances.at(-1)!
    socket.emit(JSON.stringify({ type: 'contacts_changed' }))
    expect(changes).toBe(1)
  })

  it('signals session expiry on an unauthorized error frame', async () => {
    const adapter = makeAdapter()
    const session = await connected(adapter)
    const states: string[] = []
    adapter.subscribe(session, {
      onMessage: () => {},
      onContactsChanged: () => {},
      onState: (state) => states.push(state),
      onExpired: () => states.push('expired'),
      onAccessRevoked: () => states.push('revoked'),
    })
    const socket = FakeSocket.instances.at(-1)!
    socket.emit(JSON.stringify({ type: 'error', code: 'unauthorized', message: 'expired' }))
    expect(states).toContain('expired')
  })

  it('reconnects after an unexpected close', async () => {
    const adapter = makeAdapter([1])
    const session = await connected(adapter)
    adapter.subscribe(session, {
      onMessage: () => {},
      onContactsChanged: () => {},
      onState: () => {},
      onExpired: () => {},
      onAccessRevoked: () => {},
    })
    expect(FakeSocket.instances).toHaveLength(1)
    FakeSocket.instances[0]!.drop()
    await new Promise((resolve) => setTimeout(resolve, 30))
    expect(FakeSocket.instances.length).toBeGreaterThanOrEqual(2)
  })

  it('does not reconnect after disconnect aborts the session', async () => {
    const adapter = makeAdapter([1])
    const session = await connected(adapter)
    adapter.subscribe(session, {
      onMessage: () => {},
      onContactsChanged: () => {},
      onState: () => {},
      onExpired: () => {},
      onAccessRevoked: () => {},
    })
    await adapter.disconnect()
    await new Promise((resolve) => setTimeout(resolve, 30))
    expect(FakeSocket.instances).toHaveLength(1)
  })

  it('exposes the ApiError code and status', () => {
    const error = new ApiError(401, 'unauthorized')
    expect(error.code).toBe('unauthorized')
    expect(error.status).toBe(401)
  })

  it('aborts an in-flight session request on disconnect', async () => {
    let signal: AbortSignal | undefined
    const fetchImpl = vi.fn(
      (_url: unknown, init: RequestInit | undefined) =>
        new Promise<Response>((_resolve, reject) => {
          signal = init?.signal ?? undefined
          signal?.addEventListener('abort', () => {
            reject(new DOMException('aborted', 'AbortError'))
          })
        }),
    )
    const adapter = createNativeAdapter({
      fetchImpl: fetchImpl as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })
    const pending = adapter.connect({
      endpoint: 'http://127.0.0.1:8787',
      userId: 'zhangsan',
      credentials: CREDENTIALS,
    })
    const settled = pending.then(
      () => 'resolved',
      () => 'rejected',
    )
    await adapter.disconnect()
    expect(signal?.aborted).toBe(true)
    expect(await settled).toBe('rejected')
  })

  it('adds a contact with POST /v1/contacts and deletes a conversation by peer', async () => {
    const fetchImpl = vi.fn(async (url: unknown) => {
      if (String(url).endsWith('/v1/contacts')) {
        return jsonResponse({
          contact: {
            user_id: 'peer-new',
            display_name: 'peer-new',
            realm: 'rtx',
            native_enrolled: false,
            source: 'manual',
            remark: '同事',
          },
        })
      }
      return jsonResponse({ removed: 2 })
    })
    const adapter = createNativeAdapter({
      fetchImpl: fetchImpl as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })
    const session = await connected(adapter)

    const contact = await adapter.addContact(session, 'peer-new', '同事')
    const [addUrl, addInit] = fetchImpl.mock.calls[1] as unknown as [string, RequestInit]
    expect(addUrl).toBe('http://127.0.0.1:8787/v1/contacts')
    expect(addInit.method).toBe('POST')
    expect(JSON.parse(String(addInit.body))).toEqual({
      peer_id: 'peer-new',
      remark: '同事',
    })
    expect(contact.source).toBe('manual')

    const deleted = await adapter.deleteConversation(session, 'peer/new')
    const [deleteUrl, deleteInit] = fetchImpl.mock.calls[2] as unknown as [string, RequestInit]
    expect(deleteUrl).toBe('http://127.0.0.1:8787/v1/conversations/peer%2Fnew')
    expect(deleteInit.method).toBe('DELETE')
    expect(deleted.removed).toBe(2)
  })

  it('loads an inline image with the session token and returns a blob', async () => {    const fetchImpl = vi.fn(
      async () =>
        new Response(new Uint8Array([0x89, 0x50, 0x4e, 0x47]), {
          status: 200,
          headers: { 'content-type': 'image/png' },
        }),
    )
    const adapter = createNativeAdapter({
      fetchImpl: fetchImpl as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })
    const session = await connected(adapter)

    const blob = await adapter.loadMessageImage(session, 'm 1/2')

    expect(blob.size).toBe(4)
    const [url, init] = fetchImpl.mock.calls.at(-1) as unknown as [string, RequestInit]
    expect(url).toBe('http://127.0.0.1:8787/v1/messages/m%201%2F2/image')
    expect(new Headers(init.headers).get('authorization')).toBe(`Bearer ${session.token}`)
  })

  it('loads a file with the session token and forwards the abort signal', async () => {
    const fetchImpl = vi.fn(
      async () =>
        new Response(new Uint8Array([1, 2, 3]), {
          status: 200,
          headers: { 'content-type': 'application/octet-stream' },
        }),
    )
    const adapter = createNativeAdapter({
      fetchImpl: fetchImpl as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })
    const session = await connected(adapter)
    const controller = new AbortController()

    const blob = await adapter.loadMessageFile(session, 'm 1/2', controller.signal)

    expect(blob.size).toBe(3)
    const [url, init] = fetchImpl.mock.calls.at(-1) as unknown as [string, RequestInit]
    expect(url).toBe('http://127.0.0.1:8787/v1/messages/m%201%2F2/file')
    expect(new Headers(init.headers).get('authorization')).toBe(`Bearer ${session.token}`)
    expect(init.signal).toBe(controller.signal)
  })

  it('refreshes the directory with the session token and forwards the abort signal', async () => {
    const fetchImpl = vi.fn(async (url: unknown) => {
      if (String(url).endsWith('/v1/sessions')) return jsonResponse(SESSION_BODY)
      return jsonResponse({
        status: { state: 'synced', member_count: 1, department_count: 1 },
      })
    })
    const adapter = createNativeAdapter({
      fetchImpl: fetchImpl as unknown as typeof fetch,
      webSocketFactory: (url) => new FakeSocket(url),
    })
    const session = await connected(adapter)
    const controller = new AbortController()

    await adapter.refreshDirectory!(session, controller.signal)

    const [url, init] = fetchImpl.mock.calls.at(-1) as unknown as [string, RequestInit]
    expect(url).toBe('http://127.0.0.1:8787/v1/directory/refresh')
    expect(init.method).toBe('POST')
    expect(new Headers(init.headers).get('authorization')).toBe(`Bearer ${session.token}`)
    expect(init.signal).toBe(controller.signal)
  })

  it('ignores malformed or unknown server frames', async () => {
    const adapter = makeAdapter()
    const session = await connected(adapter)
    const states: string[] = []
    const messages: unknown[] = []
    adapter.subscribe(session, {
      onMessage: (message) => messages.push(message),
      onContactsChanged: () => {},
      onState: (state) => states.push(state),
      onExpired: () => states.push('expired'),
      onAccessRevoked: () => states.push('revoked'),
    })
    const socket = FakeSocket.instances.at(-1)!
    socket.emit('not-json')
    socket.emit(JSON.stringify({ type: 'unknown' }))
    socket.emit(JSON.stringify({ type: 'ready' }))
    expect(states).toEqual(['connecting'])
    expect(messages).toHaveLength(0)
    socket.emit(JSON.stringify({ type: 'ready', user: SESSION_BODY.user, protocol_version: 1 }))
    expect(states.at(-1)).toBe('connected')
  })
})
