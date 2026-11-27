import { describe, expect, it, vi } from 'vitest'

import { ChatService } from './chatService'
import { ApiError } from './nativeAdapter'
import type {
  ChatAdapter,
  ConnectOptions,
  Contact,
  ConversationSummary,
  DirectoryRefreshResponse,
  DirectoryResponse,
  Message,
  SendMessageRequest,
  SessionInfo,
  SubscriptionHandlers,
} from './types'

/** One address-book row, as the server returns it. */
function contactRow(
  user_id: string,
  display_name: string,
  native_enrolled: boolean,
  realm: Contact['realm'] = 'rtx',
): Contact {
  return { user_id, display_name, realm, native_enrolled, source: 'rtx' }
}

function session(overrides: Partial<SessionInfo> = {}): SessionInfo {
  return {
    endpoint: 'http://127.0.0.1:8787',
    token: 'token',
    user: { user_id: 'zhangsan', display_name: 'Zhangsan', realm: 'rtx', native_enrolled: true },
    expiresAt: '2036-01-01T00:00:00Z',
    generation: 1,
    sessionConnected: true,
    ...overrides,
  }
}

function canonical(request: SendMessageRequest, sender = 'zhangsan'): Message {
  return {
    message_id: `srv-${request.client_message_id}`,
    client_message_id: request.client_message_id,
    sender_id: sender,
    recipient_id: request.recipient_id,
    conversation: 'native',
    body: request.body,
    created_at: '2026-01-01T00:00:00Z',
    route: 'native',
    gateway_outcome: 'not_applicable',
  }
}

function serverMessage(overrides: Partial<Message> = {}): Message {
  return {
    message_id: 'srv-message',
    client_message_id: 'client-message',
    sender_id: 'lisi',
    recipient_id: 'zhangsan',
    conversation: 'native',
    body: 'body',
    created_at: '2026-01-01T00:00:01Z',
    route: 'native',
    gateway_outcome: 'not_applicable',
    ...overrides,
  }
}

interface FakeControls {
  adapter: ChatAdapter
  sent: SendMessageRequest[]
  connectCalls: number
  disconnectCalls: number
  contactCalls: number
  handlers: () => SubscriptionHandlers | null
  setConnect: (impl: (options: ConnectOptions) => Promise<SessionInfo>) => void
  setSend: (
    impl: (session: SessionInfo, request: SendMessageRequest) => Promise<Message>,
  ) => void
  setLoad: (impl: (session: SessionInfo, peer: string) => Promise<Message[]>) => void
  setContacts: (impl: () => Contact[] | Promise<Contact[]>) => void
}

function createFakeAdapter(overrides: Partial<ChatAdapter> = {}): FakeControls {
  const sent: SendMessageRequest[] = []
  let connectCalls = 0
  let disconnectCalls = 0
  let contactCalls = 0
  let handlers: SubscriptionHandlers | null = null
  let connectImpl = async (options: ConnectOptions) =>
    session({
      endpoint: options.endpoint,
      user: {
        user_id: options.userId,
        display_name: options.userId,
        realm: 'rtx',
        native_enrolled: true,
      },
    })
  let sendImpl = async (_session: SessionInfo, request: SendMessageRequest) => canonical(request)
  let loadImpl = async (_session: SessionInfo, _peer: string): Promise<Message[]> => []
  let contactsImpl = (): Contact[] | Promise<Contact[]> => [contactRow('lisi', 'Lisi', false)]

  const adapter: ChatAdapter = {
    capabilities: {
      label: 'Fake server API',
      available: true,
      supportsText: true,
    },
    connect: (options) => {
      connectCalls += 1
      return connectImpl(options)
    },
    restoreSession: async () => {
      throw new Error('no persisted session in this test')
    },
    disconnect: async () => {
      disconnectCalls += 1
    },
    logout: async () => ({ revoked_sessions: 1, signed_out: true }),
    listPeers: async () => [],
    listConversations: async () => [],
    listContacts: async () => {
      contactCalls += 1
      return contactsImpl()
    },
    loadMessages: (target, peer) => loadImpl(target, peer),
    loadMessageImage: async () => {
      throw new Error('unused')
    },
    loadMessageFile: async () => {
      throw new Error('unused')
    },
    sendMessage: (target, request) => {
      sent.push(request)
      return sendImpl(target, request)
    },
    addContact: async () => {
      throw new Error('unused')
    },
    updateContact: async () => {
      throw new Error('unused')
    },
    deleteContact: async () => ({ removed: true }),
    deleteConversation: async () => ({ removed: 0 }),
    subscribe: (_target, subscriptionHandlers) => {
      handlers = subscriptionHandlers
      subscriptionHandlers.onState('connected')
      return () => {
        handlers = null
      }
    },
    ...overrides,
  }

  return {
    adapter,
    sent,
    get connectCalls() {
      return connectCalls
    },
    get disconnectCalls() {
      return disconnectCalls
    },
    get contactCalls() {
      return contactCalls
    },
    handlers: () => handlers,
    setConnect: (impl) => {
      connectImpl = impl
    },
    setSend: (impl) => {
      sendImpl = impl
    },
    setLoad: (impl) => {
      loadImpl = impl
    },
    setContacts: (impl) => {
      contactsImpl = impl
    },
  }
}

function serviceWith(fake: FakeControls): ChatService {
  return new ChatService(fake.adapter)
}

const CREDENTIALS = {
  serverHost: '192.0.2.10',
  serverPort: 8000,
  password: 'synthetic-pw',
}

function signIn(service: ChatService, userId = 'zhangsan'): Promise<void> {
  return service.loginWithRtx(userId, CREDENTIALS)
}

/** One directory page, as the server answers it. */
function directoryPage(
  accounts: Array<[string, string]>,
  memberCount = accounts.length,
  limit = 50,
): DirectoryResponse {
  return {
    status: { state: 'synced', member_count: memberCount, department_count: 1 },
    entries: accounts.map(([account, display_name]) => ({ account, display_name })),
    offset: 0,
    limit,
  }
}

describe('ChatService', () => {
  it('merges a canonical message that arrives before the POST response', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')

    let resolveSend: (message: Message) => void = () => {}
    fake.setSend(
      (_session, request) =>
        new Promise<Message>((resolve) => {
          resolveSend = resolve
          // The own message event arrives over the WebSocket before the HTTP response.
          fake.handlers()?.onMessage(canonical(request))
        }),
    )

    const sendPromise = service.send('hello')
    expect(service.getSnapshot().messages).toHaveLength(1)
    expect(service.getSnapshot().pending).toHaveLength(0)

    resolveSend(canonical(fake.sent[0]!))
    await sendPromise
    expect(service.getSnapshot().messages).toHaveLength(1)
    expect(service.getSnapshot().pending).toHaveLength(0)
  })

  it('updates a stored message when the same id is re-announced with an image', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')

    fake.handlers()?.onMessage(serverMessage({ message_id: 'img-1' }))
    expect(service.getSnapshot().messages).toHaveLength(1)
    expect(service.getSnapshot().messages[0]?.image).toBeUndefined()

    const image = { content_type: 'image/png', byte_len: 4 }
    fake.handlers()?.onMessage(serverMessage({ message_id: 'img-1', image }))

    const messages = service.getSnapshot().messages
    expect(messages).toHaveLength(1)
    expect(messages[0]?.image).toEqual(image)

    // A later copy without an image must not erase the stored one.
    fake.handlers()?.onMessage(serverMessage({ message_id: 'img-1' }))
    expect(service.getSnapshot().messages[0]?.image).toEqual(image)
  })

  it('refuses a send composed for another conversation or session', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')

    const target = service.currentTarget()
    expect(target).not.toBeNull()
    expect(target!.peer).toBe('lisi')

    await service.selectPeer('wangwu')
    expect(await service.send('wrong thread', undefined, undefined, target!)).toBe(false)
    expect(fake.sent).toHaveLength(0)

    const current = service.currentTarget()!
    expect(await service.send('right thread', undefined, undefined, current)).toBe(true)
    expect(fake.sent).toHaveLength(1)
    expect(fake.sent[0]!.recipient_id).toBe('wangwu')

    // A token from another session never matches, even for the same peer.
    expect(
      await service.send('stale session', undefined, undefined, {
        ...current,
        token: 'other-session',
      }),
    ).toBe(false)
    expect(fake.sent).toHaveLength(1)
  })

  it('retries a failed message with the same client id', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')

    let fail = true
    fake.setSend(async (_session, request) => {
      if (fail) throw new Error('network down')
      return canonical(request)
    })

    await service.send('retry me')
    const failed = service.getSnapshot().pending
    expect(failed).toHaveLength(1)
    expect(failed[0]?.status).toBe('failed')
    const clientId = failed[0]!.clientMessageId

    fail = false
    await service.retry(clientId)
    expect(fake.sent).toHaveLength(2)
    expect(fake.sent[0]!.client_message_id).toBe(clientId)
    expect(fake.sent[1]!.client_message_id).toBe(clientId)
    expect(service.getSnapshot().pending).toHaveLength(0)
    expect(service.getSnapshot().messages).toHaveLength(1)
  })

  it('sends an image and keeps it on a failed retry', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')

    let fail = true
    fake.setSend(async (_session, request) => {
      if (fail) throw new Error('network down')
      return canonical(request)
    })

    const image = { data_base64: 'iVBORw0KGgo=' }
    await service.send('', image)
    const failed = service.getSnapshot().pending
    expect(failed).toHaveLength(1)
    expect(failed[0]?.image).toEqual(image)
    const clientId = failed[0]!.clientMessageId

    fail = false
    await service.retry(clientId)
    expect(fake.sent).toHaveLength(2)
    expect(fake.sent[0]!.image).toEqual(image)
    expect(fake.sent[1]!.image).toEqual(image)
    expect(service.getSnapshot().pending).toHaveLength(0)
  })

  it('sends a file and keeps it on a failed retry', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')

    let fail = true
    fake.setSend(async (_session, request) => {
      if (fail) throw new Error('network down')
      return canonical(request)
    })

    const file = { file_name: 'report.pdf', data_base64: 'AQID' }
    await service.send('', undefined, file)
    const failed = service.getSnapshot().pending
    expect(failed).toHaveLength(1)
    expect(failed[0]?.file).toEqual(file)
    expect(failed[0]?.fileBytes).toBe(3)
    expect(failed[0]?.image).toBeUndefined()
    const clientId = failed[0]!.clientMessageId

    fail = false
    await service.retry(clientId)
    expect(fake.sent).toHaveLength(2)
    expect(fake.sent[0]!.file).toEqual(file)
    expect(fake.sent[1]!.file).toEqual(file)
    expect(service.getSnapshot().pending).toHaveLength(0)
    expect(service.getSnapshot().messages).toHaveLength(1)
  })

  it('keeps a stored file when the same id is re-announced without it', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')

    const file = { file_name: 'notes.txt', byte_len: 3 }
    fake.handlers()?.onMessage(serverMessage({ message_id: 'file-1', file }))
    expect(service.getSnapshot().messages[0]?.file).toEqual(file)

    fake.handlers()?.onMessage(serverMessage({ message_id: 'file-1' }))
    expect(service.getSnapshot().messages[0]?.file).toEqual(file)
  })

  it('keeps a live file-ready row when stale history resolves without it', async () => {
    const fake = createFakeAdapter()
    let resolveLoad: (messages: Message[]) => void = () => {}
    fake.setLoad(
      () =>
        new Promise<Message[]>((resolve) => {
          resolveLoad = resolve
        }),
    )
    const service = serviceWith(fake)
    await signIn(service)

    const selecting = service.selectPeer('lisi')
    const file = { file_name: 'late.txt', byte_len: 5 }
    fake.handlers()?.onMessage(serverMessage({ message_id: 'with-file', file }))
    // The history snapshot was taken before the file arrived.
    resolveLoad([serverMessage({ message_id: 'with-file' })])
    await selecting

    const messages = service.getSnapshot().messages
    expect(messages).toHaveLength(1)
    expect(messages[0]?.file).toEqual(file)
  })

  it('downloads a stored file as a blob through the adapter', async () => {
    const blob = new Blob([new Uint8Array([1, 2, 3])])
    const fake = createFakeAdapter({
      loadMessageFile: async () => blob,
    })
    const service = serviceWith(fake)
    await signIn(service)

    expect(await service.loadMessageFile('srv-1')).toBe(blob)
  })

  it('reports a failed file download as null without ending the session', async () => {
    const fake = createFakeAdapter({
      loadMessageFile: async () => {
        throw new ApiError(404, 'not_found', 'gone')
      },
    })
    const service = serviceWith(fake)
    await signIn(service)

    expect(await service.loadMessageFile('srv-1')).toBeNull()
    expect(service.getSnapshot().signedIn).toBe(true)
  })

  it('reports null for a file download without a session', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)

    expect(await service.loadMessageFile('srv-1')).toBeNull()
  })

  it('drops a file download that completes after the account signed out', async () => {
    let resolveLoad: (blob: Blob) => void = () => {}
    const fake = createFakeAdapter({
      loadMessageFile: () =>
        new Promise<Blob>((resolve) => {
          resolveLoad = resolve
        }),
    })
    const service = serviceWith(fake)
    await signIn(service)

    const pending = service.loadMessageFile('srv-1')
    await service.logout()
    resolveLoad(new Blob([new Uint8Array([1, 2, 3])]))

    expect(await pending).toBeNull()
  })

  it('drops a file download that completes after an account switch', async () => {
    let resolveLoad: (blob: Blob) => void = () => {}
    const fake = createFakeAdapter({
      loadMessageFile: () =>
        new Promise<Blob>((resolve) => {
          resolveLoad = resolve
        }),
    })
    const service = serviceWith(fake)
    await signIn(service)

    const pending = service.loadMessageFile('srv-1')
    await signIn(service, 'lisi')
    resolveLoad(new Blob([new Uint8Array([1, 2, 3])]))

    expect(await pending).toBeNull()
    expect(service.getSnapshot().session?.user.user_id).toBe('lisi')
  })

  it('drops a file download when the token was replaced under the same account', async () => {
    let resolveLoad: (blob: Blob) => void = () => {}
    const fake = createFakeAdapter({
      loadMessageFile: () =>
        new Promise<Blob>((resolve) => {
          resolveLoad = resolve
        }),
    })
    const service = serviceWith(fake)
    await signIn(service)

    const pending = service.loadMessageFile('srv-1')
    // A re-login is a new session generation even for the same account.
    await signIn(service)
    resolveLoad(new Blob([new Uint8Array([1])]))

    expect(await pending).toBeNull()
  })

  it('ignores late callbacks and resolutions after logout (session generation)', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    const stale = fake.handlers()
    expect(stale).not.toBeNull()

    await service.logout()
    expect(service.getSnapshot().signedIn).toBe(false)
    expect(service.getSnapshot().messages).toHaveLength(0)

    stale?.onMessage(canonical({ client_message_id: 'x', recipient_id: 'lisi', body: 'late' }))
    stale?.onState('connected')
    expect(service.getSnapshot().messages).toHaveLength(0)
    expect(service.getSnapshot().state).toBe('idle')
  })

  it('drops a connection that resolves after a newer logout', async () => {
    const fake = createFakeAdapter()
    let resolveConnect: (value: SessionInfo) => void = () => {}
    fake.setConnect(
      () =>
        new Promise<SessionInfo>((resolve) => {
          resolveConnect = resolve
        }),
    )
    const service = serviceWith(fake)
    const loginPromise = signIn(service)
    await service.logout()
    resolveConnect(session())
    await loginPromise
    expect(service.getSnapshot().signedIn).toBe(false)
    expect(service.getSnapshot().state).toBe('idle')
  })

  it('refetches the contact directory when the server reports an activation', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')
    expect(service.getSnapshot().contacts[0]?.native_enrolled).toBe(false)

    fake.setContacts(() => [
      contactRow('lisi', 'Lisi', true),
    ])
    fake.handlers()?.onContactsChanged()

    await vi.waitFor(() => {
      expect(service.getSnapshot().contacts[0]?.native_enrolled).toBe(true)
    })
    expect(service.getSnapshot().peer).toBe('lisi')
    expect(service.getSnapshot().signedIn).toBe(true)
  })

  it('picks up an activation that happened while the socket was down', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')
    expect(service.getSnapshot().contacts[0]?.native_enrolled).toBe(false)

    fake.setContacts(() => [
      contactRow('lisi', 'Lisi', true),
    ])
    const handlers = fake.handlers()
    handlers?.onState('offline', 'reconnecting')
    handlers?.onState('connected')

    await vi.waitFor(() => {
      expect(service.getSnapshot().contacts[0]?.native_enrolled).toBe(true)
    })
    expect(service.getSnapshot().peer).toBe('lisi')
  })

  it('invalidates the directory on every ready connection, including a reconnect', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)

    // The ready frame of the first connection is a revalidation point too:
    // a sync that completed while the account was signed out would otherwise
    // leave a stale listing.
    expect(service.getSnapshot().directoryRevision).toBe(1)

    const handlers = fake.handlers()
    handlers?.onState('offline', 'reconnecting')
    handlers?.onState('connected')
    expect(service.getSnapshot().directoryRevision).toBe(2)
  })

  it('ignores an older directory response that arrives after a newer one', async () => {
    const fake = createFakeAdapter()
    let enrolled = false
    let frozen = false
    let releaseOld: (contacts: Contact[]) => void = () => {}
    const oldResponse = new Promise<Contact[]>((resolve) => {
      releaseOld = resolve
    })
    fake.setContacts(() => {
      if (frozen) return oldResponse
      return [
        contactRow('lisi', 'Lisi', enrolled),
      ]
    })
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')

    // An older snapshot is still in flight when the activation arrives.
    frozen = true
    fake.handlers()?.onContactsChanged()
    frozen = false
    enrolled = true
    fake.handlers()?.onContactsChanged()
    await vi.waitFor(() => {
      expect(service.getSnapshot().contacts[0]?.native_enrolled).toBe(true)
    })

    releaseOld([
      contactRow('lisi', 'Lisi', false),
    ])
    await new Promise((resolve) => setTimeout(resolve, 10))
    expect(service.getSnapshot().contacts[0]?.native_enrolled).toBe(true)
    expect(service.getSnapshot().peer).toBe('lisi')
  })

  it('disconnects the adapter on logout', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    await service.logout()
    expect(fake.disconnectCalls).toBe(1)
  })

  it('keeps the local session when the server does not confirm the logout', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    fake.adapter.logout = async () => {
      throw new ApiError(0, 'network_error', 'transport down')
    }

    await service.logout()

    // The request failed, so the account is still signed in here; the message
    // must say the server did not confirm, not that the account is offline.
    expect(service.getSnapshot().signedIn).toBe(true)
    expect(service.getSnapshot().session).not.toBeNull()
    expect(service.getSnapshot().error).toMatch(/没有确认退出登录/)
    expect(service.getSnapshot().error).not.toMatch(/离线|offline/)
  })

  it('clears the local session when the logout answers 401', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    fake.adapter.logout = async () => {
      throw new ApiError(401, 'unauthorized', 'token gone')
    }

    await service.logout()

    // A 401 proves the token is already revoked, so clearing locally is honest.
    expect(service.getSnapshot().signedIn).toBe(false)
    expect(service.getSnapshot().session).toBeNull()
    expect(service.getSnapshot().error).toMatch(/已在别处退出登录/)
  })

  it('clears this revoked token but reports a sign-in that survived the logout', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    fake.adapter.logout = async () => ({ revoked_sessions: 1, signed_out: false })

    await service.logout()

    // This client's token was revoked; `signed_out: false` only means another
    // client's newer sign-in survived, which the message states.
    expect(service.getSnapshot().signedIn).toBe(false)
    expect(service.getSnapshot().error).toMatch(/已在别处重新登录/)
  })

  it('clears the UI when the server revokes the session over the socket', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')
    expect(service.getSnapshot().signedIn).toBe(true)

    fake.handlers()?.onAccessRevoked()

    expect(service.getSnapshot().signedIn).toBe(false)
    expect(service.getSnapshot().session).toBeNull()
    expect(service.getSnapshot().messages).toHaveLength(0)
    expect(service.getSnapshot().state).toBe('idle')
    expect(service.getSnapshot().error).toMatch(/已在别处退出登录/)
  })

  it('marks an offline send as failed and not accepted', async () => {
    const fake = createFakeAdapter()
    fake.adapter.subscribe = (_target, handlers) => {
      handlers.onState('offline')
      return () => {}
    }
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')
    await service.send('offline')
    const pending = service.getSnapshot().pending
    expect(pending).toHaveLength(1)
    expect(pending[0]?.status).toBe('failed')
    expect(service.getSnapshot().messages).toHaveLength(0)
    expect(fake.sent).toHaveLength(0)
  })

  it('refuses to hand a message to the transport while the RTX connection is gone', async () => {
    const fake = createFakeAdapter()
    fake.setConnect(async (options) =>
      session({
        endpoint: options.endpoint,
        sessionConnected: false,
        user: {
          user_id: 'account-a',
          display_name: 'account-a',
          realm: 'rtx',
          native_enrolled: true,
        },
      }),
    )
    const service = serviceWith(fake)
    await signIn(service, 'account-a')
    await service.selectPeer('lisi')

    await service.send('nobody is listening')

    expect(fake.sent).toHaveLength(0)
    const pending = service.getSnapshot().pending
    expect(pending).toHaveLength(1)
    expect(pending[0]?.status).toBe('failed')
    expect(pending[0]?.error).toContain('RTX 未连接')
  })

  it('queues the decoded file size and omits it for a payload that is not base64', async () => {
    const fake = createFakeAdapter()
    fake.setConnect(async (options) =>
      session({
        endpoint: options.endpoint,
        sessionConnected: false,
        user: {
          user_id: 'account-a',
          display_name: 'account-a',
          realm: 'rtx',
          native_enrolled: true,
        },
      }),
    )
    const service = serviceWith(fake)
    await signIn(service, 'account-a')
    await service.selectPeer('lisi')

    await service.send('', undefined, { file_name: 'plan.txt', data_base64: 'AQIDBA==' })
    await service.send('', undefined, { file_name: 'odd.txt', data_base64: 'not base64!' })

    const pending = service.getSnapshot().pending
    expect(pending).toHaveLength(2)
    expect(pending[0]?.fileBytes).toBe(4)
    expect(pending[1]?.fileBytes).toBeUndefined()
    expect(fake.sent).toHaveLength(0)
  })

  it('re-reads the RTX connection state when the socket reconnects', async () => {
    let live = false
    const fake = createFakeAdapter({
      restoreSession: async (endpoint) => ({
        endpoint,
        user: {
          user_id: 'account-a',
          display_name: 'account-a',
          realm: 'rtx',
          native_enrolled: true,
        },
        expiresAt: '2036-01-01T00:00:00Z',
        sessionConnected: live,
      }),
    })
    fake.setConnect(async (options) =>
      session({
        endpoint: options.endpoint,
        sessionConnected: false,
        user: {
          user_id: 'account-a',
          display_name: 'account-a',
          realm: 'rtx',
          native_enrolled: true,
        },
      }),
    )
    const service = serviceWith(fake)
    await signIn(service, 'account-a')
    await vi.waitFor(() => {
      expect(service.getSnapshot().sessionConnected).toBe(false)
    })

    live = true
    const handlers = fake.handlers()
    handlers?.onState('offline', 'reconnecting')
    handlers?.onState('connected')

    await vi.waitFor(() => {
      expect(service.getSnapshot().sessionConnected).toBe(true)
    })
    expect(service.getSnapshot().session?.sessionConnected).toBe(true)
  })

  it('keeps the user signed in when the RTX connection drops mid-session and clears it on return', async () => {
    let live = true
    const rtxUser = {
      user_id: 'account-a',
      display_name: 'account-a',
      realm: 'rtx' as const,
      native_enrolled: true,
    }
    const fake = createFakeAdapter({
      restoreSession: async (endpoint) => ({
        endpoint,
        user: rtxUser,
        expiresAt: '2036-01-01T00:00:00Z',
        sessionConnected: live,
      }),
    })
    fake.setConnect(async (options) =>
      session({ endpoint: options.endpoint, user: rtxUser, sessionConnected: true }),
    )
    const service = serviceWith(fake)
    await signIn(service, 'account-a')
    await vi.waitFor(() => {
      expect(service.getSnapshot().sessionConnected).toBe(true)
    })

    live = false
    const handlers = fake.handlers()
    handlers?.onState('offline', 'reconnecting')
    handlers?.onState('connected')
    await vi.waitFor(() => {
      expect(service.getSnapshot().sessionConnected).toBe(false)
    })
    expect(service.getSnapshot().signedIn).toBe(true)
    expect(fake.disconnectCalls).toBe(0)

    live = true
    handlers?.onState('offline', 'reconnecting')
    handlers?.onState('connected')
    await vi.waitFor(() => {
      expect(service.getSnapshot().sessionConnected).toBe(true)
    })
  })

  it('notifies subscribers on state changes', async () => {
    const fake = createFakeAdapter()
    const service = serviceWith(fake)
    const listener = vi.fn()
    const unsubscribe = service.subscribe(listener)
    await signIn(service)
    expect(listener).toHaveBeenCalled()
    unsubscribe()
    const before = listener.mock.calls.length
    await service.selectPeer('lisi')
    expect(listener.mock.calls.length).toBe(before)
  })

  it('refetches history for the selected peer after a reconnect', async () => {
    const fake = createFakeAdapter()
    let stored: Message[] = []
    fake.setLoad(async () => stored)
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')
    expect(service.getSnapshot().messages).toHaveLength(0)

    const handlers = fake.handlers()
    handlers?.onState('offline', 'reconnecting')
    stored = [serverMessage({ message_id: 'missed', body: 'missed while offline' })]
    handlers?.onState('connected')

    await vi.waitFor(() => {
      expect(service.getSnapshot().messages.map((m) => m.message_id)).toContain('missed')
    })
  })

  it('keeps a live event that arrives while a history response is in flight', async () => {
    const fake = createFakeAdapter()
    let resolveLoad: (messages: Message[]) => void = () => {}
    fake.setLoad(
      () =>
        new Promise<Message[]>((resolve) => {
          resolveLoad = resolve
        }),
    )
    const service = serviceWith(fake)
    await signIn(service)

    const selecting = service.selectPeer('lisi')
    fake.handlers()?.onMessage(serverMessage({ message_id: 'live', body: 'live event' }))
    resolveLoad([serverMessage({ message_id: 'older', body: 'older snapshot' })])
    await selecting

    const ids = service.getSnapshot().messages.map((m) => m.message_id)
    expect(ids).toContain('live')
    expect(ids).toContain('older')
  })

  it('keeps a live image-ready row when stale history resolves without it', async () => {
    const fake = createFakeAdapter()
    let resolveLoad: (messages: Message[]) => void = () => {}
    fake.setLoad(
      () =>
        new Promise<Message[]>((resolve) => {
          resolveLoad = resolve
        }),
    )
    const service = serviceWith(fake)
    await signIn(service)

    const selecting = service.selectPeer('lisi')
    const image = { content_type: 'image/png', byte_len: 4 }
    fake.handlers()?.onMessage(serverMessage({ message_id: 'with-image', image }))
    // The history snapshot was taken before the image arrived.
    resolveLoad([serverMessage({ message_id: 'with-image' })])
    await selecting

    const messages = service.getSnapshot().messages
    expect(messages).toHaveLength(1)
    expect(messages[0]?.image).toEqual(image)
  })

  it('ignores a superseded history response', async () => {
    const fake = createFakeAdapter()
    const resolvers: ((messages: Message[]) => void)[] = []
    fake.setLoad(
      () =>
        new Promise<Message[]>((resolve) => {
          resolvers.push(resolve)
        }),
    )
    const service = serviceWith(fake)
    await signIn(service)

    const first = service.selectPeer('lisi')
    const second = service.selectPeer('lisi')
    resolvers[1]?.([serverMessage({ message_id: 'newer', body: 'newer' })])
    await second
    resolvers[0]?.([serverMessage({ message_id: 'stale', body: 'stale' })])
    await first

    expect(service.getSnapshot().messages.map((m) => m.message_id)).toEqual(['newer'])
  })

  it('cancels a pending login when the endpoint changes and ignores the stale session', async () => {
    const fake = createFakeAdapter()
    let resolveConnect: (value: SessionInfo) => void = () => {}
    fake.setConnect(
      () =>
        new Promise<SessionInfo>((resolve) => {
          resolveConnect = resolve
        }),
    )
    const service = serviceWith(fake)
    const pending = signIn(service)
    expect(service.getSnapshot().state).toBe('connecting')

    service.setEndpoint('http://127.0.0.1:9999')
    expect(fake.disconnectCalls).toBe(1)
    expect(service.getSnapshot().state).toBe('idle')

    resolveConnect(session({ endpoint: 'http://127.0.0.1:8787' }))
    await pending
    expect(service.getSnapshot().signedIn).toBe(false)
    expect(service.getSnapshot().session).toBeNull()
  })

  it('retires a failed own pending send when acceptance is recovered from history', async () => {
    const fake = createFakeAdapter()
    fake.setSend(async () => {
      throw new Error('Failed to fetch')
    })
    let stored: Message[] = []
    fake.setLoad(async () => stored)
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')

    await service.send('lost response')
    const pending = service.getSnapshot().pending
    expect(pending).toHaveLength(1)
    expect(pending[0]?.status).toBe('failed')
    const clientId = pending[0]!.clientMessageId

    stored = [
      serverMessage({
        message_id: 'srv-accepted',
        client_message_id: clientId,
        sender_id: 'zhangsan',
        recipient_id: 'lisi',
        body: 'lost response',
      }),
    ]
    const handlers = fake.handlers()
    handlers?.onState('offline', 'reconnecting')
    handlers?.onState('connected')

    await vi.waitFor(() => {
      expect(service.getSnapshot().messages).toHaveLength(1)
      expect(service.getSnapshot().pending).toHaveLength(0)
    })
    expect(service.getSnapshot().messages[0]?.message_id).toBe('srv-accepted')
  })

  it('preserves unmatched and other-sender pending entries when merging history', async () => {
    const fake = createFakeAdapter()
    fake.setSend(async () => {
      throw new Error('Failed to fetch')
    })
    let stored: Message[] = []
    fake.setLoad(async () => stored)
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')

    await service.send('mine')
    const clientId = service.getSnapshot().pending[0]!.clientMessageId

    stored = [
      serverMessage({
        message_id: 'other',
        client_message_id: clientId,
        sender_id: 'lisi',
        recipient_id: 'zhangsan',
      }),
      serverMessage({
        message_id: 'unrelated',
        client_message_id: 'different-id',
        sender_id: 'zhangsan',
        recipient_id: 'lisi',
      }),
    ]
    const handlers = fake.handlers()
    handlers?.onState('offline', 'reconnecting')
    handlers?.onState('connected')

    await vi.waitFor(() => expect(service.getSnapshot().messages).toHaveLength(2))
    const pending = service.getSnapshot().pending
    expect(pending.map((item) => item.clientMessageId)).toEqual([clientId])
    expect(pending[0]?.status).toBe('failed')
  })

  it('surfaces a retryable error when reconnect catch-up fails', async () => {
    const fake = createFakeAdapter()
    let stored: Message[] = []
    let mode: 'ok' | 'fail' = 'ok'
    fake.setLoad(async () => {
      if (mode === 'fail') throw new Error('network down')
      return stored
    })
    const service = serviceWith(fake)
    await signIn(service)
    await service.selectPeer('lisi')

    const handlers = fake.handlers()
    mode = 'fail'
    handlers?.onState('offline', 'reconnecting')
    handlers?.onState('connected')
    await vi.waitFor(() => {
      expect(service.getSnapshot().catchUpError).toContain('未知错误')
    })

    mode = 'ok'
    stored = [serverMessage({ message_id: 'late', body: 'late' })]
    service.retryCatchUp()
    await vi.waitFor(() => {
      expect(service.getSnapshot().messages.map((m) => m.message_id)).toContain('late')
    })
    expect(service.getSnapshot().catchUpError).toBe('')
  })

  it('addresses a typed RTX name without a contact row or a history request', async () => {
    const loadImpl = vi.fn(async () => [] as Message[])
    const fake = createFakeAdapter()
    fake.setLoad(loadImpl)
    const service = serviceWith(fake)
    await signIn(service)

    await service.composePeer('  peer-account  ')

    const snapshot = service.getSnapshot()
    expect(snapshot.peer).toBe('peer-account')
    expect(snapshot.contacts.some((contact) => contact.user_id === 'peer-account')).toBe(false)
    expect(loadImpl).not.toHaveBeenCalled()
    expect(snapshot.error).toBe('')

    // The composer path sends to it: the server decides the route, and this
    // name is not an enrolled native account, so it becomes a legacy message.
    await service.send('hello peer')
    expect(fake.sent.at(-1)?.recipient_id).toBe('peer-account')
  })

  it('routes a typed name through the directory path when the directory knows it', async () => {
    const loadImpl = vi.fn(async () => [serverMessage()])
    const fake = createFakeAdapter()
    fake.setLoad(loadImpl)
    const service = serviceWith(fake)
    await signIn(service)

    await service.composePeer('lisi')

    expect(loadImpl).toHaveBeenCalledTimes(1)
    expect(service.getSnapshot().peer).toBe('lisi')
    expect(service.getSnapshot().messages).toHaveLength(1)
  })

  it('adds a newly addressed legacy peer to the sidebar after a send', async () => {
    let peers: Contact[] = []
    let conversations: ConversationSummary[] = []
    const fake = createFakeAdapter({
      listPeers: async () => peers,
      listConversations: async () => conversations,
    })
    const service = serviceWith(fake)
    await signIn(service)
    expect(service.getSnapshot().conversations).toEqual([])

    await service.composePeer('peer-new')
    peers = [
      contactRow('peer-new', 'peer-new', false, 'rtx'),
    ]
    conversations = [
      {
        peer_id: 'peer-new',
        last_message_at: '2026-01-01T00:00:00Z',
        last_body: 'hello peer',
        last_route: 'legacy_gateway',
        native: false,
      },
    ]
    await service.send('hello peer')
    // Refreshes are fire-and-forget after the POST settles.
    await new Promise((resolve) => setTimeout(resolve, 0))

    const snapshot = service.getSnapshot()
    const peer = snapshot.contacts.find((contact) => contact.user_id === 'peer-new')
    expect(peer?.display_name).toBe('peer-new')
    expect(snapshot.conversations.map((item) => item.peer_id)).toContain('peer-new')
  })

  it('merges the directory with peers without duplicating a name', async () => {
    const fake = createFakeAdapter({
      listPeers: async () => [
        contactRow('lisi', 'Lisi', false),
        contactRow('peer-x', 'peer-x', false, 'rtx'),
      ],
    })
    const service = serviceWith(fake)
    await signIn(service)

    const ids = service.getSnapshot().contacts.map((contact) => contact.user_id)
    expect(ids).toEqual(['lisi', 'peer-x'])
  })
})

describe('ChatService directory labels', () => {
  it('composes a directory member as a known account and records its name', async () => {
    const loadImpl = vi.fn(async () => [] as Message[])
    const fake = createFakeAdapter({
      getDirectory: async () => directoryPage([['nick-a', 'Alice']]),
    })
    fake.setLoad(loadImpl)
    const service = serviceWith(fake)
    await signIn(service)

    const loaded = await service.loadDirectory('', 0, 50)
    expect(loaded?.entries).toHaveLength(1)
    expect(service.getSnapshot().directoryStatus?.member_count).toBe(1)

    await service.composePeer('nick-a')

    // A directory entry is a known account, so its history is requested.
    expect(loadImpl).toHaveBeenCalledWith(expect.anything(), 'nick-a')
    expect(service.getSnapshot().peer).toBe('nick-a')
    expect(service.directoryLabel('nick-a')).toBe('Alice')
  })

  it('drops the label of a member a later full listing no longer has', async () => {
    let accounts: Array<[string, string]> = [
      ['nick-a', 'Alice'],
      ['nick-b', 'Bob'],
    ]
    const fake = createFakeAdapter({ getDirectory: async () => directoryPage(accounts) })
    const service = serviceWith(fake)
    await signIn(service)

    await service.loadDirectory('', 0, 50)
    expect(service.directoryLabel('nick-b')).toBe('Bob')

    accounts = [['nick-a', 'Alice']]
    await service.loadDirectory('', 0, 50)

    expect(service.directoryLabel('nick-b')).toBeNull()
    expect(service.directoryLabel('nick-a')).toBe('Alice')
  })

  it('keeps the labels a search page does not mention', async () => {
    const fake = createFakeAdapter({
      getDirectory: async (_session, query) =>
        query.q
          ? directoryPage([['nick-a', 'Alice']], 2)
          : directoryPage([
              ['nick-a', 'Alice'],
              ['nick-b', 'Bob'],
            ]),
    })
    const service = serviceWith(fake)
    await signIn(service)

    await service.loadDirectory('', 0, 50)
    await service.loadDirectory('bo', 0, 50)

    expect(service.directoryLabel('nick-a')).toBe('Alice')
    expect(service.directoryLabel('nick-b')).toBe('Bob')
  })

  it('clears the labels and status when the session ends', async () => {
    const fake = createFakeAdapter({
      getDirectory: async () => directoryPage([['nick-a', 'Alice']]),
    })
    const service = serviceWith(fake)
    await signIn(service)
    await service.loadDirectory('', 0, 50)

    await service.logout()

    expect(service.directoryLabel('nick-a')).toBeNull()
    expect(service.getSnapshot().directoryLabels).toEqual({})
    expect(service.getSnapshot().directoryStatus).toBeUndefined()
  })

  it('keeps the names scoped to the account that read them', async () => {
    let account = 'alice'
    const fake = createFakeAdapter({
      getDirectory: async () =>
        directoryPage([['nick-a', account === 'alice' ? 'Alice' : 'Alicia']]),
    })
    const service = serviceWith(fake)
    await signIn(service, 'alice')
    await service.loadDirectory('', 0, 50)
    expect(service.directoryLabel('nick-a')).toBe('Alice')

    account = 'bob'
    await signIn(service, 'bob')
    expect(service.directoryLabel('nick-a')).toBeNull()

    await service.loadDirectory('', 0, 50)
    expect(service.directoryLabel('nick-a')).toBe('Alicia')
  })

  it('ignores a directory page that fails after another account signed in', async () => {
    let rejectPage: (error: unknown) => void = () => {}
    const fake = createFakeAdapter({
      getDirectory: () =>
        new Promise<DirectoryResponse>((_resolve, reject) => {
          rejectPage = reject
        }),
    })
    const service = serviceWith(fake)
    await signIn(service, 'alice')
    const pending = service.loadDirectory('', 0, 50)

    await service.logout()
    await signIn(service, 'bob')
    rejectPage(new ApiError(401, 'unauthorized', 'stale token'))
    expect(await pending).toBeNull()

    const snapshot = service.getSnapshot()
    expect(snapshot.signedIn).toBe(true)
    expect(snapshot.session?.user.user_id).toBe('bob')
    expect(snapshot.error).toBe('')
  })

  it('ignores a directory refresh that fails after another account signed in', async () => {
    let rejectRefresh: (error: unknown) => void = () => {}
    const fake = createFakeAdapter({
      refreshDirectory: () =>
        new Promise((_resolve, reject) => {
          rejectRefresh = reject
        }),
    })
    const service = serviceWith(fake)
    await signIn(service, 'alice')
    const pending = service.requestDirectoryRefresh()

    await service.logout()
    await signIn(service, 'bob')
    rejectRefresh(new ApiError(401, 'unauthorized', 'stale token'))
    expect(await pending).toBeNull()

    const snapshot = service.getSnapshot()
    expect(snapshot.signedIn).toBe(true)
    expect(snapshot.session?.user.user_id).toBe('bob')
    expect(snapshot.error).toBe('')
  })

  it('discards an aborted page even when the adapter still resolves it', async () => {
    let resolvePage: (page: DirectoryResponse) => void = () => {}
    const fake = createFakeAdapter({
      getDirectory: () =>
        new Promise<DirectoryResponse>((resolve) => {
          resolvePage = resolve
        }),
    })
    const service = serviceWith(fake)
    await signIn(service)

    const controller = new AbortController()
    const pending = service.loadDirectory('', 0, 50, controller.signal)
    controller.abort()
    resolvePage(directoryPage([['nick-a', 'Alice']]))

    expect(await pending).toBeNull()
    expect(service.directoryLabel('nick-a')).toBeNull()
    expect(service.getSnapshot().directoryStatus).toBeUndefined()
  })

  it('drops a page of an older listing that resolves after a newer search', async () => {
    const pendingPages: Array<(page: DirectoryResponse) => void> = []
    const fake = createFakeAdapter({
      getDirectory: () =>
        new Promise<DirectoryResponse>((resolve) => {
          pendingPages.push(resolve)
        }),
    })
    const service = serviceWith(fake)
    await signIn(service)

    const older = service.loadDirectory('', 0, 50)
    const newer = service.loadDirectory('bo', 0, 50)
    pendingPages[0]?.(directoryPage([['nick-a', 'Alice']], 2))
    expect(await older).toBeNull()
    expect(service.directoryLabel('nick-a')).toBeNull()
    expect(service.getSnapshot().directoryStatus).toBeUndefined()

    pendingPages[1]?.(directoryPage([['nick-b', 'Bob']], 2))
    expect((await newer)?.entries[0]?.account).toBe('nick-b')
    expect(service.directoryLabel('nick-b')).toBe('Bob')
    expect(service.getSnapshot().directoryStatus?.member_count).toBe(2)
  })

  it('forwards the refresh abort signal to the adapter', async () => {
    let received: AbortSignal | undefined
    const fake = createFakeAdapter({
      refreshDirectory: async (_target, signal) => {
        received = signal
        return {
          status: { state: 'synced', member_count: 1, department_count: 1 },
        }
      },
    })
    const service = serviceWith(fake)
    await signIn(service)
    const controller = new AbortController()

    await service.requestDirectoryRefresh(controller.signal)

    expect(received).toBe(controller.signal)
  })

  it('ignores an aborted refresh even when the adapter still answers', async () => {
    let resolveRefresh: (value: DirectoryRefreshResponse) => void = () => {}
    const fake = createFakeAdapter({
      refreshDirectory: () =>
        new Promise<DirectoryRefreshResponse>((resolve) => {
          resolveRefresh = resolve
        }),
    })
    const service = serviceWith(fake)
    await signIn(service)

    const controller = new AbortController()
    const pending = service.requestDirectoryRefresh(controller.signal)
    controller.abort()
    resolveRefresh({
      status: { state: 'synced', member_count: 9, department_count: 1 },
    })

    expect(await pending).toBeNull()
    expect(service.getSnapshot().directoryStatus).toBeUndefined()
  })

  it('leaves the status alone when a newer listing started during a refresh', async () => {
    let resolveRefresh: (value: DirectoryRefreshResponse) => void = () => {}
    const fake = createFakeAdapter({
      getDirectory: async () => directoryPage([['nick-b', 'Bob']], 7),
      refreshDirectory: () =>
        new Promise<DirectoryRefreshResponse>((resolve) => {
          resolveRefresh = resolve
        }),
    })
    const service = serviceWith(fake)
    await signIn(service)

    const pending = service.requestDirectoryRefresh()
    await service.loadDirectory('', 0, 50)
    expect(service.getSnapshot().directoryStatus?.member_count).toBe(7)

    resolveRefresh({
      status: { state: 'syncing', member_count: 0, department_count: 0 },
    })
    expect(await pending).toBeNull()
    expect(service.getSnapshot().directoryStatus?.state).toBe('synced')
    expect(service.getSnapshot().directoryStatus?.member_count).toBe(7)
  })

  it('keeps a newer pagination status when a pending refresh resolves afterwards', async () => {
    let resolveRefresh: (value: DirectoryRefreshResponse) => void = () => {}
    const pages: Array<(page: DirectoryResponse) => void> = []
    const fake = createFakeAdapter({
      getDirectory: () =>
        new Promise<DirectoryResponse>((resolve) => {
          pages.push(resolve)
        }),
      refreshDirectory: () =>
        new Promise<DirectoryRefreshResponse>((resolve) => {
          resolveRefresh = resolve
        }),
    })
    const service = serviceWith(fake)
    await signIn(service)

    const refresh = service.requestDirectoryRefresh()
    // A load-more page of the same listing completes with the newer status.
    const page = service.loadDirectory('', 100, 50)
    pages[0]?.(directoryPage([['nick-c', 'Carol']], 9))
    expect((await page)?.entries[0]?.account).toBe('nick-c')
    expect(service.getSnapshot().directoryStatus?.member_count).toBe(9)

    // The refresh still reports the start of its sync; that older intent must
    // not replace the status the page already published.
    resolveRefresh({
      status: { state: 'syncing', member_count: 0, department_count: 0 },
    })
    expect(await refresh).toBeNull()
    expect(service.getSnapshot().directoryStatus?.state).toBe('synced')
    expect(service.getSnapshot().directoryStatus?.member_count).toBe(9)
    expect(service.directoryLabel('nick-c')).toBe('Carol')
  })
})
