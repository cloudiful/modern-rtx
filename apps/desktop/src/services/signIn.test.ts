import { describe, expect, it } from 'vitest'

import { ChatService } from './chatService'
import { ApiError } from './nativeAdapter'
import { signInErrorMessage, validateSignInDraft, type SignInDraft } from './signIn'
import type { ChatAdapter, SessionInfo } from './types'

const VALID: SignInDraft = {
  rtxAccount: 'account-a',
  password: 'synthetic-pw',
}

describe('validateSignInDraft', () => {
  it('accepts a well-formed draft', () => {
    expect(validateSignInDraft(VALID)).toEqual({})
  })

  it('requires a password, because a sign-in has no session without one', () => {
    expect(validateSignInDraft({ ...VALID, password: '' }).password).toMatch(/口令/)
  })

  it('rejects a non-ASCII and an over-long password before any request', () => {
    expect(validateSignInDraft({ ...VALID, password: 'synthetic-µpw' }).password).toMatch(
      /ASCII/,
    )
    expect(validateSignInDraft({ ...VALID, password: '12345678901234567' }).password).toMatch(
      /16/,
    )
  })

  it('requires an account name', () => {
    expect(validateSignInDraft({ ...VALID, rtxAccount: '  ' }).rtxAccount).toMatch(/账号/)
  })
})

describe('signInErrorMessage', () => {
  it('gives each failure its own honest sentence', () => {
    const invalid = signInErrorMessage(new ApiError(400, 'invalid_request', 'bad host'))
    const rejected = signInErrorMessage(new ApiError(401, 'unauthorized', 'nope'))
    const conflict = signInErrorMessage(new ApiError(409, 'conflict', 'taken'))
    const unreachable = signInErrorMessage(new ApiError(503, 'provider_unavailable', 'down'))

    expect(invalid).toMatch(/登录信息无效/)
    expect(rejected).toMatch(/拒绝了这个 RTX 账号或口令/)
    expect(conflict).toMatch(/另一个 web 账号登录/)
    expect(unreachable).toMatch(/无法连接 RTX 服务器/)

    const messages = new Set([invalid, rejected, conflict, unreachable])
    expect(messages.size).toBe(4)
  })

  it('never repeats the server text or a password', () => {
    const message = signInErrorMessage(new ApiError(400, 'invalid_request', 'password synthetic-pw'))
    expect(message).not.toContain('synthetic-pw')
    expect(message).not.toContain('password synthetic-pw')
  })
})

describe('ChatService RTX sign-in', () => {
  function adapterRejecting(error: unknown): ChatAdapter {
    return {
      capabilities: { label: '测试服务', available: true, supportsText: true },
      connect: async () => {
        throw error
      },
      restoreSession: async () => {
        throw error
      },
      disconnect: async () => {},
      logout: async () => ({ revoked_sessions: 1, signed_out: true }),
      listPeers: async () => [],
      listConversations: async () => [],
      listContacts: async () => [],
      loadMessages: async () => [],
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
      subscribe: () => () => {},
    }
  }

  function adapterAccepting(session: SessionInfo): ChatAdapter {
    return {
      ...adapterRejecting(new Error('unused')),
      connect: async (options) => ({ ...session, endpoint: options.endpoint }),
    }
  }

  it('maps a rejected password to the wrong-password sentence', async () => {
    const service = new ChatService(
      adapterRejecting(new ApiError(401, 'unauthorized', 'server text')),
    )
    await service.loginWithRtx('account-a', {
      serverHost: '127.0.0.1',
      serverPort: 8000,
      password: 'synthetic-pw',
    })
    expect(service.getSnapshot().error).toMatch(/拒绝了这个 RTX 账号或口令/)
    expect(service.getSnapshot().signedIn).toBe(false)
  })

  it('keeps the reported RTX session state on the session', async () => {
    const service = new ChatService(
      adapterAccepting({
        endpoint: 'http://127.0.0.1:8787',
        token: 'token',
        user: {
          user_id: 'account-a',
          display_name: 'account-a',
          realm: 'rtx',
          native_enrolled: true,
        },
        expiresAt: '2036-01-01T00:00:00Z',
        generation: 1,
        sessionConnected: true,
      }),
    )
    await service.loginWithRtx('account-a', {
      serverHost: '127.0.0.1',
      serverPort: 8000,
      password: 'synthetic-pw',
    })
    expect(service.getSnapshot().signedIn).toBe(true)
    expect(service.getSnapshot().session?.sessionConnected).toBe(true)
  })
})
