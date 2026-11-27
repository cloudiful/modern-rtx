import { describe, expect, it, vi } from 'vitest'

import {
  DEV_MOCK_SENTINEL_PASSWORD,
  detectDevMock,
  injectDevIncoming,
  setDevAttachmentFault,
  setDevConnection,
  setDevFault,
} from './devMock'

const INFO = {
  mode: 'dev-mock' as const,
  sentinel_password: DEV_MOCK_SENTINEL_PASSWORD,
  accounts: [
    { user_id: 'dev-alice', display_name: 'DEV Alice' },
    { user_id: 'dev-bob', display_name: 'DEV Bob' },
  ],
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  })
}

describe('detectDevMock', () => {
  it('returns the account directory when the server is the dev mock', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse(INFO))
    await expect(detectDevMock('http://127.0.0.1:8791', fetchImpl)).resolves.toEqual(INFO)
    expect(fetchImpl).toHaveBeenCalledWith('http://127.0.0.1:8791/v1/dev/info', {
      redirect: 'error',
    })
  })

  it('is absent on a production server', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ code: 'not_found' }, 404))
    await expect(detectDevMock('http://127.0.0.1:8787', fetchImpl)).resolves.toBeNull()
  })

  it('applies the endpoint policy and makes no request for an invalid or disallowed URL', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse(INFO))
    for (const endpoint of [
      '',
      'not a url',
      'ftp://127.0.0.1:8791',
      'http://127.0.0.1:8791/some/path',
      'http://203.0.113.99:8791',
    ]) {
      await expect(detectDevMock(endpoint, fetchImpl)).resolves.toBeNull()
    }
    expect(fetchImpl).not.toHaveBeenCalled()
  })

  it('canonicalizes the origin before fetching', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse(INFO))
    await expect(detectDevMock('http://127.0.0.1:8791/', fetchImpl)).resolves.toEqual(INFO)
    expect(fetchImpl).toHaveBeenCalledWith('http://127.0.0.1:8791/v1/dev/info', {
      redirect: 'error',
    })
  })

  it('refuses redirects and never contacts a redirected disallowed target', async () => {
    const allowed = 'http://127.0.0.1:8791/v1/dev/info'
    const disallowed = 'http://203.0.113.99:8791/v1/dev/info'
    let redirectedTargetContacted = false
    const fetchImpl = vi.fn(async (input: string, init?: RequestInit) => {
      if (input === allowed) {
        // A real `redirect: 'error'` fetch rejects rather than following.
        if (init?.redirect !== 'error') {
          return new Response(null, {
            status: 302,
            headers: { location: disallowed },
          })
        }
        throw new TypeError('redirect mode is error')
      }
      if (input === disallowed) {
        redirectedTargetContacted = true
        return jsonResponse(INFO)
      }
      throw new TypeError(`unexpected target ${input}`)
    })

    await expect(detectDevMock('http://127.0.0.1:8791', fetchImpl)).resolves.toBeNull()
    expect(fetchImpl).toHaveBeenCalledTimes(1)
    expect(fetchImpl).toHaveBeenCalledWith(allowed, { redirect: 'error' })
    expect(redirectedTargetContacted).toBe(false)
  })

  it('treats a malformed answer or a transport failure as absent', async () => {
    await expect(
      detectDevMock(
        'http://127.0.0.1:8791',
        vi.fn(async () => jsonResponse({ mode: 'prod' })),
      ),
    ).resolves.toBeNull()
    await expect(
      detectDevMock(
        'http://127.0.0.1:8791',
        vi.fn(async () => {
          throw new Error('offline')
        }),
      ),
    ).resolves.toBeNull()
  })
})

describe('dev controls', () => {
  it('injects an incoming message with the caller token', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({}))
    await injectDevIncoming(
      'http://127.0.0.1:8791',
      'session-token',
      { peer: 'dev-bob', text: 'hi', with_image: true },
      fetchImpl,
    )
    expect(fetchImpl).toHaveBeenCalledWith('http://127.0.0.1:8791/v1/dev/incoming', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer session-token',
      },
      body: JSON.stringify({ peer: 'dev-bob', text: 'hi', with_image: true }),
    })
  })

  it('sets the simulated connection flag', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({ connected: false }))
    await setDevConnection('http://127.0.0.1:8791', 'session-token', false, fetchImpl)
    expect(fetchImpl).toHaveBeenCalledWith('http://127.0.0.1:8791/v1/dev/connection', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer session-token',
      },
      body: JSON.stringify({ connected: false }),
    })
  })

  it('queues a fault and clears it with none', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({}))
    await setDevFault('http://127.0.0.1:8791', 'session-token', 'reply_timeout', fetchImpl)
    expect(fetchImpl).toHaveBeenLastCalledWith('http://127.0.0.1:8791/v1/dev/fault', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer session-token',
      },
      body: JSON.stringify({ fault: 'reply_timeout' }),
    })
    await setDevFault('http://127.0.0.1:8791', 'session-token', null, fetchImpl)
    expect(fetchImpl).toHaveBeenLastCalledWith('http://127.0.0.1:8791/v1/dev/fault', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer session-token',
      },
      body: JSON.stringify({ fault: 'none' }),
    })
  })

  it('queues a file-service fault and clears it with none', async () => {
    const fetchImpl = vi.fn(async () => jsonResponse({}))
    await setDevAttachmentFault(
      'http://127.0.0.1:8791',
      'session-token',
      'download_size_mismatch',
      fetchImpl,
    )
    expect(fetchImpl).toHaveBeenLastCalledWith(
      'http://127.0.0.1:8791/v1/dev/attachment-fault',
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer session-token',
        },
        body: JSON.stringify({ fault: 'download_size_mismatch' }),
      },
    )
    await setDevAttachmentFault('http://127.0.0.1:8791', 'session-token', null, fetchImpl)
    expect(fetchImpl).toHaveBeenLastCalledWith(
      'http://127.0.0.1:8791/v1/dev/attachment-fault',
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: 'Bearer session-token',
        },
        body: JSON.stringify({ fault: 'none' }),
      },
    )
  })

  it('surfaces the server error message', async () => {
    const fetchImpl = vi.fn(async () =>
      jsonResponse({ code: 'invalid_request', message: 'refused' }, 400),
    )
    await expect(
      injectDevIncoming(
        'http://127.0.0.1:8791',
        'token',
        { peer: 'real-account', text: 'no' },
        fetchImpl,
      ),
    ).rejects.toThrow('refused')
  })
})
