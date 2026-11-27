import { act, renderHook } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'

import { effectiveEndpoint, useDevMock } from './useDevMock'
import type { ChatSnapshot } from '@/services/chatService'
import type { DevMockInfo } from '@/services/devMock'
import type { SessionInfo } from '@/services/types'

function account(userId: string): DevMockInfo {
  return {
    mode: 'dev-mock',
    sentinel_password: 'dev-mock-sentinel',
    accounts: [{ user_id: userId, display_name: userId }],
  }
}

const DEV_A = account('dev-a')
const DEV_B = account('dev-b')

function deferred<T>() {
  let resolve!: (value: T) => void
  const promise = new Promise<T>((done) => {
    resolve = done
  })
  return { promise, resolve }
}

function session(endpoint: string): SessionInfo {
  return {
    endpoint,
    token: 'token',
    user: {
      user_id: 'dev-a',
      display_name: 'dev-a',
      realm: 'rtx',
      native_enrolled: true,
    },
    expiresAt: '2036-01-01T00:00:00Z',
    generation: 1,
    sessionConnected: true,
  }
}

type EndpointSnapshot = Pick<ChatSnapshot, 'endpoint' | 'session'>

describe('effectiveEndpoint', () => {
  it('prefers the endpoint of the session that is actually in use', () => {
    expect(
      effectiveEndpoint({ endpoint: 'http://127.0.0.1:1420', session: session('http://127.0.0.1:8791') }),
    ).toBe('http://127.0.0.1:8791')
    expect(effectiveEndpoint({ endpoint: 'http://127.0.0.1:1420', session: null })).toBe(
      'http://127.0.0.1:1420',
    )
  })
})

describe('useDevMock', () => {
  it('follows the selected endpoint and clears dev mode on a production one', async () => {
    const detect = vi.fn(async (endpoint: string) =>
      endpoint === 'http://dev' ? DEV_A : null,
    )
    const { result, rerender } = renderHook(
      ({ endpoint }: { endpoint: string }) => useDevMock(endpoint, detect),
      { initialProps: { endpoint: 'http://dev' } },
    )

    await act(async () => {
      await Promise.resolve()
    })
    expect(result.current).toEqual(DEV_A)

    rerender({ endpoint: 'http://prod' })
    await act(async () => {
      await Promise.resolve()
    })
    expect(result.current).toBeNull()
    expect(detect).toHaveBeenLastCalledWith('http://prod')
  })

  it('ignores a stale detection response from a superseded endpoint', async () => {
    const first = deferred<DevMockInfo | null>()
    const second = deferred<DevMockInfo | null>()
    const detect = vi.fn((endpoint: string) =>
      endpoint === 'http://first' ? first.promise : second.promise,
    )
    const { result, rerender } = renderHook(
      ({ endpoint }: { endpoint: string }) => useDevMock(endpoint, detect),
      { initialProps: { endpoint: 'http://first' } },
    )

    rerender({ endpoint: 'http://second' })
    await act(async () => {
      second.resolve(DEV_B)
      await second.promise
    })
    expect(result.current).toEqual(DEV_B)

    // The first probe resolves late; it must not replace the newer answer.
    await act(async () => {
      first.resolve(DEV_A)
      await first.promise
    })
    expect(result.current).toEqual(DEV_B)
  })

  it('detects against a restored session endpoint, not the default', async () => {
    const detect = vi.fn(async (endpoint: string) =>
      endpoint === 'http://restored' ? DEV_B : null,
    )
    const initial: { snapshot: EndpointSnapshot } = {
      snapshot: { endpoint: 'http://default', session: null },
    }
    const { result, rerender } = renderHook(
      ({ snapshot }: { snapshot: EndpointSnapshot }) =>
        useDevMock(effectiveEndpoint(snapshot), detect),
      { initialProps: initial },
    )

    await act(async () => {
      await Promise.resolve()
    })
    expect(result.current).toBeNull()
    expect(detect).toHaveBeenLastCalledWith('http://default')

    // The restore completes and adopts a session on another loopback endpoint.
    rerender({
      snapshot: { endpoint: 'http://default', session: session('http://restored') },
    })
    await act(async () => {
      await Promise.resolve()
    })
    expect(result.current).toEqual(DEV_B)
    expect(detect).toHaveBeenLastCalledWith('http://restored')
  })
})
