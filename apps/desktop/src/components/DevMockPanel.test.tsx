import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { DevMockPanel } from './DevMockPanel'
import type { ChatSnapshot } from '@/services/chatService'
import type { DevMockInfo } from '@/services/devMock'

const login = vi.hoisted(() => vi.fn(async () => {}))

vi.mock('@/hooks/useChatService', () => ({
  chatService: { loginWithRtx: login },
}))

afterEach(() => {
  cleanup()
  login.mockClear()
})

const INFO: DevMockInfo = {
  mode: 'dev-mock',
  sentinel_password: 'dev-mock-sentinel',
  accounts: [
    { user_id: 'dev-alice', display_name: 'DEV Alice' },
    { user_id: 'dev-bob', display_name: 'DEV Bob' },
    { user_id: 'dev-carol', display_name: 'DEV Carol' },
  ],
}

function snapshot(overrides: Partial<ChatSnapshot> = {}): ChatSnapshot {
  return {
    endpoint: 'http://127.0.0.1:8791',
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
    capabilities: { label: '服务器 API', available: true, supportsText: true },
    signedIn: false,
    sessionConnected: false,
    restoring: false,
    ...overrides,
  }
}

describe('DevMockPanel', () => {
  it('shows a clearly marked dev-only surface with the fixed accounts', () => {
    render(<DevMockPanel info={INFO} snapshot={snapshot()} />)

    expect(screen.getByTestId('dev-mock-indicator')).toHaveTextContent('DEV MOCK')
    expect(screen.getByTestId('dev-mock-banner')).toHaveTextContent('不连接任何 RTX 服务器')
    expect(screen.getByTestId('dev-mock-scope')).toHaveTextContent('不连接真实 RTX 服务器')
    expect(screen.getByTestId('dev-account-picker')).toHaveValue('dev-alice')
    expect(screen.getByTestId('dev-account-picker').querySelectorAll('option')).toHaveLength(3)
  })

  it('signs the picked synthetic account in with the sentinel, never a real password', () => {
    render(<DevMockPanel info={INFO} snapshot={snapshot()} />)

    fireEvent.change(screen.getByTestId('dev-account-picker'), {
      target: { value: 'dev-bob' },
    })
    fireEvent.click(screen.getByTestId('dev-signin-button'))

    expect(login).toHaveBeenCalledWith('dev-bob', {
      serverHost: '127.0.0.1',
      serverPort: 0,
      password: 'dev-mock-sentinel',
    })
  })

  it('does not expose a production demo account or a real credential field', () => {
    render(<DevMockPanel info={INFO} snapshot={snapshot()} />)

    expect(screen.queryByTestId('signin-password')).toBeNull()
    expect(screen.queryByTestId('signin-account')).toBeNull()
    const text = document.body.textContent ?? ''
    for (const forbidden of ['demo', 'guest', 'admin', 'RTX 口令']) {
      expect(text.toLowerCase()).not.toContain(forbidden.toLowerCase())
    }
  })
})
