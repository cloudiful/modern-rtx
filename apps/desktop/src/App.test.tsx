import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { AppShell } from './App'
import { chatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'
import type { DevMockInfo } from '@/services/devMock'

afterEach(cleanup)

function snapshot(overrides: Partial<ChatSnapshot> = {}): ChatSnapshot {
  return {
    endpoint: 'http://127.0.0.1:8787',
    state: 'connected',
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
    sessionConnected: true,
    restoring: false,
    ...overrides,
  }
}

const SESSION = {
  endpoint: 'http://127.0.0.1:8787',
  token: 'token',
  user: { user_id: 'account-a', display_name: 'account-a', realm: 'rtx' as const, native_enrolled: true },
  expiresAt: '2036-01-01T00:00:00Z',
  generation: 1,
  sessionConnected: true,
}

const DEV_MOCK: DevMockInfo = {
  mode: 'dev-mock',
  sentinel_password: 'dev-mock-sentinel',
  accounts: [
    { user_id: 'dev-alice', display_name: 'DEV Alice' },
    { user_id: 'dev-bob', display_name: 'DEV Bob' },
  ],
}

describe('AppShell', () => {
  it('shows the chat panel for a restored session, not the sign-in form', () => {
    render(<AppShell snapshot={snapshot({ signedIn: true, session: SESSION })} />)

    expect(screen.getByTestId('chat-panel')).toBeInTheDocument()
    expect(screen.queryByTestId('login-panel')).toBeNull()
  })

  it('shows a restoring notice while the persisted token is revalidated', () => {
    render(<AppShell snapshot={snapshot({ restoring: true })} />)

    expect(screen.getByTestId('restoring-session')).toBeInTheDocument()
    expect(screen.queryByTestId('login-panel')).toBeNull()
  })

  it('shows the sign-in form when nothing could be restored', () => {
    render(<AppShell snapshot={snapshot({ signedIn: false })} />)

    expect(screen.getByTestId('login-panel')).toBeInTheDocument()
    expect(screen.queryByTestId('chat-panel')).toBeNull()
  })

  it('shows a dev-only surface instead of the production sign-in form', () => {
    render(<AppShell snapshot={snapshot({ signedIn: false })} devMock={DEV_MOCK} />)

    expect(screen.getByTestId('dev-mock-header-indicator')).toBeInTheDocument()
    expect(screen.getByTestId('dev-mock-panel')).toBeInTheDocument()
    expect(screen.queryByTestId('login-panel')).toBeNull()
  })

  it('shows the normal sign-in form and no dev indicator without the mock', () => {
    render(<AppShell snapshot={snapshot({ signedIn: false })} />)

    expect(screen.queryByTestId('dev-mock-header-indicator')).toBeNull()
    expect(screen.queryByTestId('dev-mock-panel')).toBeNull()
    expect(screen.getByTestId('login-panel')).toBeInTheDocument()
  })

  it('offers an accessible sign-out action only while signed in', () => {
    const logout = vi.spyOn(chatService, 'logout').mockResolvedValue(undefined)
    const { rerender } = render(<AppShell snapshot={snapshot({ signedIn: false })} />)

    expect(screen.queryByTestId('logout-button')).toBeNull()

    rerender(
      <AppShell snapshot={snapshot({ signedIn: true, session: SESSION })} />,
    )
    fireEvent.click(screen.getByTestId('settings-button'))
    const button = screen.getByTestId('logout-button')
    expect(button).toHaveAccessibleName('退出登录')

    fireEvent.click(button)
    expect(logout).toHaveBeenCalledTimes(1)
  })

  it('names the signed-in account', () => {
    render(<AppShell snapshot={snapshot({ signedIn: true, session: SESSION })} />)

    const account = screen.getByTestId('signed-in-as')
    expect(account).toHaveTextContent('account-a')
  })
})
