import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'

import { LoginPanel } from './LoginPanel'
import {
  RTX_ACCOUNT_STORAGE_KEY,
  SESSION_STORAGE_KEY,
} from '@/sessionStorage'
import type { ChatSnapshot } from '@/services/chatService'

afterEach(cleanup)

function snapshot(overrides: Partial<ChatSnapshot> = {}): ChatSnapshot {
  return {
    endpoint: 'http://127.0.0.1:8787',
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

beforeEach(() => {
  localStorage.clear()
})

describe('LoginPanel', () => {
  it('asks only for the RTX account and password', () => {
    render(<LoginPanel snapshot={snapshot()} />)

    expect(screen.getByTestId('signin-account')).toBeInTheDocument()
    expect(screen.getByTestId('signin-password')).toBeInTheDocument()
    expect(screen.queryByTestId('signin-host')).toBeNull()
    expect(screen.queryByTestId('signin-port')).toBeNull()
    // The web server endpoint is not user-configurable any more.
    expect(screen.queryByTestId('endpoint-input')).toBeNull()
  })

  it('prefills the RTX account from storage and never the password', () => {
    localStorage.setItem(RTX_ACCOUNT_STORAGE_KEY, 'placeholder-account')
    render(<LoginPanel snapshot={snapshot()} />)

    expect(screen.getByTestId('signin-account')).toHaveValue('placeholder-account')
    expect(screen.getByTestId('signin-password')).toHaveValue('')
    const persisted = localStorage.getItem(RTX_ACCOUNT_STORAGE_KEY)
    expect(persisted).toBe('placeholder-account')
  })

  it('does not read a stale session token into the form', () => {
    localStorage.setItem(
      SESSION_STORAGE_KEY,
      JSON.stringify({ token: 'stale-token', user: { user_id: 'account-a' } }),
    )
    render(<LoginPanel snapshot={snapshot()} />)

    expect(screen.getByTestId('signin-password')).toHaveValue('')
    expect(screen.getByTestId('signin-account')).toHaveValue('')
  })

  it('does not render the fixed server, password hint or connection warnings', () => {
    render(<LoginPanel snapshot={snapshot()} />)

    for (const removed of [
      'rtx-server-fixed',
      'signin-password-hint',
      'signin-takeover-warning',
      'signin-no-tls-warning',
    ]) {
      expect(screen.queryByTestId(removed)).toBeNull()
    }

    const text = document.body.textContent ?? ''
    for (const removed of ['RTX 服务器（固定）', '仅 ASCII', '顶掉', '明文经过网络']) {
      expect(text).not.toContain(removed)
    }
  })

  it('centres the card in a full-height scrollable wrapper', () => {
    render(<LoginPanel snapshot={snapshot()} />)

    const frame = screen.getByTestId('login-panel-frame')
    expect(frame).toHaveClass('flex-1', 'justify-center', 'overflow-y-auto', 'p-4')
    expect(screen.getByTestId('login-panel')).toHaveClass('my-auto', 'w-full', 'max-w-md')
  })

  it('keeps protocol vocabulary off the sign-in surface', () => {
    render(<LoginPanel snapshot={snapshot()} />)

    const text = document.body.textContent ?? ''
    for (const removed of ['LOGIN', '派生', '摘要', '模拟提供方', '旧网关', '前置帧', '口令只在请求体']) {
      expect(text).not.toContain(removed)
    }
  })
})
