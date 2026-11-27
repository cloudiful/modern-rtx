import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { DevMockControls } from './DevMockControls'
import type { ChatSnapshot } from '@/services/chatService'
import type { DevMockInfo } from '@/services/devMock'

const inject = vi.hoisted(() => vi.fn(async () => {}))
const setConnection = vi.hoisted(() => vi.fn(async () => {}))
const setFault = vi.hoisted(() => vi.fn(async () => {}))
const setAttachmentFault = vi.hoisted(() => vi.fn(async () => {}))
const refreshSidebar = vi.hoisted(() => vi.fn())
const refreshConnection = vi.hoisted(() => vi.fn())

vi.mock('@/services/devMock', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/services/devMock')>()
  return {
    ...actual,
    injectDevIncoming: inject,
    setDevConnection: setConnection,
    setDevFault: setFault,
    setDevAttachmentFault: setAttachmentFault,
  }
})

vi.mock('@/hooks/useChatService', () => ({
  chatService: { refreshSidebar, refreshConnection },
}))

afterEach(() => {
  cleanup()
  inject.mockClear()
  setConnection.mockClear()
  setFault.mockClear()
  setAttachmentFault.mockClear()
  refreshSidebar.mockClear()
  refreshConnection.mockClear()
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

const SESSION = {
  endpoint: 'http://127.0.0.1:8791',
  token: 'session-token',
  user: {
    user_id: 'dev-alice',
    display_name: 'DEV Alice',
    realm: 'rtx' as const,
    native_enrolled: true,
  },
  expiresAt: '2036-01-01T00:00:00Z',
  generation: 1,
  sessionConnected: true,
}

function snapshot(overrides: Partial<ChatSnapshot> = {}): ChatSnapshot {
  return {
    endpoint: 'http://127.0.0.1:8791',
    state: 'connected',
    detail: '',
    session: SESSION,
    contacts: [],
    conversations: [],
    peer: null,
    messages: [],
    pending: [],
    error: '',
    catchUpError: '',
    capabilities: { label: '服务器 API', available: true, supportsText: true },
    signedIn: true,
    sessionConnected: true,
    restoring: false,
    ...overrides,
  }
}

describe('DevMockControls', () => {
  it('offers only the other synthetic accounts as the simulated peer', () => {
    render(<DevMockControls info={INFO} snapshot={snapshot()} />)

    const options = screen.getByTestId('dev-peer-picker').querySelectorAll('option')
    expect(Array.from(options).map((option) => option.value)).toEqual([
      'dev-bob',
      'dev-carol',
    ])
  })

  it('injects a text and an image through the authenticated dev route', async () => {
    render(<DevMockControls info={INFO} snapshot={snapshot()} />)

    fireEvent.click(screen.getByTestId('dev-inject-text'))
    await waitFor(() => expect(inject).toHaveBeenCalledTimes(1))
    expect(inject).toHaveBeenLastCalledWith('http://127.0.0.1:8791', 'session-token', {
      peer: 'dev-bob',
      text: '来自模拟对端的消息',
      with_image: false,
      with_file: false,
    })
    expect(refreshSidebar).toHaveBeenCalled()

    fireEvent.click(screen.getByTestId('dev-inject-image'))
    await waitFor(() => expect(inject).toHaveBeenCalledTimes(2))
    expect(inject).toHaveBeenLastCalledWith('http://127.0.0.1:8791', 'session-token', {
      peer: 'dev-bob',
      text: '来自模拟对端的消息',
      with_image: true,
      with_file: false,
    })

    fireEvent.click(screen.getByTestId('dev-inject-file'))
    await waitFor(() => expect(inject).toHaveBeenCalledTimes(3))
    expect(inject).toHaveBeenLastCalledWith('http://127.0.0.1:8791', 'session-token', {
      peer: 'dev-bob',
      text: '来自模拟对端的消息',
      with_image: false,
      with_file: true,
    })
  })

  it('toggles the simulated connection state', async () => {
    render(<DevMockControls info={INFO} snapshot={snapshot()} />)

    fireEvent.click(screen.getByTestId('dev-toggle-connection'))
    await waitFor(() => expect(setConnection).toHaveBeenCalledTimes(1))
    expect(setConnection).toHaveBeenCalledWith(
      'http://127.0.0.1:8791',
      'session-token',
      false,
    )
    expect(refreshConnection).toHaveBeenCalled()
    expect(screen.getByTestId('dev-mock-status')).toHaveTextContent('模拟已断开')
  })

  it('queues a legacy send fault for the next directory-peer send', async () => {
    render(<DevMockControls info={INFO} snapshot={snapshot()} />)

    fireEvent.change(screen.getByTestId('dev-fault'), {
      target: { value: 'refused_receipt' },
    })
    fireEvent.click(screen.getByTestId('dev-fault-apply'))
    await waitFor(() => expect(setFault).toHaveBeenCalledTimes(1))
    expect(setFault).toHaveBeenCalledWith(
      'http://127.0.0.1:8791',
      'session-token',
      'refused_receipt',
    )
    expect(screen.getByTestId('dev-mock-status')).toHaveTextContent('故障已排队')
  })

  it('queues a file-service fault and states what a receipt means', async () => {
    render(<DevMockControls info={INFO} snapshot={snapshot()} />)

    fireEvent.change(screen.getByTestId('dev-attachment-fault'), {
      target: { value: 'download_refused' },
    })
    fireEvent.click(screen.getByTestId('dev-attachment-fault-apply'))
    await waitFor(() => expect(setAttachmentFault).toHaveBeenCalledTimes(1))
    expect(setAttachmentFault).toHaveBeenCalledWith(
      'http://127.0.0.1:8791',
      'session-token',
      'download_refused',
    )
    expect(screen.getByTestId('dev-mock-status')).toHaveTextContent('附件故障已排队')
    expect(screen.getByTestId('dev-receipt-scope')).toHaveTextContent('不代表真实 RTX 送达')
  })
})
