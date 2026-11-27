import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { MessageList } from './MessageList'
import { chatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'
import type { GatewayOutcome, Message, Route } from '@/services/types'

function snapshot(overrides: Partial<ChatSnapshot> = {}): ChatSnapshot {
  return {
    endpoint: 'http://127.0.0.1:8787',
    state: 'connected',
    detail: '',
    session: {
      endpoint: 'http://127.0.0.1:8787',
      token: 'token',
      user: {
        user_id: 'me',
        display_name: 'me',
        realm: 'rtx',
        native_enrolled: true,
      },
      expiresAt: '2036-01-01T00:00:00Z',
      generation: 1,
      sessionConnected: true,
    },
    contacts: [],
    conversations: [],
    peer: 'peer-a',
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

let counter = 0

function message(
  createdAt: string,
  overrides: Partial<Message> = {},
): Message {
  counter += 1
  return {
    message_id: `srv-${counter}`,
    client_message_id: `client-${counter}`,
    sender_id: 'peer-a',
    recipient_id: 'me',
    conversation: 'legacy_gateway',
    body: 'hello',
    created_at: createdAt,
    route: 'legacy_gateway' as Route,
    gateway_outcome: 'accepted' as GatewayOutcome,
    ...overrides,
  }
}

function local(year: number, month: number, day: number, hour = 0, minute = 0): string {
  return new Date(year, month - 1, day, hour, minute).toISOString()
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('MessageList', () => {
  it('shows local time only, never the raw stored timestamp', () => {
    render(
      <MessageList
        snapshot={snapshot({ messages: [message('2026-10-30T08:45:13.711244Z')] })}
      />,
    )

    const time = screen.getByTestId('message-time')
    expect(time).not.toHaveTextContent('2026-10-30T08:45:13')
    expect(time).not.toHaveTextContent('Z')
    expect(time.textContent).toMatch(/^\d{2}:\d{2}$/)
  })

  it('inserts one day separator per local day and none within a day', () => {
    const now = new Date()
    const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1, 22, 0)
    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 9, 0)
    const laterToday = new Date(now.getFullYear(), now.getMonth(), now.getDate(), 10, 0)

    render(
      <MessageList
        snapshot={snapshot({
          messages: [
            message(yesterday.toISOString(), { body: 'yesterday' }),
            message(today.toISOString(), { body: 'today one' }),
            message(laterToday.toISOString(), { body: 'today two' }),
          ],
        })}
      />,
    )

    const separators = screen.getAllByTestId('day-separator')
    expect(separators).toHaveLength(2)
    expect(separators[0]).toHaveTextContent('昨天')
    expect(separators[1]).toHaveTextContent('今天')
    expect(screen.getAllByTestId('message')).toHaveLength(3)
  })

  it('renders no route or outcome label on the happy path', () => {
    render(
      <MessageList
        snapshot={snapshot({
          messages: [
            message(local(2026, 10, 30, 9, 0), {
              body: 'accepted legacy',
              route: 'legacy_gateway',
              gateway_outcome: 'accepted',
            }),
            message(local(2026, 10, 30, 9, 1), {
              body: 'received',
              route: 'legacy_inbound',
              gateway_outcome: 'received',
            }),
            message(local(2026, 10, 30, 9, 2), {
              body: 'native',
              sender_id: 'me',
              route: 'native',
              gateway_outcome: 'not_applicable',
            }),
          ],
        })}
      />,
    )

    expect(screen.queryByTestId('message-route')).toBeNull()
    const text = screen.getByTestId('message-list').textContent ?? ''
    expect(text).not.toContain('服务器已接受')
    expect(text).not.toContain('已收到')
  })

  it('keeps a short red line only for a failed or refused message', () => {
    render(
      <MessageList
        snapshot={snapshot({
          messages: [
            message(local(2026, 10, 30, 9, 0), {
              body: 'refused',
              gateway_outcome: 'refused',
            }),
          ],
        })}
      />,
    )

    const label = screen.getByTestId('message-route')
    expect(label).toHaveTextContent('发送被拒绝')
    expect(label).toHaveClass('text-destructive')
  })

  it('puts own messages on the right and peer messages on the left', () => {
    render(
      <MessageList
        snapshot={snapshot({
          messages: [
            message(local(2026, 10, 30, 9, 0), { body: 'from peer' }),
            message(local(2026, 10, 30, 9, 1), {
              body: 'from me',
              sender_id: 'me',
              route: 'native',
              gateway_outcome: 'not_applicable',
            }),
          ],
        })}
      />,
    )

    const [peerRow, ownRow] = screen.getAllByTestId('message')
    expect(peerRow).toHaveAttribute('data-own', 'false')
    expect(peerRow).toHaveClass('justify-start')
    expect(ownRow).toHaveAttribute('data-own', 'true')
    expect(ownRow).toHaveClass('justify-end')
  })

  it('pins no bubble edge to edge: a capped width wraps long bodies', () => {
    render(
      <MessageList
        snapshot={snapshot({
          messages: [message(local(2026, 10, 30, 9, 0), { body: 'x'.repeat(500) })],
        })}
      />,
    )

    const bubble = screen.getByTestId('message').querySelector('p')
    expect(bubble).toHaveClass('break-words', 'whitespace-pre-wrap')
    expect(bubble?.parentElement?.parentElement).toHaveClass('max-w-[min(70%,42rem)]')
  })

  it('shows an honest empty thread instead of inventing history', () => {
    render(<MessageList snapshot={snapshot({ messages: [] })} />)

    expect(screen.getByTestId('message-list-empty')).toHaveTextContent('还没有历史')
  })

  it('renders an inline image through the authenticated loader', async () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      image: { content_type: 'image/png', byte_len: 4 },
    })
    const load = vi.spyOn(chatService, 'loadMessageImage').mockResolvedValue('blob:image-1')

    render(<MessageList snapshot={snapshot({ messages: [stored] })} />)

    const image = await screen.findByTestId('message-image')
    expect(image).toHaveAttribute('src', 'blob:image-1')
    expect(load).toHaveBeenCalledWith(stored.message_id)
  })

  it('opens the image in a lightbox that reuses the authenticated blob URL', async () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      image: { content_type: 'image/png', byte_len: 4 },
    })
    const load = vi.spyOn(chatService, 'loadMessageImage').mockResolvedValue('blob:image-1')

    render(<MessageList snapshot={snapshot({ messages: [stored] })} />)
    await screen.findByTestId('message-image')

    fireEvent.click(screen.getByTestId('message-image-open'))

    const lightbox = await screen.findByTestId('message-image-lightbox')
    expect(lightbox).toHaveAttribute('role', 'dialog')
    expect(lightbox).toHaveAttribute('aria-modal', 'true')
    const picture = screen.getByTestId('message-image-lightbox-image')
    expect(picture).toHaveAttribute('src', 'blob:image-1')
    // The lightbox shows the bytes already fetched; it never fetches again.
    expect(load).toHaveBeenCalledTimes(1)
  })

  it('closes the lightbox with its button, the backdrop and Escape', async () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      image: { content_type: 'image/png', byte_len: 4 },
    })
    vi.spyOn(chatService, 'loadMessageImage').mockResolvedValue('blob:image-1')

    render(<MessageList snapshot={snapshot({ messages: [stored] })} />)
    await screen.findByTestId('message-image')

    fireEvent.click(screen.getByTestId('message-image-open'))
    fireEvent.click(await screen.findByTestId('message-image-lightbox-close'))
    expect(screen.queryByTestId('message-image-lightbox')).toBeNull()

    fireEvent.click(screen.getByTestId('message-image-open'))
    fireEvent.click(await screen.findByTestId('message-image-backdrop'))
    expect(screen.queryByTestId('message-image-lightbox')).toBeNull()

    fireEvent.click(screen.getByTestId('message-image-open'))
    await screen.findByTestId('message-image-lightbox')
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByTestId('message-image-lightbox')).toBeNull()
  })

  it('returns the focus to the thumbnail when the lightbox closes', async () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      image: { content_type: 'image/png', byte_len: 4 },
    })
    vi.spyOn(chatService, 'loadMessageImage').mockResolvedValue('blob:image-1')

    render(<MessageList snapshot={snapshot({ messages: [stored] })} />)
    await screen.findByTestId('message-image')

    const trigger = screen.getByTestId('message-image-open')
    fireEvent.click(trigger)
    await screen.findByTestId('message-image-lightbox')
    expect(screen.getByTestId('message-image-lightbox-close')).toHaveFocus()

    fireEvent.click(screen.getByTestId('message-image-lightbox-close'))
    expect(trigger).toHaveFocus()
  })

  it('makes the page behind the lightbox inert while it is open', async () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      image: { content_type: 'image/png', byte_len: 4 },
    })
    vi.spyOn(chatService, 'loadMessageImage').mockResolvedValue('blob:image-1')

    const { container } = render(<MessageList snapshot={snapshot({ messages: [stored] })} />)
    await screen.findByTestId('message-image')

    fireEvent.click(screen.getByTestId('message-image-open'))
    await screen.findByTestId('message-image-lightbox')

    expect(container).toHaveAttribute('inert')

    fireEvent.click(screen.getByTestId('message-image-lightbox-close'))
    await waitFor(() => expect(container).not.toHaveAttribute('inert'))
  })

  it('keeps the keyboard focus inside the lightbox', async () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      image: { content_type: 'image/png', byte_len: 4 },
    })
    vi.spyOn(chatService, 'loadMessageImage').mockResolvedValue('blob:image-1')

    render(<MessageList snapshot={snapshot({ messages: [stored] })} />)
    await screen.findByTestId('message-image')

    const trigger = screen.getByTestId('message-image-open')
    fireEvent.click(trigger)
    const dialog = await screen.findByTestId('message-image-lightbox')
    const close = screen.getByTestId('message-image-lightbox-close')

    // Tab from the last entry of the dialog stays in the dialog.
    expect(close).toHaveFocus()
    fireEvent.keyDown(document, { key: 'Tab' })
    expect(close).toHaveFocus()
    expect(dialog.contains(document.activeElement)).toBe(true)

    // A focus that ended up on the page is pulled back into the dialog.
    trigger.focus()
    fireEvent.keyDown(document, { key: 'Tab' })
    expect(dialog.contains(document.activeElement)).toBe(true)

    trigger.focus()
    fireEvent.keyDown(document, { key: 'Tab', shiftKey: true })
    expect(dialog.contains(document.activeElement)).toBe(true)
  })

  it('renders no image for a message without one', () => {
    render(<MessageList snapshot={snapshot({ messages: [message(local(2026, 10, 30, 9, 0))] })} />)

    expect(screen.queryByTestId('message-image')).toBeNull()
    expect(screen.queryByTestId('message-image-pending')).toBeNull()
  })

  it('renders a stored file as a compact card with an explicit download', async () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      file: { file_name: '季度报表.xlsx', byte_len: 2048 },
    })
    const blob = new Blob([new Uint8Array([1, 2, 3])])
    const load = vi.spyOn(chatService, 'loadMessageFile').mockResolvedValue(blob)
    const objectUrl = 'blob:file-1'
    const revoke = vi.fn()
    const createObject = vi.fn().mockReturnValue(objectUrl)
    URL.createObjectURL = createObject
    URL.revokeObjectURL = revoke
    const click = vi.fn()
    const realCreate = document.createElement.bind(document)
    vi.spyOn(document, 'createElement').mockImplementation((tag) => {
      if (tag === 'a') {
        return { click, set href(_v: string) {}, set download(_v: string) {} } as unknown as HTMLAnchorElement
      }
      return realCreate(tag)
    })

    render(<MessageList snapshot={snapshot({ messages: [stored] })} />)

    const card = screen.getByTestId('message-file')
    const name = screen.getByTestId('message-file-name')
    expect(card.querySelector('svg')).not.toBeNull()
    expect(name).toHaveTextContent('季度报表.xlsx')
    expect(name).toHaveAttribute('title', '季度报表.xlsx')
    expect(screen.getByTestId('message-file-size')).toHaveTextContent('2.0 KB')
    const button = screen.getByTestId('message-file-download')
    expect(button).toHaveAccessibleName('下载 季度报表.xlsx')
    expect(button).toHaveAttribute('title', '下载 季度报表.xlsx')
    expect(load).not.toHaveBeenCalled()

    fireEvent.click(screen.getByTestId('message-file-download'))
    await waitFor(() =>
      expect(load).toHaveBeenCalledWith(stored.message_id, expect.any(AbortSignal)),
    )
    await waitFor(() => expect(createObject).toHaveBeenCalledWith(blob))
    await waitFor(() => expect(click).toHaveBeenCalled())
    expect(revoke).toHaveBeenCalledWith(objectUrl)
    expect(screen.queryByTestId('message-file-failed')).toBeNull()
  })

  it('keeps the file bubble honest when the download fails', async () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      file: { file_name: 'gone.bin', byte_len: 10 },
    })
    vi.spyOn(chatService, 'loadMessageFile').mockResolvedValue(null)

    render(<MessageList snapshot={snapshot({ messages: [stored] })} />)

    fireEvent.click(screen.getByTestId('message-file-download'))
    await waitFor(() => expect(screen.getByTestId('message-file-failed')).toBeInTheDocument())
  })

  it('aborts and saves nothing when the bubble unmounts mid-download', async () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      file: { file_name: 'slow.bin', byte_len: 10 },
    })
    let resolveLoad: (blob: Blob | null) => void = () => {}
    let signal: AbortSignal | undefined
    vi.spyOn(chatService, 'loadMessageFile').mockImplementation((_id, abort) => {
      signal = abort
      return new Promise((resolve) => {
        resolveLoad = resolve
      })
    })
    const createObject = vi.fn()
    URL.createObjectURL = createObject
    const revoke = vi.fn()
    URL.revokeObjectURL = revoke
    const click = vi.fn()

    const view = render(<MessageList snapshot={snapshot({ messages: [stored] })} />)
    fireEvent.click(screen.getByTestId('message-file-download'))
    expect(signal).toBeDefined()

    view.unmount()
    expect(signal?.aborted).toBe(true)
    resolveLoad(new Blob([new Uint8Array([1, 2, 3])]))
    // Let the resolved promise's continuation run.
    await Promise.resolve()
    await Promise.resolve()

    expect(createObject).not.toHaveBeenCalled()
    expect(click).not.toHaveBeenCalled()
    expect(revoke).not.toHaveBeenCalled()
  })

  it('renders no file bubble for a message without one', () => {
    render(<MessageList snapshot={snapshot({ messages: [message(local(2026, 10, 30, 9, 0))] })} />)

    expect(screen.queryByTestId('message-file')).toBeNull()
  })

  it('names the file on a pending own send without a download control', () => {
    render(
      <MessageList
        snapshot={snapshot({
          pending: [
            {
              clientMessageId: 'p-file',
              recipientId: 'peer-a',
              body: '',
              file: { file_name: '计划.txt', data_base64: '' },
              status: 'sending',
            },
          ],
        })}
      />,
    )

    const card = screen.getByTestId('pending-file')
    expect(screen.getByTestId('pending-file-name')).toHaveTextContent('计划.txt')
    expect(screen.getByTestId('pending-file-name')).toHaveAttribute('title', '计划.txt')
    expect(card.querySelector('svg')).not.toBeNull()
    expect(card).toHaveTextContent('文件')
    expect(card.querySelector('button')).toBeNull()
    expect(screen.queryByTestId('pending-file-size')).toBeNull()
    expect(screen.queryByTestId('message-file-download')).toBeNull()
  })

  it('shows the queued file size while sending and after a failure', () => {
    const file = { file_name: '计划.txt', data_base64: '' }
    render(
      <MessageList
        snapshot={snapshot({
          pending: [
            {
              clientMessageId: 'p-sending',
              recipientId: 'peer-a',
              body: 'caption',
              file,
              fileBytes: 2048,
              status: 'sending',
            },
            {
              clientMessageId: 'p-failed',
              recipientId: 'peer-a',
              body: '',
              file,
              fileBytes: 5,
              status: 'failed',
              error: '网络错误',
            },
          ],
        })}
      />,
    )

    expect(screen.getAllByTestId('pending-file')).toHaveLength(2)
    expect(screen.getAllByTestId('pending-file-size').map((node) => node.textContent)).toEqual([
      '2.0 KB',
      '5 B',
    ])
    expect(screen.queryByTestId('message-file-download')).toBeNull()
  })

  it('truncates a long file name on its own line and keeps the full value in title', () => {
    const longName = `${'很长的文件名'.repeat(20)}.pdf`
    const stored = message(local(2026, 10, 30, 9, 0), {
      file: { file_name: longName, byte_len: 4096 },
    })

    render(<MessageList snapshot={snapshot({ messages: [stored] })} />)

    const card = screen.getByTestId('message-file')
    const name = screen.getByTestId('message-file-name')
    expect(card).toHaveClass('min-w-0')
    expect(name).toHaveClass('truncate')
    expect(name).toHaveAttribute('title', longName)
    expect(screen.getByTestId('message-file-size')).toHaveTextContent('4.0 KB')
    expect(screen.getByTestId('message-file-download')).toHaveClass('shrink-0')
  })

  it('uses the bubble palette for the card instead of a hard-coded colour', () => {
    const peer = message(local(2026, 10, 30, 9, 0), {
      file: { file_name: 'peer.txt', byte_len: 1 },
    })
    const own = message(local(2026, 10, 30, 9, 1), {
      sender_id: 'me',
      route: 'native',
      gateway_outcome: 'not_applicable',
      file: { file_name: 'own.txt', byte_len: 1 },
    })

    render(<MessageList snapshot={snapshot({ messages: [peer, own] })} />)

    const [peerCard, ownCard] = screen.getAllByTestId('message-file')
    expect(peerCard).toHaveClass('border-border', 'bg-muted/60')
    expect(ownCard).toHaveClass('border-primary-foreground/25', 'bg-primary-foreground/10')
    expect(peerCard).not.toHaveClass('bg-primary-foreground/10')
  })

  it('shows a busy download control while the bytes are in flight', async () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      file: { file_name: 'slow.bin', byte_len: 10 },
    })
    let resolveLoad: (blob: Blob | null) => void = () => {}
    vi.spyOn(chatService, 'loadMessageFile').mockImplementation(
      () =>
        new Promise((resolve) => {
          resolveLoad = resolve
        }),
    )

    render(<MessageList snapshot={snapshot({ messages: [stored] })} />)

    const button = screen.getByTestId('message-file-download')
    fireEvent.click(button)

    await waitFor(() => expect(button).toHaveAttribute('aria-busy', 'true'))
    expect(button).toBeDisabled()
    expect(button).toHaveAccessibleName('正在下载 slow.bin')

    resolveLoad(null)
    await screen.findByTestId('message-file-failed')
    expect(button).toHaveAttribute('aria-busy', 'false')
    expect(button).toHaveAccessibleName('下载 slow.bin')
  })

  it('shows the typed caption instead of the raw inbound file placeholder', () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      body: '\u0018附件: 季度报告 2026.pdf\u0019请查收',
      file: { file_name: 'C:\\docs\\季度报告 2026.pdf', byte_len: 1024 },
    })

    render(<MessageList snapshot={snapshot({ messages: [stored] })} />)

    const paragraph = screen.getByTestId('message').querySelector('p')
    expect(paragraph).toHaveTextContent('请查收')
    expect(paragraph?.textContent).not.toContain('\u0018')
    expect(paragraph?.textContent).not.toContain('季度报告 2026.pdf')
    expect(screen.getByTestId('message-file-name')).toHaveTextContent('季度报告 2026.pdf')
  })

  it('removes the leading image placeholder and keeps the caption', async () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      body: '\u0018图片: {0f0e}.png\u0019看图',
      image: { content_type: 'image/png', byte_len: 4 },
    })
    vi.spyOn(chatService, 'loadMessageImage').mockResolvedValue('blob:image-1')

    render(<MessageList snapshot={snapshot({ messages: [stored] })} />)

    const paragraph = screen.getByTestId('message').querySelector('p')
    expect(paragraph).toHaveTextContent('看图')
    expect(paragraph?.textContent).not.toContain('{0f0e}.png')
    await screen.findByTestId('message-image')
  })

  it('leaves lookalike marker text of a plain message untouched', () => {
    const body = '正文 \u0018 not a span \u0019'
    render(
      <MessageList
        snapshot={snapshot({ messages: [message(local(2026, 10, 30, 9, 0), { body })] })}
      />,
    )

    expect(screen.getByTestId('message').querySelector('p')?.textContent).toBe(body)
  })
})

function layOut(list: HTMLElement, scrollHeight: number, clientHeight: number): void {
  Object.defineProperty(list, 'scrollHeight', { configurable: true, value: scrollHeight })
  Object.defineProperty(list, 'clientHeight', { configurable: true, value: clientHeight })
}

function scrollUp(list: HTMLElement, scrollTop: number): void {
  list.scrollTop = scrollTop
  list.dispatchEvent(new Event('scroll'))
}

describe('MessageList scrolling', () => {
  it('opens at the newest row', () => {
    const { rerender } = render(
      <MessageList snapshot={snapshot({ messages: [message(local(2026, 10, 30, 9, 0))] })} />,
    )
    const list = screen.getByTestId('message-list')
    layOut(list, 900, 300)
    rerender(
      <MessageList snapshot={snapshot({ messages: [message(local(2026, 10, 30, 9, 0))] })} />,
    )
    expect(list.scrollTop).toBe(900)
  })

  it('does not pull a reader who scrolled up down for an incoming message', () => {
    const first = message(local(2026, 10, 30, 9, 0), { body: 'one' })
    const { rerender } = render(<MessageList snapshot={snapshot({ messages: [first] })} />)
    const list = screen.getByTestId('message-list')
    layOut(list, 900, 300)
    scrollUp(list, 0)

    const second = message(local(2026, 10, 30, 9, 1), { body: 'two' })
    rerender(<MessageList snapshot={snapshot({ messages: [first, second] })} />)

    expect(list.scrollTop).toBe(0)
  })

  it('shows a new own send at the bottom even after scrolling up', () => {
    const first = message(local(2026, 10, 30, 9, 0), { body: 'one' })
    const { rerender } = render(<MessageList snapshot={snapshot({ messages: [first] })} />)
    const list = screen.getByTestId('message-list')
    layOut(list, 900, 300)
    scrollUp(list, 0)

    rerender(
      <MessageList
        snapshot={snapshot({
          messages: [first],
          pending: [
            {
              clientMessageId: 'p1',
              recipientId: 'peer-a',
              body: 'mine',
              status: 'sending',
            },
          ],
        })}
      />,
    )

    expect(list.scrollTop).toBe(900)
  })

  it('keeps a reader in place when an unrelated update changes nothing', () => {
    const rows = [
      message(local(2026, 10, 30, 9, 0), { body: 'one' }),
      message(local(2026, 10, 30, 9, 1), {
        body: 'mine',
        sender_id: 'me',
        route: 'native',
        gateway_outcome: 'not_applicable',
      }),
    ]
    const { rerender } = render(<MessageList snapshot={snapshot({ messages: rows })} />)
    const list = screen.getByTestId('message-list')
    layOut(list, 1200, 300)
    scrollUp(list, 100)

    rerender(<MessageList snapshot={snapshot({ messages: rows, contacts: [] })} />)

    expect(list.scrollTop).toBe(100)
  })

  it('sticks to the bottom when an image finishes loading while following', async () => {
    const stored = message(local(2026, 10, 30, 9, 0), {
      image: { content_type: 'image/png', byte_len: 4 },
    })
    vi.spyOn(chatService, 'loadMessageImage').mockResolvedValue('blob:image-1')

    render(<MessageList snapshot={snapshot({ messages: [stored] })} />)
    const list = screen.getByTestId('message-list')
    layOut(list, 900, 300)

    await screen.findByTestId('message-image')

    expect(list.scrollTop).toBe(900)
  })
})
