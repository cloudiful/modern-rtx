import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import { ChatPanel } from './ChatPanel'
import { chatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'
import type { Contact, ConversationSummary } from '@/services/types'

function snapshot(overrides: Partial<ChatSnapshot> = {}): ChatSnapshot {
  return {
    endpoint: 'http://127.0.0.1:8787',
    state: 'connected',
    detail: '',
    session: {
      endpoint: 'http://127.0.0.1:8787',
      token: 'token',
      user: {
        user_id: 'real-caller',
        display_name: 'real-caller',
        realm: 'rtx',
        native_enrolled: true,
      },
      expiresAt: '2036-01-01T00:00:00Z',
      generation: 1,
      sessionConnected: true,
    },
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

function peer(id: string, source: Contact['source'] = 'rtx', remark?: string): Contact {
  return {
    user_id: id,
    display_name: `account-${id}`,
    realm: 'rtx',
    native_enrolled: false,
    source,
    ...(remark === undefined ? {} : { remark }),
  }
}

function conversation(peer_id: string, body: string): ConversationSummary {
  return {
    peer_id,
    last_message_at: new Date().toISOString(),
    last_body: body,
    last_route: 'legacy_gateway',
    native: false,
  }
}

/** Renders the panel and opens the saved-contacts subview where row menus live. */
function renderSavedContacts(value: ChatSnapshot) {
  const view = render(<ChatPanel snapshot={value} />)
  fireEvent.click(screen.getByTestId('sidebar-views-contacts'))
  fireEvent.click(screen.getByTestId('contacts-views-saved'))
  return view
}

afterEach(() => {
  cleanup()
  vi.restoreAllMocks()
})

describe('ChatPanel sidebar', () => {
  it('renders 最近聊天, 最近联系人 and 我的联系人 as separate groups', () => {
    render(
      <ChatPanel
        snapshot={snapshot({
          contacts: [peer('peer-a'), peer('peer-b', 'manual', '同事 B')],
          conversations: [conversation('peer-a', 'hello there')],
        })}
      />,
    )

    expect(screen.getByTestId('recent-conversations')).toHaveTextContent('最近聊天')
    expect(screen.getByTestId('rtx-contacts')).toHaveTextContent('最近联系人')
    expect(screen.getByTestId('manual-contacts')).toHaveTextContent('我的联系人')

    const row = screen.getByTestId('conversation-peer-a')
    expect(row).toHaveTextContent('hello there')
    expect(row).toHaveTextContent('刚刚')
    // Avatar initial, not a route badge: the row reads like a chat list.
    expect(row).toHaveTextContent('A')
    expect(screen.queryByTestId('conversation-route-peer-a')).toBeNull()

    expect(screen.getByTestId('contact-peer-a')).toBeInTheDocument()
    expect(screen.getByTestId('manual-peer-b')).toBeInTheDocument()
  })

  it('shows the chats empty line without rendering empty contact groups', () => {
    render(<ChatPanel snapshot={snapshot()} />)

    expect(screen.queryByTestId('recent-conversations')).toBeNull()
    expect(screen.queryByTestId('rtx-contacts')).toBeNull()
    expect(screen.queryByTestId('manual-contacts')).toBeNull()
    expect(screen.getByTestId('conversations-empty')).toHaveTextContent('还没有聊天')
  })

  it('keeps the roster out of the contact group even when the directory is only labels', () => {
    render(
      <ChatPanel snapshot={snapshot({ directoryLabels: { 'nick-a': 'Alice' } })} />,
    )

    expect(screen.queryByTestId('contact-nick-a')).toBeNull()
  })

  it('switches between chats and contacts with an accessible tablist', () => {
    render(
      <ChatPanel snapshot={snapshot({ contacts: [peer('peer-b', 'manual', '同事 B')] })} />,
    )

    const chatsTab = screen.getByTestId('sidebar-views-chats')
    const contactsTab = screen.getByTestId('sidebar-views-contacts')
    expect(chatsTab).toHaveAttribute('role', 'tab')
    expect(chatsTab).toHaveAttribute('aria-selected', 'true')
    expect(screen.getByTestId('chats-view')).not.toHaveAttribute('hidden')
    expect(screen.getByTestId('contacts-view')).toHaveAttribute('hidden')

    fireEvent.click(contactsTab)

    expect(contactsTab).toHaveAttribute('aria-selected', 'true')
    expect(chatsTab).toHaveAttribute('aria-selected', 'false')
    expect(screen.getByTestId('contacts-view')).not.toHaveAttribute('hidden')
    expect(screen.getByTestId('chats-view')).toHaveAttribute('hidden')
    // The organization directory is the primary contacts subview.
    expect(screen.getByTestId('contacts-views-directory')).toHaveAttribute(
      'aria-selected',
      'true',
    )
    expect(screen.getByTestId('directory-panel')).toBeInTheDocument()
  })

  it('moves the tab selection and the focus with the arrow keys', () => {
    render(<ChatPanel snapshot={snapshot()} />)

    const chatsTab = screen.getByTestId('sidebar-views-chats')
    chatsTab.focus()
    fireEvent.keyDown(chatsTab, { key: 'ArrowRight' })

    const contactsTab = screen.getByTestId('sidebar-views-contacts')
    expect(contactsTab).toHaveAttribute('aria-selected', 'true')
    expect(contactsTab).toHaveFocus()
  })

  it('keeps the thread subtitle and the session-held sentence off the surface', () => {
    render(
      <ChatPanel
        snapshot={snapshot({
          peer: 'peer-a',
          contacts: [peer('peer-a')],
          session: {
            endpoint: 'http://127.0.0.1:8787',
            token: 'token',
            user: {
              user_id: 'real-caller',
              display_name: 'real-caller',
              realm: 'rtx',
              native_enrolled: true,
            },
            expiresAt: '2036-01-01T00:00:00Z',
            generation: 1,
            sessionConnected: true,
          },
        })}
      />,
    )

    const text = screen.getByTestId('chat-panel').textContent ?? ''
    expect(text).not.toContain('通过旧服务器发送')
    expect(text).not.toContain('RTX 会话已持有')
    expect(screen.queryByTestId('typed-peer-hint')).toBeNull()
    expect(screen.queryByTestId('rtx-session-held')).toBeNull()
    // The legacy peer keeps one small neutral badge in the header.
    expect(screen.getByTestId('peer-route-badge')).toHaveTextContent('旧服务器')
  })

  it('names a directory account from the directory without claiming an unknown route', () => {
    render(
      <ChatPanel
        snapshot={snapshot({ peer: 'nick-a', directoryLabels: { 'nick-a': 'Alice' } })}
      />,
    )

    const header = screen.getByTestId('chat-panel').querySelector('header')
    expect(header).toHaveTextContent('Alice')
    expect(screen.getByTestId('peer-account-name')).toHaveTextContent('nick-a')
    // A directory entry is a known RTX account: no invented enrollment claim.
    expect(screen.queryByTestId('peer-route-badge')).toBeNull()
  })

  it('keeps the legacy badge for a typed name with no identity at all', () => {
    render(<ChatPanel snapshot={snapshot({ peer: 'ghost-account' })} />)

    expect(screen.getByTestId('peer-route-badge')).toHaveTextContent('旧服务器')
    expect(screen.queryByTestId('peer-account-name')).toBeNull()
  })

  it('pins the composer in its own bottom region after the scrolling thread', () => {
    render(
      <ChatPanel
        snapshot={snapshot({ peer: 'peer-a', contacts: [peer('peer-a')], messages: [] })}
      />,
    )

    const composerBar = screen.getByTestId('composer-bar')
    expect(composerBar).toHaveClass('shrink-0', 'border-t')
    expect(composerBar.contains(screen.getByTestId('composer-form'))).toBe(true)
    expect(
      composerBar.compareDocumentPosition(screen.getByTestId('message-list')) &
        Node.DOCUMENT_POSITION_PRECEDING,
    ).toBeTruthy()
    const thread = screen.getByTestId('message-list')
    expect(thread).toHaveClass('min-h-0', 'flex-1', 'overflow-y-auto')
  })

  it('announces no connection state while the connection is healthy', () => {
    render(<ChatPanel snapshot={snapshot({ peer: 'peer-a', contacts: [peer('peer-a')] })} />)

    expect(screen.queryByTestId('connection-state')).toBeNull()
  })

  it('shows a calm hint instead of a thread when no peer is selected', () => {
    render(<ChatPanel snapshot={snapshot()} />)

    const hint = screen.getByTestId('no-peer-hint')
    expect(hint).toHaveTextContent('选择一个联系人')
    expect(hint.className).not.toContain('border')
  })

  it('loads a conversation when its row is clicked', async () => {
    const select = vi.spyOn(chatService, 'selectPeer').mockResolvedValue(undefined)
    render(<ChatPanel snapshot={snapshot({ conversations: [conversation('peer-a', 'hi')] })} />)

    screen.getByTestId('conversation-peer-a').click()
    expect(select).toHaveBeenCalledWith('peer-a')
  })

  it('shows an honest empty thread instead of inventing history', () => {
    render(
      <ChatPanel
        snapshot={snapshot({ peer: 'peer-a', contacts: [peer('peer-a')], messages: [] })}
      />,
    )

    expect(screen.getByTestId('message-list-empty')).toHaveTextContent('还没有历史')
  })
})

describe('ChatPanel RTX connection banner', () => {
  it('shows the banner, disables the composer and offers 重新登录 while the RTX connection is gone', () => {
    render(
      <ChatPanel
        snapshot={snapshot({
          peer: 'peer-a',
          contacts: [peer('peer-a')],
          sessionConnected: false,
        })}
      />,
    )

    const banner = screen.getByTestId('rtx-disconnected-banner')
    expect(banner).toHaveTextContent('RTX 未连接，暂时无法收发消息')
    expect(screen.getByTestId('rtx-relogin')).toHaveTextContent('重新登录')
    expect(screen.getByTestId('composer-input')).toBeDisabled()
    expect(screen.getByTestId('composer-hint')).toHaveTextContent('RTX 未连接，暂时无法发送消息')
  })

  it('shows neither the banner nor a disabled composer while the RTX connection is held', () => {
    render(
      <ChatPanel
        snapshot={snapshot({
          peer: 'peer-a',
          contacts: [peer('peer-a')],
          sessionConnected: true,
        })}
      />,
    )

    expect(screen.queryByTestId('rtx-disconnected-banner')).toBeNull()
    expect(screen.queryByTestId('rtx-relogin')).toBeNull()
    expect(screen.getByTestId('composer-input')).not.toBeDisabled()
    expect(screen.queryByTestId('composer-hint')).toBeNull()
  })

  it('drops the banner and re-enables the composer when the connection returns without a reload', () => {
    const view = render(
      <ChatPanel
        snapshot={snapshot({
          peer: 'peer-a',
          contacts: [peer('peer-a')],
          sessionConnected: false,
        })}
      />,
    )
    expect(screen.getByTestId('rtx-disconnected-banner')).toBeInTheDocument()

    view.rerender(
      <ChatPanel
        snapshot={snapshot({
          peer: 'peer-a',
          contacts: [peer('peer-a')],
          sessionConnected: true,
        })}
      />,
    )

    expect(screen.queryByTestId('rtx-disconnected-banner')).toBeNull()
    expect(screen.getByTestId('composer-input')).not.toBeDisabled()
  })

  it('signs the user out from the banner action', () => {
    const logout = vi.spyOn(chatService, 'logout').mockResolvedValue(undefined)
    render(<ChatPanel snapshot={snapshot({ sessionConnected: false })} />)

    fireEvent.click(screen.getByTestId('rtx-relogin'))

    expect(logout).toHaveBeenCalledTimes(1)
  })
})

describe('ChatPanel row actions', () => {
  it('opens the conversation menu from a right-click and from the ⋯ button', () => {
    render(<ChatPanel snapshot={snapshot({ conversations: [conversation('peer-a', 'hi')] })} />)

    fireEvent.contextMenu(screen.getByTestId('conversation-peer-a'))
    expect(screen.getByTestId('conversation-peer-a-menu-list')).toBeInTheDocument()
    expect(screen.getByTestId('conversation-peer-a-action-delete-conversation')).toHaveTextContent(
      '删除对话',
    )

    fireEvent.click(screen.getByTestId('conversation-peer-a-menu'))
    expect(screen.queryByTestId('conversation-peer-a-menu-list')).toBeNull()
    fireEvent.click(screen.getByTestId('conversation-peer-a-menu'))
    expect(screen.getByTestId('conversation-peer-a-menu-list')).toBeInTheDocument()
  })

  it('keeps one row menu open at a time across the chats view', () => {
    render(
      <ChatPanel
        snapshot={snapshot({
          conversations: [conversation('peer-a', 'hi'), conversation('peer-c', 'yo')],
        })}
      />,
    )

    fireEvent.click(screen.getByTestId('conversation-peer-a-menu'))
    expect(screen.getByTestId('conversation-peer-a-menu-list')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('conversation-peer-c-menu'))
    expect(screen.queryByTestId('conversation-peer-a-menu-list')).toBeNull()
    expect(screen.getByTestId('conversation-peer-c-menu-list')).toBeInTheDocument()
  })

  it('dismisses an open menu on Escape and on a press outside it', () => {
    render(
      <ChatPanel
        snapshot={snapshot({
          conversations: [conversation('peer-a', 'hi'), conversation('peer-c', 'yo')],
        })}
      />,
    )

    fireEvent.click(screen.getByTestId('conversation-peer-a-menu'))
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByTestId('conversation-peer-a-menu-list')).toBeNull()

    fireEvent.click(screen.getByTestId('conversation-peer-c-menu'))
    fireEvent.pointerDown(screen.getByTestId('chat-panel'))
    expect(screen.queryByTestId('conversation-peer-c-menu-list')).toBeNull()
  })

  it('closes an open row menu before the sidebar view changes', () => {
    render(<ChatPanel snapshot={snapshot({ conversations: [conversation('peer-a', 'hi')] })} />)

    fireEvent.click(screen.getByTestId('conversation-peer-a-menu'))
    expect(screen.getByTestId('conversation-peer-a-menu-list')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('sidebar-views-contacts'))

    expect(screen.queryByTestId('conversation-peer-a-menu-list')).toBeNull()
  })

  it('floats the menu outside the scrolling sidebar instead of inside it', () => {
    render(<ChatPanel snapshot={snapshot({ conversations: [conversation('peer-a', 'hi')] })} />)

    fireEvent.click(screen.getByTestId('conversation-peer-a-menu'))
    const menu = screen.getByTestId('conversation-peer-a-menu-list')

    expect(menu.parentElement).toBe(document.body)
    expect(menu).toHaveClass('fixed')
    expect(screen.getByTestId('sidebar').contains(menu)).toBe(false)
  })

  it('moves the focus into the menu and back to the trigger when it closes', () => {
    render(<ChatPanel snapshot={snapshot({ conversations: [conversation('peer-a', 'hi')] })} />)

    const trigger = screen.getByTestId('conversation-peer-a-menu')
    fireEvent.click(trigger)

    const entry = screen.getByTestId('conversation-peer-a-action-delete-conversation')
    expect(entry).toHaveFocus()

    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByTestId('conversation-peer-a-menu-list')).toBeNull()
    expect(trigger).toHaveFocus()
  })

  it('asks before deleting a conversation and then refreshes', async () => {
    const remove = vi.spyOn(chatService, 'removeConversation').mockResolvedValue(true)
    render(<ChatPanel snapshot={snapshot({ conversations: [conversation('peer-a', 'hi')] })} />)

    fireEvent.contextMenu(screen.getByTestId('conversation-peer-a'))
    fireEvent.click(screen.getByTestId('conversation-peer-a-action-delete-conversation'))
    expect(screen.getByTestId('conversation-peer-a-confirm')).toHaveTextContent(
      '将删除与该联系人的聊天记录，对方不受影响。',
    )
    expect(remove).not.toHaveBeenCalled()

    fireEvent.click(screen.getByTestId('conversation-peer-a-confirm-ok'))
    expect(remove).toHaveBeenCalledWith('peer-a')
  })

  it('offers 编辑备注 and 删除联系人 for a manual contact, opening from both paths', async () => {
    const remove = vi.spyOn(chatService, 'removeContact').mockResolvedValue(true)
    const remark = vi.spyOn(chatService, 'setContactRemark').mockResolvedValue(true)
    renderSavedContacts(snapshot({ contacts: [peer('peer-a', 'manual', '同事 A')] }))

    fireEvent.contextMenu(screen.getByTestId('manual-peer-a'))
    expect(screen.getByTestId('manual-peer-a-action-edit')).toHaveTextContent('编辑备注')
    expect(screen.getByTestId('manual-peer-a-action-delete-contact')).toHaveTextContent(
      '删除联系人',
    )
    fireEvent.click(screen.getByTestId('manual-peer-a-action-delete-contact'))
    fireEvent.click(screen.getByTestId('manual-peer-a-confirm-ok'))
    expect(remove).toHaveBeenCalledWith('peer-a')

    fireEvent.click(screen.getByTestId('manual-peer-a-menu'))
    fireEvent.click(screen.getByTestId('manual-peer-a-action-edit'))
    fireEvent.change(screen.getByTestId('manual-peer-a-remark-input'), {
      target: { value: '客户 A' },
    })
    fireEvent.click(screen.getByTestId('manual-peer-a-remark-save'))
    expect(remark).toHaveBeenCalledWith('peer-a', '客户 A')
  })

  it('walks the menu entries with the arrow keys and jumps with Home and End', () => {
    renderSavedContacts(snapshot({ contacts: [peer('peer-a', 'manual', '同事 A')] }))

    fireEvent.click(screen.getByTestId('manual-peer-a-menu'))
    const edit = screen.getByTestId('manual-peer-a-action-edit')
    const remove = screen.getByTestId('manual-peer-a-action-delete-contact')

    // The menu opens with its first entry focused.
    expect(edit).toHaveFocus()

    fireEvent.keyDown(edit, { key: 'ArrowDown' })
    expect(remove).toHaveFocus()

    // The walk wraps around.
    fireEvent.keyDown(remove, { key: 'ArrowDown' })
    expect(edit).toHaveFocus()

    fireEvent.keyDown(edit, { key: 'ArrowUp' })
    expect(remove).toHaveFocus()

    fireEvent.keyDown(remove, { key: 'Home' })
    expect(edit).toHaveFocus()

    fireEvent.keyDown(edit, { key: 'End' })
    expect(remove).toHaveFocus()
  })

  it('opens the menu with the arrow keys on the trigger', () => {
    renderSavedContacts(snapshot({ contacts: [peer('peer-a', 'manual', '同事 A')] }))

    const trigger = screen.getByTestId('manual-peer-a-menu')

    fireEvent.keyDown(trigger, { key: 'ArrowDown' })
    expect(screen.getByTestId('manual-peer-a-action-edit')).toHaveFocus()

    fireEvent.keyDown(trigger, { key: 'Escape' })
    expect(screen.queryByTestId('manual-peer-a-menu-list')).toBeNull()

    fireEvent.keyDown(trigger, { key: 'ArrowUp' })
    expect(screen.getByTestId('manual-peer-a-action-delete-contact')).toHaveFocus()
  })

  it('keeps the menu entries out of the tab order', () => {
    renderSavedContacts(snapshot({ contacts: [peer('peer-a', 'manual', '同事 A')] }))

    fireEvent.click(screen.getByTestId('manual-peer-a-menu'))

    // The entries are reached with the arrow keys, not by tabbing through them.
    for (const item of screen.getAllByRole('menuitem')) {
      expect(item).toHaveAttribute('tabindex', '-1')
    }
  })

  it('closes the menu on Tab and leaves the tab order to the browser', () => {
    renderSavedContacts(snapshot({ contacts: [peer('peer-a', 'manual', '同事 A')] }))

    const trigger = screen.getByTestId('manual-peer-a-menu')
    fireEvent.click(trigger)
    const entry = screen.getByTestId('manual-peer-a-action-edit')
    expect(entry).toHaveFocus()

    // The key is not cancelled, so the browser continues the tab order; the
    // focus is already back on the trigger when it does.
    expect(fireEvent.keyDown(entry, { key: 'Tab' })).toBe(true)
    expect(screen.queryByTestId('manual-peer-a-menu-list')).toBeNull()
    expect(trigger).toHaveFocus()
  })

  it('closes the menu on Shift+Tab and leaves the tab order to the browser', () => {
    renderSavedContacts(snapshot({ contacts: [peer('peer-a', 'manual', '同事 A')] }))

    const trigger = screen.getByTestId('manual-peer-a-menu')
    fireEvent.click(trigger)
    const entry = screen.getByTestId('manual-peer-a-action-edit')

    expect(fireEvent.keyDown(entry, { key: 'Tab', shiftKey: true })).toBe(true)
    expect(screen.queryByTestId('manual-peer-a-menu-list')).toBeNull()
    expect(trigger).toHaveFocus()
  })

  it('keeps the confirmation and the remark editor in the normal tab order', () => {
    renderSavedContacts(snapshot({ contacts: [peer('peer-a', 'manual', '同事 A')] }))

    fireEvent.click(screen.getByTestId('manual-peer-a-menu'))
    fireEvent.click(screen.getByTestId('manual-peer-a-action-delete-contact'))

    const confirm = screen.getByTestId('manual-peer-a-confirm-ok')
    expect(confirm).not.toHaveAttribute('tabindex', '-1')
    fireEvent.keyDown(confirm, { key: 'Tab' })
    // The confirmation is a dialog: tabbing inside it does not close the menu.
    expect(screen.getByTestId('manual-peer-a-confirm')).toBeInTheDocument()

    fireEvent.click(screen.getByTestId('manual-peer-a-confirm-cancel'))
    fireEvent.click(screen.getByTestId('manual-peer-a-action-edit'))

    const input = screen.getByTestId('manual-peer-a-remark-input')
    expect(input).not.toHaveAttribute('tabindex', '-1')
    fireEvent.keyDown(input, { key: 'Tab' })
    expect(screen.getByTestId('manual-peer-a-remark-form')).toBeInTheDocument()
  })

  it('exposes the menu entries as menu items of one menu', () => {
    renderSavedContacts(snapshot({ contacts: [peer('peer-a', 'manual', '同事 A')] }))

    fireEvent.click(screen.getByTestId('manual-peer-a-menu'))
    const menu = screen.getByRole('menu')
    expect(menu).toBeInTheDocument()

    const items = screen.getAllByRole('menuitem')
    expect(items).toHaveLength(2)
    for (const item of items) expect(menu.contains(item)).toBe(true)
  })

  it('keeps the confirmation and the remark editor out of the menu keyboard pattern', () => {
    renderSavedContacts(snapshot({ contacts: [peer('peer-a', 'manual', '同事 A')] }))

    fireEvent.click(screen.getByTestId('manual-peer-a-menu'))
    fireEvent.click(screen.getByTestId('manual-peer-a-action-delete-contact'))

    // The confirmation is a dialog, not a menu.
    expect(screen.queryByRole('menu')).toBeNull()
    const confirm = screen.getByTestId('manual-peer-a-confirm')
    expect(confirm).toBeInTheDocument()

    fireEvent.keyDown(confirm, { key: 'ArrowDown' })
    expect(screen.getByTestId('manual-peer-a-confirm')).toBeInTheDocument()
  })

  it('gives an RTX contact no menu at all', () => {
    render(<ChatPanel snapshot={snapshot({ contacts: [peer('peer-a')] })} />)

    expect(screen.queryByTestId('contact-peer-a-menu')).toBeNull()
    expect(screen.queryByTestId('contact-peer-a-menu-list')).toBeNull()
  })

  it('collapses the RTX contact group and shows how many contacts it holds', () => {
    render(
      <ChatPanel
        snapshot={snapshot({ contacts: [peer('peer-a'), peer('peer-b'), peer('peer-c', 'manual')] })}
      />,
    )

    const toggle = screen.getByTestId('rtx-contacts-toggle')
    expect(toggle).toHaveAttribute('aria-expanded', 'true')
    expect(screen.getByTestId('rtx-contacts-count')).toHaveTextContent('2')
    expect(screen.getByTestId('rtx-contact-list')).toBeInTheDocument()
    // The name of the toggle carries the group and its size, so the count is
    // not only a visual detail.
    expect(toggle).toHaveAccessibleName('最近联系人（2）')

    fireEvent.click(toggle)

    expect(toggle).toHaveAttribute('aria-expanded', 'false')
    expect(screen.queryByTestId('rtx-contact-list')).toBeNull()
    // Collapsing hides the rows only; the group heading stays.
    expect(screen.getByTestId('rtx-contacts')).toHaveTextContent('最近联系人')
  })

  it('renders the remark as the primary label and the RTX account name as secondary inline', () => {
    renderSavedContacts(snapshot({ contacts: [peer('peer-a', 'manual', '同事 A')] }))

    const label = screen.getByTestId('manual-peer-a-label')
    const account = screen.getByTestId('manual-peer-a-account')
    expect(label).toHaveTextContent('同事 A')
    expect(account).toHaveTextContent('account-peer-a')
    // Both labels sit on one inline baseline row, not stacked.
    expect(label.parentElement).toBe(account.parentElement)
    expect(label.parentElement).toHaveClass('items-baseline')
  })

  it('removes the typed-account entry from the chats footer', () => {
    render(<ChatPanel snapshot={snapshot()} />)

    expect(screen.queryByTestId('new-chat-actions')).toBeNull()
    expect(screen.queryByTestId('rtx-peer-form')).toBeNull()
    expect(screen.queryByTestId('rtx-peer-input')).toBeNull()
    expect(screen.queryByTestId('rtx-peer-open')).toBeNull()
  })

  it('shows a conversation name and account on one inline row', () => {
    render(
      <ChatPanel
        snapshot={snapshot({
          contacts: [peer('peer-a', 'manual', '同事 A')],
          conversations: [conversation('peer-a', 'hello there')],
        })}
      />,
    )

    const row = screen.getByTestId('conversation-peer-a')
    expect(row).toHaveTextContent('同事 A')
    expect(row).toHaveTextContent('account-peer-a')
    // The remark and the account share one baseline row rather than stacking.
    const inline = row.querySelector('.items-baseline')
    expect(inline).not.toBeNull()
    expect(inline).toHaveTextContent('同事 A')
    expect(inline).toHaveTextContent('account-peer-a')
  })

  it('adds a contact through the form', async () => {
    const add = vi.spyOn(chatService, 'addContact').mockResolvedValue(true)
    renderSavedContacts(snapshot())

    fireEvent.click(screen.getByTestId('add-contact-toggle'))
    fireEvent.change(screen.getByTestId('add-contact-name'), {
      target: { value: 'peer-new' },
    })
    fireEvent.change(screen.getByTestId('add-contact-remark'), {
      target: { value: '新同事' },
    })
    fireEvent.click(screen.getByTestId('add-contact-submit'))

    expect(add).toHaveBeenCalledWith('peer-new', '新同事')
    await vi.waitFor(() => expect(screen.queryByTestId('add-contact-form')).toBeNull())
  })
})
