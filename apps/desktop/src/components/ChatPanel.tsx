import { useState, type FormEvent } from 'react'
import { ChevronDown } from 'lucide-react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { chatCopy, composerCopy } from '@/copy'
import { chatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'
import { relativeTime } from '@/services/relativeTime'
import type { Contact } from '@/services/types'

import { Composer } from './Composer'
import { DirectoryPanel } from './DirectoryPanel'
import { MessageList } from './MessageList'
import { SidebarRow } from './SidebarRow'
import { SidebarTabs } from './SidebarTabs'
import { useSidebarMenuOwner } from './sidebarMenu'

type SidebarView = 'chats' | 'contacts'
type ContactsView = 'directory' | 'saved'

function stateLabel(snapshot: ChatSnapshot): string {
  switch (snapshot.state) {
    case 'connected':
      return chatCopy.connected
    case 'connecting':
      return chatCopy.connecting
    case 'offline':
      return snapshot.detail || chatCopy.offline
    case 'error':
      return snapshot.detail || chatCopy.error
    default:
      return chatCopy.idle
  }
}

/** First character of a peer name, used for the small avatar. */
function initial(name: string): string {
  return name.trim().charAt(0).toUpperCase()
}

/** The name the user gave the contact, falling back to the account name. */
function primaryLabel(contact: Contact | undefined, fallback: string): string {
  return contact?.remark?.trim() || contact?.display_name || fallback
}

/** One address-book row: the remark first, the RTX account name second, inline. */
function ContactIdentity({ contact, testId }: { contact: Contact; testId: string }) {
  const label = primaryLabel(contact, contact.user_id)
  return (
    <>
      <span
        aria-hidden="true"
        className="flex size-7 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-medium text-muted-foreground"
      >
        {initial(label)}
      </span>
      <span className="flex min-w-0 flex-1 items-baseline gap-1.5">
        <span className="min-w-0 truncate text-sm" data-testid={`${testId}-label`} title={label}>
          {label}
        </span>
        {contact.remark && (
          <span
            className="min-w-0 max-w-[50%] shrink-0 truncate text-[0.7rem] text-muted-foreground"
            data-testid={`${testId}-account`}
            title={contact.display_name}
          >
            {contact.display_name}
          </span>
        )}
      </span>
    </>
  )
}

export function ChatPanel({ snapshot }: { snapshot: ChatSnapshot }) {
  const connected = snapshot.state === 'connected'
  const rtxDisconnected = snapshot.sessionConnected === false
  const peer = snapshot.contacts.find((contact) => contact.user_id === snapshot.peer)
  const directoryLabel =
    snapshot.peer !== null && peer === undefined
      ? (snapshot.directoryLabels?.[snapshot.peer] ?? null)
      : null
  // Three distinct identity sources: a contact row, a known directory account,
  // or a name typed with no known identity. A directory entry is an RTX
  // account, not an unknown recipient, and it carries no enrollment claim.
  const peerIdentity: 'contact' | 'directory' | 'typed' | null =
    snapshot.peer === null
      ? null
      : peer !== undefined
        ? 'contact'
        : directoryLabel !== null
          ? 'directory'
          : 'typed'
  const peerLabel = peer
    ? primaryLabel(peer, peer.user_id)
    : (directoryLabel ?? snapshot.peer ?? '')
  // The badge states the delivery route this client can prove: a contact's
  // actual realm, or an unknown name the server sends to the legacy gateway.
  // A directory account proves neither, so no badge is invented for it.
  const legacyPeer =
    peerIdentity === 'typed' || (peer !== undefined && !peer.native_enrolled)
  const [view, setView] = useState<SidebarView>('chats')
  const [contactsView, setContactsView] = useState<ContactsView>('directory')
  const [rtxContactsOpen, setRtxContactsOpen] = useState(true)
  const [addOpen, setAddOpen] = useState(false)
  const menuOwner = useSidebarMenuOwner()
  const [newName, setNewName] = useState('')
  const [newRemark, setNewRemark] = useState('')

  const rtxContacts = snapshot.contacts.filter((contact) => contact.source === 'rtx')
  const manualContacts = snapshot.contacts.filter((contact) => contact.source === 'manual')

  /**
   * Switch the sidebar view. A portal menu belongs to the view that opened it,
   * so it is closed before that view is hidden or replaced; the press already
   * moved the focus to the tab, which is where the user expects it next.
   */
  function changeView(next: SidebarView): void {
    menuOwner.close()
    setView(next)
  }

  function changeContactsView(next: ContactsView): void {
    menuOwner.close()
    setContactsView(next)
  }

  async function addContact(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault()
    const name = newName.trim()
    if (!name) return
    const added = await chatService.addContact(name, newRemark)
    if (!added) return
    setNewName('')
    setNewRemark('')
    setAddOpen(false)
  }

  return (
    <div className="flex min-h-0 flex-1" data-testid="chat-panel">
      <aside
        className="flex w-72 max-w-full shrink-0 flex-col overflow-hidden border-r border-sidebar-border bg-sidebar text-sidebar-foreground"
        data-testid="sidebar"
      >
        <div className="shrink-0 border-b border-sidebar-border px-3 py-2">
          <SidebarTabs
            label={chatCopy.sidebarViewsLabel}
            value={view}
            testId="sidebar-views"
            options={[
              { id: 'chats', label: chatCopy.sidebarTabChats, controls: 'sidebar-panel-chats' },
              {
                id: 'contacts',
                label: chatCopy.sidebarTabContacts,
                controls: 'sidebar-panel-contacts',
              },
            ]}
            onChange={(id) => changeView(id as SidebarView)}
          />
        </div>

        <div
          role="tabpanel"
          id="sidebar-panel-chats"
          aria-labelledby="sidebar-views-tab-chats"
          hidden={view !== 'chats'}
          style={view !== 'chats' ? { display: 'none' } : undefined}
          className="flex min-h-0 flex-1 flex-col"
          data-testid="chats-view"
        >
          <div className="min-h-0 flex-1 overflow-y-auto px-3 py-2" data-testid="chats-scroll">
            {snapshot.conversations.length > 0 ? (
              <section className="flex flex-col gap-1" data-testid="recent-conversations">
                <h3 className="px-1 text-[0.7rem] font-medium tracking-wide text-muted-foreground">
                  {chatCopy.recentChats}
                </h3>
                <ul className="flex flex-col gap-0.5">
                  {snapshot.conversations.map((conversation) => {
                    const contact = snapshot.contacts.find(
                      (entry) => entry.user_id === conversation.peer_id,
                    )
                    const name = primaryLabel(contact, conversation.peer_id)
                    return (
                      <SidebarRow
                        key={conversation.peer_id}
                        testId={`conversation-${conversation.peer_id}`}
                        name={name}
                        selected={snapshot.peer === conversation.peer_id}
                        onSelect={() => void chatService.selectPeer(conversation.peer_id)}
                        menuOwner={menuOwner}
                        actions={[
                          {
                            key: 'delete-conversation',
                            label: chatCopy.deleteConversation,
                            confirm: chatCopy.confirmDeleteConversation,
                            run: () => chatService.removeConversation(conversation.peer_id),
                          },
                        ]}
                      >
                        <span
                          aria-hidden="true"
                          className="flex size-7 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-medium text-muted-foreground"
                        >
                          {initial(name)}
                        </span>
                        <span className="flex min-w-0 flex-1 flex-col">
                          <span className="flex min-w-0 items-baseline gap-1.5">
                            <span className="min-w-0 truncate text-sm" title={name}>
                              {name}
                            </span>
                            {contact?.remark && (
                              <span
                                className="min-w-0 max-w-[50%] shrink-0 truncate text-[0.7rem] text-muted-foreground"
                                title={contact.display_name}
                              >
                                {contact.display_name}
                              </span>
                            )}
                            <span className="ml-auto shrink-0 text-[0.7rem] text-muted-foreground">
                              {relativeTime(conversation.last_message_at)}
                            </span>
                          </span>
                          <span className="truncate text-xs text-muted-foreground">
                            {conversation.last_body}
                          </span>
                        </span>
                      </SidebarRow>
                    )
                  })}
                </ul>
              </section>
            ) : (
              <p className="px-1 text-xs text-muted-foreground" data-testid="conversations-empty">
                {chatCopy.conversationsEmpty}
              </p>
            )}
          </div>
        </div>

        <div
          role="tabpanel"
          id="sidebar-panel-contacts"
          aria-labelledby="sidebar-views-tab-contacts"
          hidden={view !== 'contacts'}
          style={view !== 'contacts' ? { display: 'none' } : undefined}
          className="flex min-h-0 flex-1 flex-col"
          data-testid="contacts-view"
        >
          <div className="shrink-0 px-3 pt-2">
            <SidebarTabs
              label={chatCopy.contactsViewsLabel}
              value={contactsView}
              testId="contacts-views"
              options={[
                {
                  id: 'directory',
                  label: chatCopy.contactsViewDirectory,
                  controls: 'contacts-panel-directory',
                },
                {
                  id: 'saved',
                  label: chatCopy.contactsViewSaved,
                  controls: 'contacts-panel-saved',
                },
              ]}
              onChange={(id) => changeContactsView(id as ContactsView)}
            />
          </div>

          <div
            role="tabpanel"
            id="contacts-panel-directory"
            aria-labelledby="contacts-views-tab-directory"
            hidden={contactsView !== 'directory'}
            style={contactsView !== 'directory' ? { display: 'none' } : undefined}
            className="flex min-h-0 flex-1 flex-col"
          >
            <DirectoryPanel
              active={view === 'contacts' && contactsView === 'directory'}
              revision={snapshot.directoryRevision ?? 0}
              selected={snapshot.peer}
            />
          </div>

          <div
            role="tabpanel"
            id="contacts-panel-saved"
            aria-labelledby="contacts-views-tab-saved"
            hidden={contactsView !== 'saved'}
            style={contactsView !== 'saved' ? { display: 'none' } : undefined}
            className="flex min-h-0 flex-1 flex-col"
          >
            <div
              className="flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto px-3 py-2"
              data-testid="saved-contacts"
            >
              {rtxContacts.length > 0 && (
                <section className="flex flex-col gap-1" data-testid="rtx-contacts">
                  <button
                    type="button"
                    className="flex items-center gap-1 px-1 text-[0.7rem] font-medium tracking-wide text-muted-foreground hover:text-foreground"
                    data-testid="rtx-contacts-toggle"
                    aria-expanded={rtxContactsOpen}
                    title={
                      rtxContactsOpen
                        ? chatCopy.collapseRtxContacts
                        : chatCopy.expandRtxContacts
                    }
                    onClick={() => setRtxContactsOpen((open) => !open)}
                  >
                    <ChevronDown
                      aria-hidden="true"
                      className={`size-3 shrink-0 transition-transform ${rtxContactsOpen ? '' : '-rotate-90'}`}
                    />
                    <span>{chatCopy.rtxContacts}</span>
                    <span className="tabular-nums" data-testid="rtx-contacts-count">
                      {chatCopy.rtxContactsCount(rtxContacts.length)}
                    </span>
                  </button>
                  {rtxContactsOpen && (
                    <ul className="flex flex-col gap-0.5" data-testid="rtx-contact-list">
                      {rtxContacts.map((contact) => (
                        <SidebarRow
                          key={contact.user_id}
                          testId={`contact-${contact.user_id}`}
                          name={primaryLabel(contact, contact.user_id)}
                          selected={snapshot.peer === contact.user_id}
                          onSelect={() => void chatService.selectPeer(contact.user_id)}
                          menuOwner={menuOwner}
                        >
                          <ContactIdentity
                            contact={contact}
                            testId={`contact-${contact.user_id}`}
                          />
                        </SidebarRow>
                      ))}
                    </ul>
                  )}
                </section>
              )}

              {manualContacts.length > 0 && (
                <section className="flex flex-col gap-1" data-testid="manual-contacts">
                  <h3 className="px-1 text-[0.7rem] font-medium tracking-wide text-muted-foreground">
                    {chatCopy.myContacts}
                  </h3>
                  <ul className="flex flex-col gap-0.5" data-testid="manual-contact-list">
                    {manualContacts.map((contact) => (
                      <SidebarRow
                        key={contact.user_id}
                        testId={`manual-${contact.user_id}`}
                        name={primaryLabel(contact, contact.user_id)}
                        selected={snapshot.peer === contact.user_id}
                        onSelect={() => void chatService.selectPeer(contact.user_id)}
                        menuOwner={menuOwner}
                        actions={[
                          {
                            key: 'delete-contact',
                            label: chatCopy.deleteContact,
                            confirm: chatCopy.confirmDeleteContact,
                            run: () => chatService.removeContact(contact.user_id),
                          },
                        ]}
                        edit={{
                          fieldLabel: chatCopy.contactRemarkLabel,
                          value: contact.remark ?? '',
                          placeholder: chatCopy.contactRemarkPlaceholder,
                          submit: (value) =>
                            chatService.setContactRemark(contact.user_id, value),
                        }}
                      >
                        <ContactIdentity
                          contact={contact}
                          testId={`manual-${contact.user_id}`}
                        />
                      </SidebarRow>
                    ))}
                  </ul>
                </section>
              )}

              {rtxContacts.length === 0 && manualContacts.length === 0 && (
                <p
                  className="px-1 text-xs text-muted-foreground"
                  data-testid="contacts-empty"
                >
                  {chatCopy.contactsEmpty}
                </p>
              )}
            </div>
          </div>

          <div
            className="shrink-0 border-t border-sidebar-border px-3 py-2"
            data-testid="contacts-actions"
          >
            {addOpen && (
              <form
                className="mb-1.5 flex flex-col gap-1.5 rounded-lg border border-sidebar-border p-2"
                onSubmit={(event) => void addContact(event)}
                data-testid="add-contact-form"
              >
                <Input
                  id="add-contact-name"
                  data-testid="add-contact-name"
                  className="h-8 bg-background"
                  placeholder={chatCopy.contactNamePlaceholder}
                  aria-label={chatCopy.contactNameLabel}
                  autoComplete="off"
                  autoFocus
                  value={newName}
                  onChange={(event) => setNewName(event.target.value)}
                />
                <Input
                  id="add-contact-remark"
                  data-testid="add-contact-remark"
                  className="h-8 bg-background"
                  placeholder={chatCopy.contactRemarkPlaceholder}
                  aria-label={chatCopy.contactRemarkLabel}
                  autoComplete="off"
                  value={newRemark}
                  onChange={(event) => setNewRemark(event.target.value)}
                />
                <div className="flex justify-end gap-1">
                  <Button
                    type="button"
                    size="xs"
                    variant="ghost"
                    data-testid="add-contact-cancel"
                    onClick={() => setAddOpen(false)}
                  >
                    {chatCopy.cancel}
                  </Button>
                  <Button
                    type="submit"
                    size="xs"
                    variant="secondary"
                    data-testid="add-contact-submit"
                    disabled={!newName.trim()}
                  >
                    {chatCopy.contactSubmit}
                  </Button>
                </div>
              </form>
            )}
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="w-full justify-start"
              data-testid="add-contact-toggle"
              aria-expanded={addOpen}
              onClick={() => setAddOpen((open) => !open)}
            >
              {chatCopy.addContact}
            </Button>
          </div>
        </div>
      </aside>

      <div className="flex min-h-0 min-w-0 flex-1 flex-col bg-background">
        {rtxDisconnected && (
          <div
            className="flex shrink-0 items-center justify-between gap-3 border-b border-border bg-muted/50 px-4 py-2"
            data-testid="rtx-disconnected-banner"
            role="status"
          >
            <span className="text-xs text-muted-foreground">{chatCopy.rtxDisconnected}</span>
            <Button
              type="button"
              size="xs"
              variant="ghost"
              data-testid="rtx-relogin"
              onClick={() => void chatService.logout()}
            >
              {chatCopy.rtxRelogin}
            </Button>
          </div>
        )}
        <header className="flex h-14 shrink-0 items-center justify-between gap-3 border-b border-border px-4">
          <div className="flex min-w-0 items-center gap-2">
            <h2 className="min-w-0 truncate text-sm font-medium" title={peerLabel}>
              {peerLabel}
            </h2>
            {peer?.remark && (
              <span
                className="min-w-0 max-w-[50%] shrink-0 truncate text-xs text-muted-foreground"
                data-testid="peer-account-name"
                title={peer.display_name}
              >
                {peer.display_name}
              </span>
            )}
            {!peer && snapshot.peer && directoryLabel && (
              <span
                className="min-w-0 max-w-[50%] shrink-0 truncate text-xs text-muted-foreground"
                data-testid="peer-account-name"
                title={snapshot.peer}
              >
                {snapshot.peer}
              </span>
            )}
            {legacyPeer && (
              <Badge
                variant="outline"
                className="shrink-0 text-xs font-normal text-muted-foreground"
                data-testid="peer-route-badge"
              >
                {chatCopy.legacyGatewayBadge}
              </Badge>
            )}
          </div>
          {!connected && (
            <span
              className="flex shrink-0 items-center gap-1.5 text-xs text-muted-foreground"
              data-testid="connection-state"
            >
              <span aria-hidden="true" className="size-1.5 rounded-full bg-muted-foreground" />
              {stateLabel(snapshot)}
            </span>
          )}
        </header>

        {(snapshot.error || snapshot.catchUpError) && (
          <div className="flex shrink-0 flex-col gap-2 px-4 pt-3">
            {snapshot.error && (
              <Alert variant="destructive" data-testid="chat-error">
                <AlertTitle>{chatCopy.problemTitle}</AlertTitle>
                <AlertDescription>{snapshot.error}</AlertDescription>
              </Alert>
            )}
            {snapshot.catchUpError && (
              <Alert variant="destructive" data-testid="catchup-error">
                <AlertTitle>{chatCopy.catchUpTitle}</AlertTitle>
                <AlertDescription className="flex flex-col gap-2">
                  <span>{snapshot.catchUpError}</span>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="self-start"
                    data-testid="catchup-retry"
                    onClick={() => chatService.retryCatchUp()}
                  >
                    {chatCopy.retry}
                  </Button>
                </AlertDescription>
              </Alert>
            )}
          </div>
        )}

        {snapshot.peer === null ? (
          <div
            className="flex min-h-0 flex-1 items-center justify-center px-4 text-sm text-muted-foreground"
            data-testid="no-peer-hint"
          >
            {chatCopy.selectContact}
          </div>
        ) : (
          <MessageList snapshot={snapshot} />
        )}

        <div
          className="shrink-0 border-t border-border bg-background px-4 py-3"
          data-testid="composer-bar"
        >
          <Composer
            disabled={!connected || snapshot.peer === null || rtxDisconnected}
            hint={rtxDisconnected ? composerCopy.rtxDisconnected : undefined}
          />
        </div>
      </div>
    </div>
  )
}
