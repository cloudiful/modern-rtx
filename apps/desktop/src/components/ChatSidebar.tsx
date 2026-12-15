import { useState, type FormEvent, type ReactNode } from 'react'
import { ChevronDown } from 'lucide-react'

import { Input } from '@cloudiful/ui/controls'
import { EmptyState } from '@cloudiful/ui/feedback'
import { Button } from '@/components/ui/button'
import { chatCopy } from '@/copy'
import { chatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'
import { relativeTime } from '@/services/relativeTime'
import type { Contact } from '@/services/types'

import { DirectoryPanel } from './DirectoryPanel'
import { SidebarRow } from './SidebarRow'
import { SidebarTabs } from './SidebarTabs'
import { useSidebarMenuOwner } from './sidebarMenu'

type SidebarView = 'chats' | 'contacts'
type ContactsView = 'directory' | 'saved'

/** First character of a peer name, used for the small avatar. */
function initial(name: string): string {
  return name.trim().charAt(0).toUpperCase()
}

/** The name the user gave the contact, falling back to the account name. */
export function primaryLabel(contact: Contact | undefined, fallback: string): string {
  return contact?.remark?.trim() || contact?.display_name || fallback
}

/** One address-book row: the remark first, the RTX account name second, inline. */
function ContactIdentity({ contact, fallback, testId, timestamp, preview }: {
  contact: Contact | undefined
  fallback: string
  testId?: string
  timestamp?: ReactNode
  preview?: ReactNode
}) {
  const label = primaryLabel(contact, fallback)
  const identity = (
    <>
      <span className="min-w-0 truncate text-sm" data-testid={testId ? `${testId}-label` : undefined} title={label}>
        {label}
      </span>
      {contact?.remark && (
        <span
          className="min-w-0 max-w-[50%] shrink-0 truncate text-[0.7rem] text-muted-foreground"
          data-testid={testId ? `${testId}-account` : undefined}
          title={contact.display_name}
        >
          {contact.display_name}
        </span>
      )}
      {timestamp}
    </>
  )
  return (
    <>
      <span
        aria-hidden="true"
        className="flex size-7 shrink-0 items-center justify-center rounded-full bg-muted text-xs font-medium text-muted-foreground"
      >
        {initial(label)}
      </span>
      {preview !== undefined ? (
        <span className="flex min-w-0 flex-1 flex-col">
          <span className="flex min-w-0 items-baseline gap-1.5">{identity}</span>
          <span className="truncate text-xs text-muted-foreground">{preview}</span>
        </span>
      ) : (
        <span className="flex min-w-0 flex-1 items-baseline gap-1.5">{identity}</span>
      )}
    </>
  )
}

export function ChatSidebar({ snapshot }: { snapshot: ChatSnapshot }) {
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
    <aside
      className={`flex w-full shrink-0 flex-col overflow-hidden border-b border-sidebar-border bg-sidebar text-sidebar-foreground sm:w-72 sm:border-r sm:border-b-0 ${
        view === 'contacts' ? 'max-sm:h-[max(19rem,45%)]' : 'max-sm:h-1/4'
      }`}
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
                      <ContactIdentity
                        contact={contact}
                        fallback={conversation.peer_id}
                        timestamp={
                          <span className="ml-auto shrink-0 text-[0.7rem] text-muted-foreground">
                            {relativeTime(conversation.last_message_at)}
                          </span>
                        }
                        preview={conversation.last_body}
                      />
                    </SidebarRow>
                  )
                })}
              </ul>
            </section>
          ) : (
            <div className="px-1" data-testid="conversations-empty">
              <EmptyState density="compact">{chatCopy.conversationsEmpty}</EmptyState>
            </div>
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
                          fallback={contact.user_id}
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
                        fallback={contact.user_id}
                        testId={`manual-${contact.user_id}`}
                      />
                    </SidebarRow>
                  ))}
                </ul>
              </section>
            )}

            {rtxContacts.length === 0 && manualContacts.length === 0 && (
              <div className="px-1" data-testid="contacts-empty">
                <EmptyState density="compact">{chatCopy.contactsEmpty}</EmptyState>
              </div>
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
  )
}
