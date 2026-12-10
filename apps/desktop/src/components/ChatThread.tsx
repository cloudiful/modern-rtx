import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { chatCopy } from '@/copy'
import { chatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'

import { primaryLabel } from './ChatSidebar'
import { Composer } from './Composer'
import { MessageList } from './MessageList'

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

export function ChatThread({ snapshot }: { snapshot: ChatSnapshot }) {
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

  return (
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
        />
      </div>
    </div>
  )
}
