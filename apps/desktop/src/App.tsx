import { LogOut } from 'lucide-react'
import { useEffect, useState } from 'react'

import { ChatPanel } from '@/components/ChatPanel'
import { DevMockControls } from '@/components/DevMockControls'
import { DevMockPanel } from '@/components/DevMockPanel'
import { LoginPanel } from '@/components/LoginPanel'
import { ThemeToggle } from '@/components/ThemeToggle'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { appCopy, chatCopy, devMockCopy } from '@/copy'
import { effectiveEndpoint, useDevMock } from '@/hooks/useDevMock'
import { chatService, useChatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'
import type { DevMockInfo } from '@/services/devMock'
import { parseEndpoint } from '@/services/endpoint'

/**
 * The explicit server endpoint the client talks to.
 *
 * The endpoint is only configurable while no account is signed in: changing
 * it supersedes a pending sign-in and clears the account state, so a stale
 * session can never survive a switch to another server.
 */
function EndpointControl({ snapshot }: { snapshot: ChatSnapshot }) {
  const [draft, setDraft] = useState(snapshot.endpoint)
  const [error, setError] = useState('')

  useEffect(() => {
    setDraft(snapshot.endpoint)
    setError('')
  }, [snapshot.endpoint])

  function apply(): void {
    try {
      const parsed = parseEndpoint(draft)
      setError('')
      chatService.setEndpoint(parsed.http)
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause))
    }
  }

  return (
    <div className="flex min-w-0 flex-col items-end gap-1">
      <div className="flex w-full min-w-0 items-center gap-2">
        <Input
          aria-label="Server endpoint"
          className="h-8 w-64 min-w-0 text-xs"
          data-testid="endpoint-input"
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === 'Enter') apply()
          }}
          placeholder="https://modern-rtx.example.com"
          value={draft}
        />
        <Button
          type="button"
          size="sm"
          variant="secondary"
          data-testid="endpoint-apply"
          onClick={apply}
        >
          Apply
        </Button>
      </div>
      {error && (
        <span className="text-xs text-destructive" data-testid="endpoint-error">
          {error}
        </span>
      )}
    </div>
  )
}

/** The three-way boot view: restoring, signed in, or the sign-in form. */
export function AppShell({
  snapshot,
  devMock = null,
}: {
  snapshot: ChatSnapshot
  devMock?: DevMockInfo | null
}) {
  return (
    <div className="flex h-dvh min-h-0 flex-col overflow-hidden bg-background text-foreground">
      <header className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-2">
        <div className="flex items-center gap-2">
          {snapshot.signedIn && snapshot.session && (
            <span className="truncate text-sm font-medium" data-testid="signed-in-as">
              {snapshot.session.user.user_id}
            </span>
          )}
          {devMock && (
            <Badge variant="destructive" data-testid="dev-mock-header-indicator">
              {devMockCopy.indicator}
            </Badge>
          )}
        </div>
        <div className="flex min-w-0 items-center gap-2">
          {!snapshot.signedIn && <EndpointControl snapshot={snapshot} />}
          <ThemeToggle />
          {snapshot.signedIn && (
            <Button
              type="button"
              size="icon"
              variant="ghost"
              aria-label={chatCopy.signOut}
              title={chatCopy.signOut}
              data-testid="logout-button"
              onClick={() => void chatService.logout()}
            >
              <LogOut aria-hidden="true" className="size-4" />
            </Button>
          )}
        </div>
      </header>
      <main className="flex min-h-0 flex-1 flex-col">
        {snapshot.restoring && !snapshot.signedIn ? (
          <p className="mx-auto mt-6 text-sm text-muted-foreground" data-testid="restoring-session">
            {appCopy.restoring}
          </p>
        ) : snapshot.signedIn ? (
          <>
            {devMock && <DevMockControls info={devMock} snapshot={snapshot} />}
            <ChatPanel snapshot={snapshot} />
          </>
        ) : devMock ? (
          <DevMockPanel info={devMock} snapshot={snapshot} />
        ) : (
          <LoginPanel snapshot={snapshot} />
        )}
      </main>
    </div>
  )
}

export function App() {
  const snapshot = useChatService()
  const devMock = useDevMock(effectiveEndpoint(snapshot))
  return <AppShell snapshot={snapshot} devMock={devMock} />
}
