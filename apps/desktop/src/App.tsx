import { Settings } from 'lucide-react'
import { LoadingState } from '@cloudiful/ui/feedback'
import { useEffect, useRef, useState } from 'react'

import { ChatPanel } from '@/components/ChatPanel'
import { SettingsPage } from '@/components/SettingsPage'
import { DevMockPanel } from '@/components/DevMockPanel'
import { LoginPanel } from '@/components/LoginPanel'
import { Badge, Input } from '@cloudiful/ui/controls'
import { Button } from '@/components/ui/button'
import { appCopy, devMockCopy, settingsCopy } from '@/copy'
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
    <div className="flex min-w-0 flex-col gap-2">
      <div className="flex w-full min-w-0 items-center gap-2">
        <Input
          id="server-endpoint"
          aria-invalid={error ? true : undefined}
          aria-describedby={error ? 'endpoint-error' : undefined}
          aria-label={settingsCopy.endpoint}
          className="min-w-0 flex-1"
          data-testid="endpoint-input"
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === 'Enter' && !event.nativeEvent.isComposing) apply()
          }}
          placeholder={settingsCopy.placeholder}
          value={draft}
        />
        <Button
          type="button"
          size="sm"
          variant="secondary"
          data-testid="endpoint-apply"
          onClick={apply}
        >
          {settingsCopy.apply}
        </Button>
      </div>
      {error && (
        <span id="endpoint-error" role="alert" className="text-xs text-destructive" data-testid="endpoint-error">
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
  const [settingsOpen, setSettingsOpen] = useState(false)
  const settingsButton = useRef<HTMLButtonElement>(null)
  const wasSignedIn = useRef(snapshot.signedIn)

  function closeSettings(): void {
    setSettingsOpen(false)
    requestAnimationFrame(() => settingsButton.current?.focus())
  }

  useEffect(() => {
    if (wasSignedIn.current && !snapshot.signedIn) closeSettings()
    wasSignedIn.current = snapshot.signedIn
  }, [snapshot.signedIn])

  return (
    <div className="relative flex h-dvh min-h-0 flex-col overflow-hidden bg-background text-foreground">
      <div className="flex min-h-0 flex-1 flex-col" inert={settingsOpen} aria-hidden={settingsOpen || undefined}>
      <header className="flex flex-wrap items-center justify-between gap-3 border-b px-4 py-2">
        <div className="flex items-center gap-2">
          {snapshot.signedIn && snapshot.session && (
            <span className="truncate text-sm font-medium" data-testid="signed-in-as">
              {snapshot.session.user.user_id}
            </span>
          )}
          {devMock && (
            <Badge tone="danger" data-testid="dev-mock-header-indicator">
              {devMockCopy.indicator}
            </Badge>
          )}
        </div>
        <Button ref={settingsButton} type="button" size="icon" variant="ghost"
          aria-label={settingsCopy.title} hint={settingsCopy.title} data-testid="settings-button"
          onClick={() => setSettingsOpen(true)}>
          <Settings aria-hidden="true" className="size-4" />
        </Button>
      </header>
      <main className="flex min-h-0 flex-1 flex-col">
        {snapshot.restoring && !snapshot.signedIn ? (
          <div className="mx-auto mt-6" data-testid="restoring-session">
            <LoadingState>{appCopy.restoring}</LoadingState>
          </div>
        ) : snapshot.signedIn ? (
          <>
            <ChatPanel snapshot={snapshot} />
          </>
        ) : devMock ? (
          <DevMockPanel info={devMock} snapshot={snapshot} />
        ) : (
          <LoginPanel snapshot={snapshot} />
        )}
      </main>
      </div>
      {settingsOpen && <SettingsPage snapshot={snapshot} devMock={devMock}
        endpointControl={<EndpointControl snapshot={snapshot} />} onBack={closeSettings} />}
    </div>
  )
}

export function App() {
  const snapshot = useChatService()
  const devMock = useDevMock(effectiveEndpoint(snapshot))
  return <AppShell snapshot={snapshot} devMock={devMock} />
}
