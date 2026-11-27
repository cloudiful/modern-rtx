import { LogOut } from 'lucide-react'

import { ChatPanel } from '@/components/ChatPanel'
import { DevMockControls } from '@/components/DevMockControls'
import { DevMockPanel } from '@/components/DevMockPanel'
import { LoginPanel } from '@/components/LoginPanel'
import { ThemeToggle } from '@/components/ThemeToggle'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { appCopy, chatCopy, devMockCopy } from '@/copy'
import { effectiveEndpoint, useDevMock } from '@/hooks/useDevMock'
import { chatService, useChatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'
import type { DevMockInfo } from '@/services/devMock'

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
        <div className="flex items-center gap-2">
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
