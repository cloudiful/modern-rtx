import { ArrowLeft, LogOut } from 'lucide-react'
import { useEffect, useRef, type ReactNode } from 'react'

import { DevMockControls } from '@/components/DevMockControls'
import { ThemeToggle } from '@/components/ThemeToggle'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { chatCopy, settingsCopy } from '@/copy'
import { chatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'
import type { DevMockInfo } from '@/services/devMock'

export function SettingsPage({ snapshot, devMock, endpointControl, onBack }: {
  snapshot: ChatSnapshot
  devMock: DevMockInfo | null
  endpointControl: ReactNode
  onBack: () => void
}) {
  const back = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    back.current?.focus()
  }, [])

  return (
    <section className="absolute inset-0 z-10 flex min-h-0 flex-col bg-background" aria-labelledby="settings-title" data-testid="settings-page">
      <header className="flex shrink-0 items-center gap-3 border-b px-4 py-2">
        <Button ref={back} variant="ghost" onClick={onBack} aria-label={settingsCopy.back}>
          <ArrowLeft className="size-4" aria-hidden="true" />
          {settingsCopy.back}
        </Button>
        <h1 id="settings-title" className="text-lg font-semibold">{settingsCopy.title}</h1>
      </header>
      <div className="min-h-0 flex-1 overflow-y-auto">
        <div className="mx-auto flex w-full max-w-3xl flex-col gap-4 p-4">
          <Card>
            <CardHeader><CardTitle>{settingsCopy.appearance}</CardTitle></CardHeader>
            <CardContent><ThemeToggle showLabels /></CardContent>
          </Card>
          <Card>
            <CardHeader><CardTitle>{settingsCopy.connection}</CardTitle></CardHeader>
            <CardContent className="space-y-2">
              {snapshot.signedIn ? <>
                <p className="text-sm font-medium">{settingsCopy.endpoint}</p>
                <p className="break-all text-sm" data-testid="session-endpoint">{snapshot.session?.endpoint ?? snapshot.endpoint}</p>
                <p className="text-sm text-muted-foreground">{settingsCopy.signedInEndpoint}</p>
              </> : endpointControl}
            </CardContent>
          </Card>
          {snapshot.signedIn && <Card>
            <CardHeader><CardTitle>{settingsCopy.account}</CardTitle></CardHeader>
            <CardContent className="space-y-3">
              <p className="break-all text-sm">{snapshot.session?.user.user_id}</p>
              <Button variant="outline" data-testid="logout-button" onClick={() => void chatService.logout()}>
                <LogOut className="size-4" aria-hidden="true" />{chatCopy.signOut}
              </Button>
              {snapshot.error && <p role="alert" className="text-sm text-destructive">{snapshot.error}</p>}
            </CardContent>
          </Card>}
          {snapshot.signedIn && devMock && <Card>
            <CardHeader><CardTitle>{settingsCopy.development}</CardTitle></CardHeader>
            <CardContent><DevMockControls info={devMock} snapshot={snapshot} /></CardContent>
          </Card>}
        </div>
      </div>
    </section>
  )
}
