import { ArrowLeft, LogOut } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'

import { DevMockControls } from '@/components/DevMockControls'
import { SidebarTabs } from '@/components/SidebarTabs'
import { ThemeToggle } from '@/components/ThemeToggle'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Label } from '@/components/ui/label'
import { chatCopy, devMockCopy, settingsCopy } from '@/copy'
import { chatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'
import type { DevMockInfo } from '@/services/devMock'

type SettingsCategory = 'general' | 'development'

const generalPanelId = 'settings-panel-general'
const developmentPanelId = 'settings-panel-development'

function SettingsRow({
  label,
  htmlFor,
  children,
}: {
  label: string
  htmlFor?: string
  children: ReactNode
}) {
  return (
    <div className="grid gap-1.5 px-3 py-2.5 sm:grid-cols-[8rem_1fr] sm:items-center sm:gap-4">
      {htmlFor ? (
        <Label htmlFor={htmlFor} className="text-sm font-medium">{label}</Label>
      ) : (
        <span className="text-sm font-medium">{label}</span>
      )}
      <div className="min-w-0">{children}</div>
    </div>
  )
}

export function SettingsPage({ snapshot, devMock, endpointControl, onBack }: {
  snapshot: ChatSnapshot
  devMock: DevMockInfo | null
  endpointControl: ReactNode
  onBack: () => void
}) {
  const back = useRef<HTMLButtonElement>(null)
  const [category, setCategory] = useState<SettingsCategory>('general')
  const developerAvailable = snapshot.signedIn && devMock !== null

  useEffect(() => {
    back.current?.focus()
  }, [])

  useEffect(() => {
    if (!developerAvailable) setCategory('general')
  }, [developerAvailable])

  const activeCategory: SettingsCategory = developerAvailable ? category : 'general'

  const general = (
    <div className="divide-y rounded-lg border" data-testid="settings-general">
      <SettingsRow label={settingsCopy.appearance}>
        <ThemeToggle showLabels />
      </SettingsRow>
      <SettingsRow
        label={settingsCopy.endpoint}
        htmlFor={snapshot.signedIn ? undefined : 'server-endpoint'}
      >
        {snapshot.signedIn ? (
          <div className="flex min-w-0 flex-col gap-1">
            <p className="break-all text-sm" data-testid="session-endpoint">
              {snapshot.session?.endpoint ?? snapshot.endpoint}
            </p>
            <p className="text-xs text-muted-foreground">{settingsCopy.signedInEndpoint}</p>
          </div>
        ) : (
          endpointControl
        )}
      </SettingsRow>
      {snapshot.signedIn && (
        <SettingsRow label={settingsCopy.account}>
          <div className="flex min-w-0 flex-col gap-2">
            <div className="flex min-w-0 flex-wrap items-center gap-2">
              <p className="min-w-0 flex-1 truncate text-sm">{snapshot.session?.user.user_id}</p>
              <Button variant="outline" data-testid="logout-button" onClick={() => void chatService.logout()}>
                <LogOut className="size-4" aria-hidden="true" />{chatCopy.signOut}
              </Button>
            </div>
            {snapshot.error && <p role="alert" className="text-sm text-destructive">{snapshot.error}</p>}
          </div>
        </SettingsRow>
      )}
    </div>
  )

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
          {developerAvailable && devMock ? (
            <>
              <SidebarTabs
                label={settingsCopy.categoriesLabel}
                value={activeCategory}
                testId="settings-categories"
                options={[
                  { id: 'general', label: settingsCopy.general, controls: generalPanelId },
                  {
                    id: 'development',
                    label: settingsCopy.development,
                    controls: developmentPanelId,
                  },
                ]}
                onChange={(id) => setCategory(id as SettingsCategory)}
              />
              <div
                role="tabpanel"
                id={generalPanelId}
                aria-labelledby="settings-categories-tab-general"
                hidden={activeCategory !== 'general'}
              >
                {general}
              </div>
              <div
                role="tabpanel"
                id={developmentPanelId}
                aria-labelledby="settings-categories-tab-development"
                hidden={activeCategory !== 'development'}
              >
                <div className="flex flex-col gap-3">
                  <div className="flex items-center gap-2">
                    <h2 className="text-base font-semibold">{settingsCopy.development}</h2>
                    <Badge variant="destructive" data-testid="dev-mock-indicator">
                      {devMockCopy.indicator}
                    </Badge>
                  </div>
                  <DevMockControls info={devMock} snapshot={snapshot} />
                </div>
              </div>
            </>
          ) : (
            general
          )}
        </div>
      </div>
    </section>
  )
}
