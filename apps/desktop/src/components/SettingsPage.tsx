import { ArrowLeft, LogOut } from 'lucide-react'
import { useEffect, useRef, useState, type ReactNode } from 'react'

import { DevMockControls } from '@/components/DevMockControls'
import { SidebarTabs } from '@/components/SidebarTabs'
import { ThemeToggle } from '@/components/ThemeToggle'
import { Badge } from '@cloudiful/ui/controls'
import { FormField, SettingsSection } from '@cloudiful/ui/form'
import { DialogFrame } from '@cloudiful/ui/overlay'
import { Alert } from '@cloudiful/ui/feedback'
import { Button } from '@/components/ui/button'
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
  if (htmlFor) {
    return (
      <div className="px-3 py-2.5">
        <FormField layout="row" label={label} htmlFor={htmlFor}>{children}</FormField>
      </div>
    )
  }
  return (
    <div className="grid gap-1.5 px-3 py-2.5 sm:grid-cols-[8rem_1fr] sm:items-center sm:gap-4">
      <span className="text-sm font-medium">{label}</span>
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
    <div className="rounded-lg border" data-testid="settings-general">
      <SettingsSection>
      <SettingsRow label={settingsCopy.appearance}>
        <ThemeToggle showLabels />
      </SettingsRow>
      <SettingsRow
        label={settingsCopy.endpoint}
        htmlFor={snapshot.signedIn ? undefined : 'server-endpoint'}
      >
        {snapshot.signedIn ? (
          <p className="break-all text-sm" data-testid="session-endpoint">
            {snapshot.session?.endpoint ?? snapshot.endpoint}
          </p>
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
            {snapshot.error && <Alert tone="danger" density="compact">{snapshot.error}</Alert>}
          </div>
        </SettingsRow>
      )}
      </SettingsSection>
    </div>
  )

  return (
    <section className="settings-page absolute inset-0 z-10 bg-background" aria-labelledby="settings-title" data-testid="settings-page"
      onKeyDown={(event) => {
        if (event.key === 'Escape' && !event.defaultPrevented && !event.nativeEvent.isComposing) onBack()
      }}>
      <Button ref={back} className="my-2 ml-4 mr-3" variant="ghost" onClick={onBack} aria-label={settingsCopy.back}>
        <ArrowLeft className="size-4" aria-hidden="true" />
        {settingsCopy.back}
      </Button>
      <DialogFrame className="settings-frame" titleId="settings-title" title={settingsCopy.title}>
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
                    <Badge tone="danger" data-testid="dev-mock-indicator">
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
      </DialogFrame>
    </section>
  )
}
