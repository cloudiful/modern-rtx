import { useState, type FormEvent } from 'react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Label } from '@/components/ui/label'
import { devMockCopy, loginCopy } from '@/copy'
import { chatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'
import type { DevMockInfo } from '@/services/devMock'

/**
 * Sign-in surface shown only when the server identified itself as the dev mock.
 *
 * It offers the fixed synthetic accounts and the documented sentinel password;
 * a real account or password is never accepted by the mock server.
 */
export function DevMockPanel({
  info,
  snapshot,
}: {
  info: DevMockInfo
  snapshot: ChatSnapshot
}) {
  const busy = snapshot.state === 'connecting'
  const [account, setAccount] = useState(info.accounts[0]?.user_id ?? '')

  function submit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault()
    if (busy || !account) return
    // The sentinel is a documented constant, not a secret. The host and port
    // are ignored by the mock server and no real connection is attempted.
    void chatService.loginWithRtx(account, {
      serverHost: '127.0.0.1',
      serverPort: 0,
      password: info.sentinel_password,
    })
  }

  return (
    <div
      className="flex flex-1 justify-center overflow-y-auto p-4"
      data-testid="dev-mock-panel-frame"
    >
      <Card className="my-auto w-full max-w-md" data-testid="dev-mock-panel">
        <CardContent className="flex flex-col gap-4 pt-6">
          <div className="flex flex-col gap-2">
            <Badge variant="destructive" data-testid="dev-mock-indicator">
              {devMockCopy.indicator}
            </Badge>
            <p className="text-sm text-muted-foreground" data-testid="dev-mock-banner">
              {devMockCopy.banner}
            </p>
            <p className="text-xs text-muted-foreground" data-testid="dev-mock-scope">
              {devMockCopy.scope}
            </p>
          </div>

          <form className="flex flex-col gap-4" onSubmit={submit} data-testid="dev-mock-form">
            <div className="flex flex-col gap-1.5">
              <Label htmlFor="dev-account">{devMockCopy.accountLabel}</Label>
              <select
                id="dev-account"
                data-testid="dev-account-picker"
                className="h-9 rounded-md border bg-transparent px-2 text-sm"
                value={account}
                onChange={(event) => setAccount(event.target.value)}
              >
                {info.accounts.map((entry) => (
                  <option key={entry.user_id} value={entry.user_id}>
                    {entry.display_name} ({entry.user_id})
                  </option>
                ))}
              </select>
            </div>

            <Button data-testid="dev-signin-button" type="submit" disabled={busy || !account}>
              {busy ? devMockCopy.signingIn : devMockCopy.signIn}
            </Button>
          </form>

          {snapshot.error && (
            <Alert variant="destructive" data-testid="dev-login-error">
              <AlertTitle>{loginCopy.errorTitle}</AlertTitle>
              <AlertDescription>{snapshot.error}</AlertDescription>
            </Alert>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
