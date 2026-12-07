import { useState, type FormEvent } from 'react'

import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { loginCopy } from '@/copy'
import { chatService } from '@/hooks/useChatService'
import { RTX_DEFAULT_HOST, RTX_DEFAULT_PORT } from '@/rtxDefaults'
import { browserSessionStore } from '@/sessionStorage'
import type { ChatSnapshot } from '@/services/chatService'
import { validateSignInDraft, type SignInDraft, type SignInFieldErrors } from '@/services/signIn'

export function LoginPanel({ snapshot }: { snapshot: ChatSnapshot }) {
  const busy = snapshot.state === 'connecting'
  const hostMissing = RTX_DEFAULT_HOST === ''
  const [draft, setDraft] = useState<SignInDraft>(() => ({
    rtxAccount: browserSessionStore.loadRtxAccount() ?? '',
    password: '',
  }))
  const [fieldErrors, setFieldErrors] = useState<SignInFieldErrors>({})

  function patch(field: keyof SignInDraft, value: string): void {
    setDraft((current) => ({ ...current, [field]: value }))
  }

  function submitRtx(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault()
    if (busy || hostMissing) return
    const errors = validateSignInDraft(draft)
    setFieldErrors(errors)
    if (Object.keys(errors).length > 0) return
    // The password is carried only by this request; the draft drops its copy
    // before the round trip starts and the service snapshot never sees it.
    const account = draft.rtxAccount.trim()
    const credentials = {
      serverHost: RTX_DEFAULT_HOST,
      serverPort: RTX_DEFAULT_PORT,
      password: draft.password,
    }
    setDraft((current) => ({ ...current, password: '' }))
    void chatService.loginWithRtx(account, credentials)
  }

  return (
    <div
      className="flex flex-1 justify-center overflow-y-auto p-4"
      data-testid="login-panel-frame"
    >
      <Card className="my-auto w-full max-w-md" data-testid="login-panel">
        <CardContent className="flex flex-col gap-4 pt-6">
          <form className="flex flex-col gap-4" onSubmit={submitRtx} data-testid="rtx-signin-form">
            <div className="flex flex-col gap-1">
              <span className="text-sm font-medium">{loginCopy.title}</span>
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="signin-account">{loginCopy.accountLabel}</Label>
              <Input
                id="signin-account"
                data-testid="signin-account"
                value={draft.rtxAccount}
                placeholder={loginCopy.accountPlaceholder}
                autoComplete="username"
                aria-invalid={fieldErrors.rtxAccount ? true : undefined}
                onChange={(event) => patch('rtxAccount', event.target.value)}
              />
              {fieldErrors.rtxAccount && (
                <p className="text-xs text-destructive" data-testid="signin-account-error">
                  {fieldErrors.rtxAccount}
                </p>
              )}
            </div>

            <div className="flex flex-col gap-1.5">
              <Label htmlFor="signin-password">{loginCopy.passwordLabel}</Label>
              <Input
                id="signin-password"
                data-testid="signin-password"
                type="password"
                value={draft.password}
                autoComplete="current-password"
                aria-invalid={fieldErrors.password ? true : undefined}
                onChange={(event) => patch('password', event.target.value)}
              />
              {fieldErrors.password && (
                <p className="text-xs text-destructive" data-testid="signin-password-error">
                  {fieldErrors.password}
                </p>
              )}
            </div>

            <Button data-testid="rtx-signin-button" type="submit" disabled={busy || hostMissing}>
              {busy ? loginCopy.signingIn : loginCopy.submit}
            </Button>
          </form>

          {hostMissing && (
            <Alert variant="destructive" data-testid="login-config-error">
              <AlertTitle>{loginCopy.configErrorTitle}</AlertTitle>
              <AlertDescription>{loginCopy.configError}</AlertDescription>
            </Alert>
          )}

          {snapshot.error && (
            <Alert variant="destructive" data-testid="login-error">
              <AlertTitle>{loginCopy.errorTitle}</AlertTitle>
              <AlertDescription>{snapshot.error}</AlertDescription>
            </Alert>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
