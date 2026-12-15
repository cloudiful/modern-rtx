import { useState, type FormEvent } from 'react'

import { Alert } from '@cloudiful/ui/feedback'
import { FormField } from '@cloudiful/ui/form'
import { Input } from '@cloudiful/ui/controls'
import { Button } from '@/components/ui/button'
import { Card, CardContent } from '@/components/ui/card'
import { loginCopy } from '@/copy'
import { chatService } from '@/hooks/useChatService'
import { browserSessionStore } from '@/sessionStorage'
import type { ChatSnapshot } from '@/services/chatService'
import { validateSignInDraft, type SignInDraft, type SignInFieldErrors } from '@/services/signIn'

export function LoginPanel({ snapshot }: { snapshot: ChatSnapshot }) {
  const busy = snapshot.state === 'connecting'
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
    if (busy) return
    const errors = validateSignInDraft(draft)
    setFieldErrors(errors)
    if (Object.keys(errors).length > 0) return
    // The password is carried only by this request; the draft drops its copy
    // before the round trip starts and the service snapshot never sees it.
    const account = draft.rtxAccount.trim()
    const credentials = {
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
            <FormField label={loginCopy.accountLabel} htmlFor="signin-account" errorId="account-error"
              error={fieldErrors.rtxAccount && <span data-testid="signin-account-error">{fieldErrors.rtxAccount}</span>}>

              <Input
                id="signin-account"
                data-testid="signin-account"
                value={draft.rtxAccount}
                placeholder={loginCopy.accountPlaceholder}
                autoComplete="username"
                aria-describedby={fieldErrors.rtxAccount ? 'account-error' : undefined}
                aria-invalid={fieldErrors.rtxAccount ? true : undefined}
                onChange={(event) => patch('rtxAccount', event.target.value)}
              />
            </FormField>

            <FormField label={loginCopy.passwordLabel} htmlFor="signin-password" errorId="password-error"
              error={fieldErrors.password && <span data-testid="signin-password-error">{fieldErrors.password}</span>}>
              <Input
                id="signin-password"
                data-testid="signin-password"
                type="password"
                value={draft.password}
                autoComplete="current-password"
                aria-describedby={fieldErrors.password ? 'password-error' : undefined}
                aria-invalid={fieldErrors.password ? true : undefined}
                onChange={(event) => patch('password', event.target.value)}
              />
            </FormField>

            <Button data-testid="rtx-signin-button" type="submit" disabled={busy}>
              {busy ? loginCopy.signingIn : loginCopy.submit}
            </Button>
          </form>

          {snapshot.error && (
            <div data-testid="login-error">
              <Alert tone="danger" title={loginCopy.errorTitle}>{snapshot.error}</Alert>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
