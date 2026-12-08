/**
 * Local validation and honest error wording for the RTX sign-in form.
 *
 * Everything here is pure. The password lives only in the form draft and in
 * the request body; no helper stores it, logs it or builds a URL from it. The
 * RTX server is configured and validated by the Server process at startup, so
 * there is nothing to validate for it here.
 */

import { errorCopy } from '../copy'
import { ApiError } from './nativeAdapter'

/** The raw sign-in draft, as the user typed it. */
export interface SignInDraft {
  rtxAccount: string
  password: string
}

/** Per-field messages, keyed like the draft. Empty means the field is valid. */
export type SignInFieldErrors = Partial<Record<keyof SignInDraft, string>>

/** The longest password the legacy credential window accepts. */
export const MAX_PASSWORD_CHARS = 16

/**
 * Validates a sign-in draft the same way the server will.
 *
 * The password rule mirrors the backend's documented limit — ASCII only, at
 * most 16 characters — and is additionally required, because there is no
 * session to establish without one. The user learns it here instead of after a
 * round trip.
 */
export function validateSignInDraft(draft: SignInDraft): SignInFieldErrors {
  const errors: SignInFieldErrors = {}

  if (!draft.rtxAccount.trim()) {
    errors.rtxAccount = errorCopy.accountRequired
  }

  if (!draft.password) {
    errors.password = errorCopy.passwordRequired
  } else if (!/^[\x20-\x7e]*$/.test(draft.password)) {
    errors.password = errorCopy.passwordAscii
  } else if (draft.password.length > MAX_PASSWORD_CHARS) {
    errors.password = errorCopy.passwordTooLong(MAX_PASSWORD_CHARS)
  }

  return errors
}

/**
 * One sentence for a failed RTX sign-in.
 *
 * Each failure is distinct and honest: a rejected password, an unreachable
 * server, a contest with another web account and invalid input are never
 * collapsed into one message. No message echoes a password.
 */
export function signInErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    switch (error.status) {
      case 400:
        return errorCopy.signInInvalid
      case 401:
        return errorCopy.signInRejected
      case 409:
        return errorCopy.signInConflict
      case 503:
        return errorCopy.signInUnreachable
      default:
        return errorCopy.serverRequestFailed(error.code, error.status)
    }
  }
  return errorCopy.serverRequestFailedPlain
}
