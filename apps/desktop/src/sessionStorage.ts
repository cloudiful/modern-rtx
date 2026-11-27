/**
 * The only thing this client persists: a session token, the identity the
 * server returned for it, and the last RTX account name.
 *
 * # Why `localStorage` is accepted
 *
 * `localStorage` is readable by any script running on this origin, so an XSS
 * bug would expose the token. The deployment is a trusted deployment origin with
 * a single application bundle, and session continuity across reloads is a
 * product requirement, so this trade-off is accepted deliberately rather than
 * mistaken for a secure store. A future reviewer should not treat this as one.
 *
 * A password, a credential digest or anything derived from a password is never
 * written here. The token is the only secret.
 */

import type { User } from './services/types'

/** Namespaced session key. */
export const SESSION_STORAGE_KEY = 'modern-rtx.session.v1'

/** Namespaced key for the remembered RTX account name (never a secret). */
export const RTX_ACCOUNT_STORAGE_KEY = 'modern-rtx.rtx-account.v1'

/** The persisted part of a session. */
export interface StoredSession {
  endpoint: string
  token: string
  user: User
  expiresAt: string
  sessionConnected?: boolean
}

/** Storage boundary, injectable so tests do not depend on a real browser. */
export interface SessionStore {
  loadSession(): StoredSession | null
  saveSession(session: StoredSession): void
  clearSession(): void
  loadRtxAccount(): string | null
  saveRtxAccount(account: string): void
}

function storage(): Storage | null {
  try {
    return globalThis.localStorage ?? null
  } catch {
    return null
  }
}

function isStoredSession(value: unknown): value is StoredSession {
  if (typeof value !== 'object' || value === null) return false
  const candidate = value as Partial<StoredSession>
  return (
    typeof candidate.endpoint === 'string' &&
    typeof candidate.token === 'string' &&
    candidate.token.length > 0 &&
    typeof candidate.expiresAt === 'string' &&
    typeof candidate.user === 'object' &&
    candidate.user !== null &&
    typeof candidate.user.user_id === 'string'
  )
}

/** The browser-backed store used by the running app. */
export const browserSessionStore: SessionStore = {
  loadSession(): StoredSession | null {
    const raw = storage()?.getItem(SESSION_STORAGE_KEY)
    if (!raw) return null
    try {
      const parsed: unknown = JSON.parse(raw)
      if (!isStoredSession(parsed)) {
        storage()?.removeItem(SESSION_STORAGE_KEY)
        return null
      }
      return parsed
    } catch {
      storage()?.removeItem(SESSION_STORAGE_KEY)
      return null
    }
  },

  saveSession(session: StoredSession): void {
    try {
      storage()?.setItem(SESSION_STORAGE_KEY, JSON.stringify(session))
    } catch {
      // A full or unavailable store must not break sign-in.
    }
  },

  clearSession(): void {
    try {
      storage()?.removeItem(SESSION_STORAGE_KEY)
    } catch {
      // Same as above: clearing is best effort.
    }
  },

  loadRtxAccount(): string | null {
    const value = storage()?.getItem(RTX_ACCOUNT_STORAGE_KEY)
    return value && value.length > 0 ? value : null
  },

  saveRtxAccount(account: string): void {
    const trimmed = account.trim()
    if (!trimmed) return
    try {
      storage()?.setItem(RTX_ACCOUNT_STORAGE_KEY, trimmed)
    } catch {
      // The account name is a convenience, not a requirement.
    }
  },
}
