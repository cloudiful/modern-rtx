import type { ChatAdapter, DirectoryResponse, DirectoryStatus } from '../types'
import type { ChatSnapshot } from './snapshot'
import { DirectoryScan } from './directoryScan'

export class DirectoryRequests {
  readonly scan = new DirectoryScan()
  /** Identifies the newest directory listing; a page of an older one is stale. */
  private directoryCohort = 0
  /** Identifies the newest intent to publish the shared directory status. */
  private directoryStatusIntent = 0

  constructor(private readonly service: {
    snapshot: () => ChatSnapshot
    generation: () => number
    update: (patch: Partial<ChatSnapshot>) => void
    isUnauthorized: (cause: unknown) => boolean
    expire: () => Promise<void>
  }) {}

  supersede(): void {
    this.directoryCohort += 1
  }

  async loadDirectory(
    adapter: ChatAdapter,
    query: string,
    offset: number,
    limit: number,
    signal?: AbortSignal,
  ): Promise<DirectoryResponse | null> {
    const session = this.service.snapshot().session
    const getDirectory = adapter.getDirectory?.bind(adapter)
    if (!session || !getDirectory) return null
    const gen = this.service.generation()
    const sessionGeneration = session.generation
    const trimmed = query.trim()
    // A first page starts a listing; later pages join the newest one, so a page
    // of an older listing can never extend or prune the current roster.
    if (offset === 0) this.directoryCohort += 1
    const cohort = this.directoryCohort
    // Every page and refresh is a *new* intent to publish the status, so an
    // older one that resolves later cannot replace the newer status they agreed
    // on.
    const statusIntent = ++this.directoryStatusIntent
    try {
      const page = await getDirectory(
        session,
        { offset, limit, ...(trimmed ? { q: trimmed } : {}) },
        signal,
      )
      if (cohort !== this.directoryCohort) return null
      if (!this.directoryRequestCurrent(gen, sessionGeneration, session.token, signal)) return null
      const labels = { ...(this.service.snapshot().directoryLabels ?? {}) }
      for (const entry of page.entries) labels[entry.account] = entry.display_name
      const statusCurrent = this.directoryStatusCurrent(statusIntent)
      this.service.update({
        directoryLabels: this.scan.apply(sessionGeneration, trimmed, offset, page, labels),
        ...(statusCurrent ? { directoryStatus: page.status } : {}),
      })
      return page
    } catch (cause) {
      if (this.directoryRequestCurrent(gen, sessionGeneration, session.token, signal)) {
        if (this.service.isUnauthorized(cause)) void this.service.expire()
      }
      return null
    }
  }

  /**
   * Whether a status write still describes the newest status intent.
   *
   * Labels belong to a listing and keep their own cohort; the status is shared
   * by every page and refresh, so the newest started intent owns it.
   */
  private directoryStatusCurrent(intent: number): boolean {
    return intent === this.directoryStatusIntent
  }

  /**
   * Whether a directory response or failure still belongs to the session that
   * started it.
   *
   * Both halves are checked: the service generation catches a sign-out or a
   * sign-in, and the session generation and token catch a replacement that kept
   * the generation, so a stale answer never ends the new account's session.
   */
  private directoryRequestCurrent(
    gen: number,
    sessionGeneration: number,
    token: string,
    signal?: AbortSignal,
  ): boolean {
    return (
      gen === this.service.generation() &&
      this.service.snapshot().session?.generation === sessionGeneration &&
      this.service.snapshot().session?.token === token &&
      !signal?.aborted
    )
  }

  async requestDirectoryRefresh(adapter: ChatAdapter, signal?: AbortSignal): Promise<DirectoryStatus | null> {
    const session = this.service.snapshot().session
    const refreshDirectory = adapter.refreshDirectory?.bind(adapter)
    if (!session || !refreshDirectory) return null
    const gen = this.service.generation()
    const sessionGeneration = session.generation
    const cohort = this.directoryCohort
    const statusIntent = ++this.directoryStatusIntent
    try {
      const response = await refreshDirectory(session, signal)
      if (cohort !== this.directoryCohort) return null
      if (!this.directoryRequestCurrent(gen, sessionGeneration, session.token, signal)) return null
      if (!this.directoryStatusCurrent(statusIntent)) return null
      this.service.update({ directoryStatus: response.status })
      return response.status
    } catch (cause) {
      if (this.directoryRequestCurrent(gen, sessionGeneration, session.token, signal)) {
        if (this.service.isUnauthorized(cause)) void this.service.expire()
      }
      return null
    }
  }

}
