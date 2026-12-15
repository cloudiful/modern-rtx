import { useEffect, useRef, useState } from 'react'
import { Loader2 } from 'lucide-react'

import { Input } from '@cloudiful/ui/controls'
import { EmptyState, ErrorState, LoadingState } from '@cloudiful/ui/feedback'
import { Button } from '@/components/ui/button'
import { chatCopy } from '@/copy'
import { chatService } from '@/hooks/useChatService'
import { DirectoryQueryCoordinator } from '@/services/directoryQuery'
import type { DirectoryEntry, DirectoryStatus } from '@/services/types'

/** Rows per request; the server refuses anything above 100. */
const PAGE_SIZE = 50
/** Search debounce, so a keystroke never issues a request per character. */
const SEARCH_DEBOUNCE_MS = 300

/** The listing a load wants to resolve. */
interface LoadTarget {
  query: string
  offset: number
  replace: boolean
}

/** The readable phrase and hint for a directory that is not synced yet. */
function statusText(status: DirectoryStatus | null): { phrase: string; hint: string } {
  switch (status?.state) {
    case 'syncing':
      return { phrase: chatCopy.directoryStatusSyncing, hint: '' }
    case 'failed':
      return { phrase: chatCopy.directoryStatusFailed, hint: chatCopy.directoryHintFailed }
    default:
      return { phrase: '', hint: '' }
  }
}

/**
 * Settle with the promise, or with `null` as soon as the signal aborts.
 *
 * The transport is asked to abort too, but a stale adapter that ignores the
 * signal must not keep a spinner or a controller alive: the local view releases
 * its ownership the moment it gives up, and the late answer is discarded.
 */
function untilAborted<T>(promise: Promise<T>, signal: AbortSignal): Promise<T | null> {
  if (signal.aborted) return Promise.resolve(null)
  return new Promise<T | null>((resolve, reject) => {
    function cleanup(): void {
      signal.removeEventListener('abort', onAbort)
    }
    function onAbort(): void {
      cleanup()
      resolve(null)
    }
    signal.addEventListener('abort', onAbort, { once: true })
    promise.then(
      (value) => {
        cleanup()
        resolve(value)
      },
      (error) => {
        cleanup()
        reject(error)
      },
    )
  })
}

/**
 * The read-only RTX 组织通讯录.
 *
 * The list is flat by construction: an account and its display name only. A
 * department id exists in the source document as membership evidence, but the
 * document carries no department name or parent, so this view never invents a
 * tree. Opening a row composes a chat with the account, exactly like typing a
 * known account name: a directory entry is an RTX account, not an unknown
 * recipient. The rows carry no menu, because nothing here is the user's to edit.
 *
 * The view fills its parent: the header, the search and the status stay fixed
 * and only the roster scrolls. `active` keeps an inactive view from querying at
 * all, so a hidden tab neither fetches nor fights the visible one for the
 * stored status.
 *
 * A resolved listing survives an ordinary hide and reveal: the retained rows,
 * the paged offset and the scroll position are only replaced when the query or
 * the revision actually changed, or when an interrupted load still owes its
 * answer.
 */
export function DirectoryPanel({
  revision,
  selected,
  active = true,
}: {
  revision: number
  selected: string | null
  active?: boolean
}) {
  const [query, setQuery] = useState('')
  const [entries, setEntries] = useState<DirectoryEntry[]>([])
  const [status, setStatus] = useState<DirectoryStatus | null>(null)
  const [loading, setLoading] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [error, setError] = useState('')
  const [hasMore, setHasMore] = useState(false)
  const coordinator = useRef(new DirectoryQueryCoordinator())
  // The query the input currently holds. A refresh that resolves after the user
  // typed reads this, so it never reloads the query it started with over the
  // newer one.
  const queryRef = useRef(query)
  // The in-flight refresh, so a newer listing can make its answer stale.
  const refreshController = useRef<AbortController | null>(null)
  // Identifies the newest refresh, so an older answer never clears its spinner.
  const refreshOwner = useRef(0)
  // The load that owns the local list state. A cancelled or superseded load
  // must not touch the answers a newer one owns.
  const loadAttempt = useRef(0)
  const loadInFlight = useRef<number | null>(null)
  const loadTarget = useRef<LoadTarget | null>(null)
  // The query and revision the retained listing resolved for.
  const loadedQuery = useRef<string | null>(null)
  const loadedRevision = useRef<number | null>(null)
  // An interrupted listing that still owes its answer when the view returns.
  const retryPending = useRef<LoadTarget | null>(null)

  function abortInFlight(): void {
    if (loadInFlight.current !== null) {
      retryPending.current = loadTarget.current
      loadInFlight.current = null
      setLoading(false)
    }
    coordinator.current.cancel()
    const pendingRefresh = refreshController.current
    if (pendingRefresh) {
      if (retryPending.current === null) {
        retryPending.current = { query: queryRef.current.trim(), offset: 0, replace: true }
      }
      // The aborted refresh no longer owns the spinner; do not wait for an
      // adapter that may ignore the signal.
      refreshOwner.current += 1
      refreshController.current = null
      pendingRefresh.abort()
      setRefreshing(false)
    }
  }

  useEffect(() => {
    if (!active) return
    const normalized = query.trim()
    const queryChanged = loadedQuery.current !== normalized
    const revisionChanged = loadedRevision.current !== revision
    let pending: LoadTarget | null = null
    if (queryChanged || revisionChanged) {
      pending = { query: normalized, offset: 0, replace: true }
    } else if (retryPending.current?.query === normalized) {
      pending = retryPending.current
    }
    let timer: ReturnType<typeof setTimeout> | undefined
    if (pending) {
      const target = pending
      const delay = queryChanged ? SEARCH_DEBOUNCE_MS : 0
      timer = setTimeout(() => {
        void load(target.query, target.offset, target.replace)
      }, delay)
    }
    // The cleanup is registered even when this reveal dispatched nothing: a
    // refresh or a load-more started later must be aborted by the next hide,
    // not left running because this effect returned early.
    return () => {
      if (timer !== undefined) clearTimeout(timer)
      abortInFlight()
    }
    // `load` reads the coordinator through a ref, so the effect intentionally
    // depends only on the inputs that define a new search.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query, revision, active])

  useEffect(() => {
    const current = coordinator.current
    return () => {
      current.cancel()
      refreshController.current?.abort()
    }
  }, [])

  async function load(search: string, offset: number, replace: boolean): Promise<void> {
    const target = { query: search.trim(), offset, replace }
    const request = coordinator.current.start()
    const attempt = ++loadAttempt.current
    loadInFlight.current = attempt
    loadTarget.current = target
    retryPending.current = null
    setLoading(true)
    setError('')
    const page = await chatService.loadDirectory(search, offset, PAGE_SIZE, request.signal)
    // A cancelled or newer load owns the list now; only its own answer may
    // change the retained listing or the retry marker.
    if (loadInFlight.current !== attempt) return
    loadInFlight.current = null
    setLoading(false)
    if (!page) {
      if (request.signal.aborted) {
        retryPending.current = target
        return
      }
      setError(chatCopy.directoryLoadError)
      loadedQuery.current = target.query
      loadedRevision.current = revision
      return
    }
    setStatus(page.status)
    setEntries((current) => {
      if (replace) return page.entries
      const seen = new Set(current.map((entry) => entry.account))
      return [...current, ...page.entries.filter((entry) => !seen.has(entry.account))]
    })
    setHasMore(page.entries.length === page.limit)
    loadedQuery.current = target.query
    loadedRevision.current = revision
  }

  async function refresh(): Promise<void> {
    const pinned = coordinator.current.current
    refreshController.current?.abort()
    const controller = new AbortController()
    refreshController.current = controller
    const owner = ++refreshOwner.current
    retryPending.current = null
    setRefreshing(true)
    let next: DirectoryStatus | null = null
    try {
      next = await untilAborted(
        chatService.requestDirectoryRefresh(controller.signal),
        controller.signal,
      )
    } catch {
      next = null
    } finally {
      if (owner === refreshOwner.current) {
        if (refreshController.current === controller) refreshController.current = null
        setRefreshing(false)
      }
    }
    // A newer refresh owns the control now; this answer must not touch it.
    if (owner !== refreshOwner.current) return
    if (controller.signal.aborted) {
      retryPending.current = { query: queryRef.current.trim(), offset: 0, replace: true }
      return
    }
    if (next === null) return
    // A search or page that started while the refresh was in flight owns the
    // list and its newer status; this answer must not overwrite either.
    if (!coordinator.current.isCurrent(pinned)) return
    setStatus(next)
    await load(queryRef.current, 0, true)
  }

  const count = status?.member_count ?? entries.length
  const refreshPending = refreshing || status?.state === 'syncing'
  // A synced directory needs no caption: the rows and the count already say it
  // is there. Only a sync in flight or a failure has something to report, and a
  // failed read has its own sentence.
  const showStatus =
    error !== '' || status?.state === 'syncing' || status?.state === 'failed'
  const text = statusText(status)
  const trimmedQuery = query.trim()
  const listed = entries.length > 0

  return (
    <section className="flex min-h-0 flex-1 flex-col" data-testid="directory-panel">
      <div className="flex shrink-0 items-center justify-between gap-2 px-3 pt-2">
        <div className="flex min-w-0 items-center gap-1">
          <h3
            className="truncate whitespace-nowrap text-[0.7rem] font-medium tracking-wide text-muted-foreground"
            data-testid="directory-title"
          >
            {chatCopy.directoryTitle}
          </h3>
          <span
            className="shrink-0 tabular-nums text-[0.7rem] text-muted-foreground"
            data-testid="directory-count"
          >
            {chatCopy.directoryCount(count)}
          </span>
        </div>
        <Button
          type="button"
          size="xs"
          variant="ghost"
          className="shrink-0"
          data-testid="directory-refresh"
          disabled={refreshPending}
          aria-busy={refreshPending}
          title={refreshPending ? chatCopy.directoryRefreshPending : chatCopy.directoryRefresh}
          onClick={() => void refresh()}
        >
          {refreshPending && (
            <Loader2 aria-hidden="true" className="size-3.5 animate-spin" data-testid="directory-refresh-spinner" />
          )}
          {chatCopy.directoryRefresh}
        </Button>
      </div>

      <div className="shrink-0 px-3 pt-1.5">
        <Input
          id="directory-search"
          data-testid="directory-search"
          className="h-8 bg-background"
          placeholder={chatCopy.directorySearchPlaceholder}
          aria-label={chatCopy.directorySearchLabel}
          autoComplete="off"
          value={query}
          onChange={(event) => {
            queryRef.current = event.target.value
            setQuery(event.target.value)
          }}
        />
      </div>

      {showStatus && (
        <div className="shrink-0 px-3" data-testid="directory-status">
          {error || status?.state === 'failed' ? (
            <ErrorState density="compact">
              {error || text.phrase}
              {!error && text.hint && <span> · {text.hint}</span>}
            </ErrorState>
          ) : (
            <LoadingState density="compact">
              {text.phrase}
              {text.hint && <span> · {text.hint}</span>}
            </LoadingState>
          )}
        </div>
      )}

      <div
        className="min-h-0 flex-1 overflow-y-auto px-2 pb-2"
        data-testid="directory-scroll"
      >
        <ul className="flex flex-col gap-0.5" data-testid="directory-list">
          {entries.map((entry) => (
            <li key={entry.account}>
              <button
                type="button"
                className={`flex w-full items-baseline gap-2 rounded-md px-2 py-1 text-left ${
                  selected === entry.account ? 'bg-accent' : 'hover:bg-accent'
                }`}
                data-testid={`directory-entry-${entry.account}`}
                aria-current={selected === entry.account ? 'true' : undefined}
                title={chatCopy.directoryReadOnly}
                onClick={() => void chatService.composePeer(entry.account)}
              >
                <span
                  className="min-w-0 truncate text-sm"
                  title={entry.display_name || entry.account}
                >
                  {entry.display_name || entry.account}
                </span>
                <span
                  className="min-w-0 max-w-[50%] shrink-0 truncate text-[0.7rem] text-muted-foreground"
                  title={entry.account}
                >
                  {entry.account}
                </span>
              </button>
            </li>
          ))}
        </ul>

        {!listed && !loading && !error && trimmedQuery !== '' && (
          <div className="px-1" data-testid="directory-no-results">
            <EmptyState density="compact">{chatCopy.directoryNoResults}</EmptyState>
          </div>
        )}
        {!listed &&
          !loading &&
          !error &&
          trimmedQuery === '' &&
          status?.state !== 'failed' && (
            <div className="px-1" data-testid="directory-empty">
              <EmptyState density="compact">{chatCopy.directoryEmpty}</EmptyState>
            </div>
          )}

        {hasMore && (
          <Button
            type="button"
            size="sm"
            variant="ghost"
            className="mt-1 justify-start"
            data-testid="directory-load-more"
            disabled={loading}
            onClick={() => void load(queryRef.current, entries.length, false)}
          >
            {chatCopy.directoryLoadMore}
          </Button>
        )}
      </div>
    </section>
  )
}
