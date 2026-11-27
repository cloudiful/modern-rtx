import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { CircleAlert, Download, FileText, LoaderCircle, X } from 'lucide-react'

import { Button } from '@/components/ui/button'
import { chatCopy, messageListCopy } from '@/copy'
import { chatService } from '@/hooks/useChatService'
import type { ChatSnapshot } from '@/services/chatService'
import { displayBody } from '@/services/attachmentBody'
import { isNearBottom, scrollIntent, type ScrollWindow } from '@/services/messageScroll'
import { outcomeHint, outcomeLabel } from '@/services/outcomes'
import { dayKey, formatDayLabel, formatTimeOfDay } from '@/services/relativeTime'
import type { GatewayOutcome, Message, Route } from '@/services/types'

/**
 * Whether a stored outcome needs a visible label.
 *
 * The happy path says nothing: a normal chat does not label every bubble with
 * how it was routed. Only a failed or refused send earns a line, and that line
 * is short red text under the bubble, not a badge.
 */
function isUnhappy(route: Route, outcome: GatewayOutcome): boolean {
  if (route === 'native') return false
  return outcome !== 'accepted' && outcome !== 'received' && outcome !== 'simulated'
}

/** The elements inside a container that can hold the keyboard focus. */
const FOCUSABLE_SELECTOR =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'

/** The focusable elements inside a container, in document order. */
function focusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR))
}

/**
 * The inline image of one message.
 *
 * The bytes live behind an authenticated route, so they are fetched with the
 * session token and shown from a blob URL. Nothing is rendered for a message
 * with no image, and a failed load degrades to the metadata-less bubble.
 *
 * `onLayoutChange` fires whenever the bubble's height can change (the image
 * replaces the loading line, finishes decoding, or fails): the list decides
 * whether that growth may move the scroll position.
 */
function MessageImage({
  message,
  onLayoutChange,
}: {
  message: Message
  onLayoutChange: () => void
}) {
  const [url, setUrl] = useState<string | null>(null)
  const [previewOpen, setPreviewOpen] = useState(false)
  const triggerRef = useRef<HTMLButtonElement | null>(null)
  const image = message.image
  useEffect(() => {
    let active = true
    if (!image) return
    void chatService.loadMessageImage(message.message_id).then((loaded) => {
      if (active) setUrl(loaded)
    })
    return () => {
      active = false
    }
  }, [image, message.message_id])
  useEffect(() => {
    if (url) onLayoutChange()
  }, [url, onLayoutChange])
  if (!image) return null
  if (!url) {
    return (
      <span className="text-xs opacity-70" data-testid="message-image-pending">
        {messageListCopy.imageLoading}
      </span>
    )
  }
  return (
    <>
      <button
        ref={triggerRef}
        type="button"
        className="block max-w-full cursor-zoom-in rounded-lg focus-visible:outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
        data-testid="message-image-open"
        aria-label={messageListCopy.imageOpen}
        onClick={() => setPreviewOpen(true)}
      >
        <img
          data-testid="message-image"
          src={url}
          alt={messageListCopy.imageAlt}
          className="max-h-64 max-w-full rounded-lg border border-border object-contain"
          onLoad={onLayoutChange}
          onError={onLayoutChange}
        />
      </button>
      {previewOpen && (
        <ImageLightbox
          url={url}
          onClose={() => setPreviewOpen(false)}
          restoreFocus={() => triggerRef.current?.focus()}
        />
      )}
    </>
  )
}

/**
 * The full-size view of one image.
 *
 * The picture is shown from the same authenticated blob URL as the inline
 * thumbnail, so opening it costs no extra request. The dialog behaves like a
 * modal one: the page behind it is inert, Tab stays inside the dialog, Escape
 * closes it, and the focus returns to the thumbnail when it closes.
 */
function ImageLightbox({
  url,
  onClose,
  restoreFocus,
}: {
  url: string
  onClose: () => void
  /** Called after the page behind the dialog becomes interactive again. */
  restoreFocus: () => void
}) {
  const closeRef = useRef<HTMLButtonElement | null>(null)
  const dialogRef = useRef<HTMLDivElement | null>(null)
  const portalRef = useRef<HTMLDivElement | null>(null)
  const onCloseRef = useRef(onClose)
  const restoreFocusRef = useRef(restoreFocus)

  useEffect(() => {
    onCloseRef.current = onClose
    restoreFocusRef.current = restoreFocus
  }, [onClose, restoreFocus])

  useEffect(() => {
    closeRef.current?.focus()
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        event.stopPropagation()
        onCloseRef.current()
        return
      }
      if (event.key !== 'Tab') return
      const dialog = dialogRef.current
      if (!dialog) return
      const items = focusableElements(dialog)
      if (items.length === 0) {
        event.preventDefault()
        return
      }
      const first = items[0]
      const last = items[items.length - 1]
      const active = document.activeElement
      if (!active || !dialog.contains(active)) {
        event.preventDefault()
        ;(event.shiftKey ? last : first).focus()
        return
      }
      if (event.shiftKey && active === first) {
        event.preventDefault()
        last.focus()
      } else if (!event.shiftKey && active === last) {
        event.preventDefault()
        first.focus()
      }
    }
    document.addEventListener('keydown', onKeyDown, true)
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    // The page behind the dialog must not react to clicks or to the keyboard,
    // so everything around the dialog is made inert while it is open.
    const portal = portalRef.current
    const marked = Array.from(document.body.children).filter(
      (child): child is HTMLElement =>
        child instanceof HTMLElement &&
        child !== portal &&
        !child.contains(portal) &&
        !child.hasAttribute('inert'),
    )
    for (const element of marked) element.setAttribute('inert', '')
    return () => {
      document.removeEventListener('keydown', onKeyDown, true)
      document.body.style.overflow = previousOverflow
      for (const element of marked) element.removeAttribute('inert')
      // The focus can only go back to the thumbnail once the background is
      // interactive again.
      restoreFocusRef.current()
    }
  }, [])

  return createPortal(
    <div ref={portalRef} className="fixed inset-0 z-50 flex items-center justify-center">
      <div
        className="absolute inset-0 bg-black/80"
        data-testid="message-image-backdrop"
        onClick={onClose}
      />
      <div
        ref={dialogRef}
        role="dialog"
        aria-modal="true"
        aria-label={messageListCopy.lightboxTitle}
        className="relative flex max-h-full max-w-full flex-col items-center gap-2 p-4"
        data-testid="message-image-lightbox"
      >
        <img
          src={url}
          alt={messageListCopy.imageAlt}
          className="max-h-[85vh] max-w-[90vw] rounded-lg object-contain"
          data-testid="message-image-lightbox-image"
        />
        <Button
          ref={closeRef}
          type="button"
          size="icon"
          variant="secondary"
          aria-label={messageListCopy.lightboxClose}
          data-testid="message-image-lightbox-close"
          onClick={onClose}
        >
          <X aria-hidden="true" className="size-4" />
        </Button>
      </div>
    </div>,
    document.body,
  )
}

/**
 * The compact file card shared by a stored message and a pending send.
 *
 * `tone` matches the bubble the card sits in — an own bubble is filled with
 * `primary`, a peer bubble with `card`, a pending bubble with `muted` — so the
 * same shell reads correctly in light and dark mode without a hard-coded
 * colour. The name owns its line and truncates, with the full value in `title`,
 * so a very long name never widens the bubble; `action` keeps its own slot
 * instead of being pushed off the row.
 */
function FileCard({
  tone,
  name,
  meta,
  action,
  testId,
}: {
  tone: 'own' | 'peer' | 'pending'
  name: string
  meta: ReactNode
  action?: ReactNode
  testId: string
}) {
  const palette =
    tone === 'own'
      ? 'border-primary-foreground/25 bg-primary-foreground/10'
      : tone === 'pending'
        ? 'border-border bg-background/60'
        : 'border-border bg-muted/60'
  return (
    <div
      className={`mt-1 flex min-w-0 items-center gap-2 rounded-lg border px-2.5 py-1.5 ${palette}`}
      data-testid={testId}
    >
      <FileText aria-hidden="true" className="size-5 shrink-0 opacity-80" />
      <div className="min-w-0 flex-1">
        <span
          className="block truncate text-sm font-medium"
          title={name}
          data-testid={`${testId}-name`}
        >
          {name}
        </span>
        <span className="flex min-w-0 items-center gap-1.5 text-xs">{meta}</span>
      </div>
      {action}
    </div>
  )
}

/**
 * One message's ordinary file, rendered as metadata plus an explicit download.
 *
 * Unlike an image there is nothing to preview: the bubble names the file and
 * its size, and the bytes are fetched only when the user asks for them. The
 * download is authenticated like every other attachment read; the blob is
 * saved through a short-lived object URL that is revoked right after the save
 * anchor is clicked.
 */
function MessageFile({ message, own }: { message: Message; own: boolean }) {
  const file = message.file
  const [downloading, setDownloading] = useState(false)
  const [failed, setFailed] = useState(false)
  // A download can outlive the bubble: the thread may switch accounts or the
  // message may scroll out of the rendered window while the bytes are in
  // flight. The effect both aborts the fetch and gates every post-await step,
  // so an unmounted bubble never clicks a save anchor or leaks its object URL.
  const mounted = useRef(true)
  const abort = useRef<AbortController | null>(null)
  useEffect(() => {
    mounted.current = true
    const controller = new AbortController()
    abort.current = controller
    return () => {
      mounted.current = false
      controller.abort()
    }
  }, [])
  if (!file) return null
  const file_name = file.file_name
  async function download(): Promise<void> {
    if (downloading) return
    setDownloading(true)
    setFailed(false)
    try {
      const blob = await chatService.loadMessageFile(
        message.message_id,
        abort.current?.signal,
      )
      if (!mounted.current) return
      if (!blob) {
        setFailed(true)
        return
      }
      const url = URL.createObjectURL(blob)
      if (!mounted.current) {
        URL.revokeObjectURL(url)
        return
      }
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = file_name
      anchor.click()
      URL.revokeObjectURL(url)
    } catch {
      if (mounted.current) setFailed(true)
    } finally {
      if (mounted.current) setDownloading(false)
    }
  }
  return (
    <FileCard
      tone={own ? 'own' : 'peer'}
      name={file_name}
      testId="message-file"
      meta={
        <>
          <span className="opacity-75" data-testid="message-file-size">
            {messageListCopy.fileSize(file.byte_len)}
          </span>
          {failed && (
            <span
              className="flex min-w-0 items-center gap-1 text-destructive"
              data-testid="message-file-failed"
            >
              <CircleAlert aria-hidden="true" className="size-3.5 shrink-0" />
              <span className="truncate">{messageListCopy.downloadFailed}</span>
            </span>
          )}
        </>
      }
      action={
        <Button
          type="button"
          size="icon-sm"
          variant="ghost"
          className={
            own
              ? 'shrink-0 border-primary-foreground/30 text-primary-foreground hover:bg-primary-foreground/20 hover:text-primary-foreground dark:hover:bg-primary-foreground/20'
              : 'shrink-0 border-border text-card-foreground hover:bg-muted hover:text-card-foreground dark:hover:bg-muted'
          }
          disabled={downloading}
          aria-busy={downloading}
          aria-label={
            downloading
              ? messageListCopy.downloadingFile(file_name)
              : messageListCopy.downloadFile(file_name)
          }
          title={
            downloading
              ? messageListCopy.downloadingFile(file_name)
              : messageListCopy.downloadFile(file_name)
          }
          data-testid="message-file-download"
          onClick={() => void download()}
        >
          {downloading ? (
            <LoaderCircle aria-hidden="true" className="size-4 animate-spin" />
          ) : (
            <Download aria-hidden="true" className="size-4" />
          )}
        </Button>
      }
    />
  )
}

export function MessageList({ snapshot }: { snapshot: ChatSnapshot }) {
  const myself = snapshot.session?.user.user_id ?? ''
  const empty = snapshot.messages.length === 0 && snapshot.pending.length === 0
  const listRef = useRef<HTMLDivElement | null>(null)
  const windowRef = useRef<ScrollWindow | null>(null)
  // Kept in a ref, not state: a scroll must not re-render the thread.
  const followingRef = useRef(true)

  const pinToBottom = useCallback(() => {
    const list = listRef.current
    if (!list) return
    list.scrollTop = list.scrollHeight
    followingRef.current = true
  }, [])

  const handleScroll = useCallback(() => {
    const list = listRef.current
    if (!list) return
    followingRef.current = isNearBottom(list)
  }, [])

  // An image finishing its load changes the bubble height without the list
  // re-rendering; a follower is pulled to the newest row, a reader is not.
  const reflowIfFollowing = useCallback(() => {
    if (followingRef.current) pinToBottom()
  }, [pinToBottom])

  // Pin only when this update is one of the cases the policy names; see
  // `messageScroll.ts` for why the newest row's author is not the signal.
  useLayoutEffect(() => {
    const list = listRef.current
    if (!list) return
    const next: ScrollWindow = {
      peer: snapshot.peer,
      messages: snapshot.messages,
      pending: snapshot.pending,
    }
    const intent = scrollIntent({
      previous: windowRef.current,
      next,
      self: myself,
      following: followingRef.current,
    })
    windowRef.current = next
    if (intent === 'bottom') {
      pinToBottom()
    } else {
      followingRef.current = isNearBottom(list)
    }
  })

  const rows: ReactNode[] = []
  let lastDay = ''

  for (const message of snapshot.messages) {
    const key = dayKey(message.created_at)
    if (key && key !== lastDay) {
      rows.push(
        <li
          key={`day-${key}`}
          className="flex justify-center py-1 text-xs text-muted-foreground"
          data-testid="day-separator"
        >
          {formatDayLabel(message.created_at)}
        </li>,
      )
      lastDay = key
    }

    const own = message.sender_id === myself
    const unhappy = isUnhappy(message.route, message.gateway_outcome)
    const body = displayBody(message)
    rows.push(
      <li
        key={message.message_id}
        data-testid="message"
        data-own={own ? 'true' : 'false'}
        className={`flex ${own ? 'justify-end' : 'justify-start'}`}
      >
        <div className="flex min-w-0 max-w-[min(70%,42rem)] flex-col gap-1">
          <div
            className={`rounded-2xl border px-3 py-2 text-sm ${
              own
                ? 'rounded-br-sm border-primary bg-primary text-primary-foreground'
                : 'rounded-bl-sm border-border bg-card text-card-foreground'
            }`}
            title={outcomeHint(message.route, message.gateway_outcome)}
          >
            {body !== '' && <p className="whitespace-pre-wrap break-words">{body}</p>}
            <MessageImage message={message} onLayoutChange={reflowIfFollowing} />
            <MessageFile message={message} own={own} />
          </div>
          <span
            className={`text-[0.7rem] text-muted-foreground ${own ? 'text-right' : 'text-left'}`}
            data-testid="message-time"
          >
            {formatTimeOfDay(message.created_at)}
          </span>
          {unhappy && (
            <span className="text-xs text-destructive" data-testid="message-route">
              {outcomeLabel(message.route, message.gateway_outcome)}
            </span>
          )}
        </div>
      </li>,
    )
  }

  for (const item of snapshot.pending) {
    const failed = item.status === 'failed'
    rows.push(
      <li key={item.clientMessageId} data-testid="pending-message" className="flex justify-end">
        <div className="flex min-w-0 max-w-[min(70%,42rem)] flex-col items-end gap-1">
          <div
            className={`rounded-2xl rounded-br-sm border px-3 py-2 text-sm ${
              failed
                ? 'border-destructive/40 bg-destructive/10 text-foreground'
                : 'border-border bg-muted text-foreground opacity-70'
            }`}
          >
            {item.image && (
              <span className="block text-xs opacity-70" data-testid="pending-image">
                {messageListCopy.pendingImage}
              </span>
            )}
            {item.file && (
              <FileCard
                tone="pending"
                name={item.file.file_name}
                testId="pending-file"
                meta={
                  <>
                    {item.fileBytes !== undefined && (
                      <span className="opacity-75" data-testid="pending-file-size">
                        {messageListCopy.fileSize(item.fileBytes)}
                      </span>
                    )}
                    <span className="opacity-75">{messageListCopy.pendingFile}</span>
                  </>
                }
              />
            )}
            {item.body !== '' && (
              <p className="whitespace-pre-wrap break-words">{item.body}</p>
            )}
          </div>
          <span className="flex items-center gap-2 text-xs text-muted-foreground">
            {failed ? (
              <>
                <span className="text-destructive" data-testid="message-route">
                  {messageListCopy.failed}: {item.error}
                </span>
                <Button
                  type="button"
                  size="xs"
                  variant="ghost"
                  data-testid={`retry-${item.clientMessageId}`}
                  onClick={() => void chatService.retry(item.clientMessageId)}
                >
                  {messageListCopy.retry}
                </Button>
              </>
            ) : (
              <span>{messageListCopy.pending}</span>
            )}
          </span>
        </div>
      </li>,
    )
  }

  return (
    <div
      className="min-h-0 flex-1 overflow-y-auto px-4 py-4"
      data-testid="message-list"
      aria-live="polite"
      ref={listRef}
      onScroll={handleScroll}
    >
      {empty && snapshot.peer !== null && (
        <p className="py-8 text-center text-sm text-muted-foreground" data-testid="message-list-empty">
          {chatCopy.noHistory}
        </p>
      )}
      <ol className="mx-auto flex w-full max-w-3xl flex-col gap-2">{rows}</ol>
    </div>
  )
}
