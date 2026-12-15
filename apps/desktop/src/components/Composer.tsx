import {
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type ClipboardEvent,
  type FormEvent,
  type KeyboardEvent,
} from 'react'
import { FileText, Image as ImageIcon, Paperclip, X } from 'lucide-react'

import { Textarea } from '@cloudiful/ui/controls'
import { Button } from '@/components/ui/button'
import { composerCopy } from '@/copy'
import { chatService } from '@/hooks/useChatService'

interface ComposerProps {
  disabled: boolean
  /** Why the box cannot be used; shown under it instead of a silent disable. */
  hint?: string
}

/** Largest image the server accepts, kept in step with `MAX_OUTBOUND_IMAGE_BYTES`. */
const MAX_IMAGE_BYTES = 8 * 1024 * 1024

/** Largest ordinary file the server accepts, kept in step with `MAX_FILE_BYTES`. */
const MAX_FILE_BYTES = 16 * 1024 * 1024

/**
 * Longest ordinary-file name the upload codec can encode, in UTF-16 units.
 *
 * Kept in step with `MAX_OUTBOUND_FILE_NAME_UNITS`; `File.name.length` already
 * counts UTF-16 code units, so checking it here matches the server exactly.
 */
const MAX_FILE_NAME_UNITS = 127

const ACCEPTED_TYPES = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp'])

/** Standard base64 of a selected file. */
async function toBase64(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer())
  let binary = ''
  const chunk = 0x8000
  for (let offset = 0; offset < bytes.length; offset += chunk) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + chunk))
  }
  return btoa(binary)
}

/**
 * A preview URL for a locally chosen file.
 *
 * The object URL is revoked again when the selection changes, so the preview
 * never keeps the picked bytes alive longer than it shows them.
 */
function usePreviewUrl(file: File | null): string | null {
  const [url, setUrl] = useState<string | null>(null)

  useEffect(() => {
    if (!file) {
      setUrl(null)
      return
    }
    const objectUrl = URL.createObjectURL(file)
    setUrl(objectUrl)
    return () => URL.revokeObjectURL(objectUrl)
  }, [file])

  return url
}

export function Composer({ disabled, hint }: ComposerProps) {
  const [draft, setDraft] = useState('')
  const [image, setImage] = useState<File | null>(null)
  const [file, setFile] = useState<File | null>(null)
  const [imageError, setImageError] = useState('')
  const [fileError, setFileError] = useState('')
  const [sending, setSending] = useState(false)
  const input = useRef<HTMLInputElement>(null)
  const fileInput = useRef<HTMLInputElement>(null)

  function selectImage(event: ChangeEvent<HTMLInputElement>): void {
    const file = event.target.files?.[0] ?? null
    // Allow re-selecting the same file after removing it.
    event.target.value = ''
    if (!file) return
    acceptImage(file)
  }

  function selectFile(event: ChangeEvent<HTMLInputElement>): void {
    const picked = event.target.files?.[0] ?? null
    event.target.value = ''
    if (!picked) return
    acceptFile(picked)
  }

  /** Validates one candidate image and attaches it, or says why it was refused. */
  function acceptImage(file: File): boolean {
    if (file.size === 0 || file.size > MAX_IMAGE_BYTES) {
      setImageError(composerCopy.imageTooLarge)
      return false
    }
    if (file.type && !ACCEPTED_TYPES.has(file.type)) {
      setImageError(composerCopy.imageUnsupported)
      return false
    }
    setImage(file)
    setImageError('')
    return true
  }

  /** Validates one candidate ordinary file and attaches it, or says why it was refused. */
  function acceptFile(picked: File): boolean {
    if (picked.size === 0) {
      setFileError(composerCopy.fileEmpty)
      return false
    }
    if (picked.size > MAX_FILE_BYTES) {
      setFileError(composerCopy.fileTooLarge)
      return false
    }
    if (picked.name.length > MAX_FILE_NAME_UNITS) {
      setFileError(composerCopy.fileNameTooLong)
      return false
    }
    setFile(picked)
    setFileError('')
    return true
  }

  function onPaste(event: ClipboardEvent<HTMLTextAreaElement>): void {
    // A send in flight owns the current selection; a paste must not swap it.
    if (disabled || sending) return
    const data = event.clipboardData
    const fromItems = Array.from(data.items)
      .find((item) => item.kind === 'file')
      ?.getAsFile()
    // Older engines expose pasted files only through `files`.
    const pasted = fromItems ?? data.files?.[0] ?? null
    if (!pasted) return
    const hasText = data.getData('text/plain').length > 0
    // A clipboard that also carries text keeps the ordinary text paste: only
    // the image side is claimed here, so the user never loses the text.
    if (!hasText) event.preventDefault()
    if (file) {
      setFileError(composerCopy.fileAlreadySelected)
      return
    }
    if (image) {
      setImageError(composerCopy.imageAlreadySelected)
      return
    }
    acceptImage(pasted)
  }

  function dropImage(): void {
    setImage(null)
    setImageError('')
  }

  function dropFile(): void {
    setFile(null)
    setFileError('')
  }

  async function submit(): Promise<void> {
    const body = draft
    const selected = image
    const selectedFile = file
    if (disabled || sending) return
    if (!body.trim() && !selected && !selectedFile) return
    if (selected && selectedFile) {
      setImageError(composerCopy.fileAlreadySelected)
      return
    }
    if (!selected && !selectedFile) {
      setDraft('')
      void chatService.send(body)
      return
    }
    // Reading the file is asynchronous: the conversation the draft belongs to
    // is pinned first, so a switch in between cannot misdeliver the message.
    const pendingTarget = chatService.currentTarget() ?? undefined
    setSending(true)
    try {
      const data_base64 = await toBase64(selected ?? selectedFile!)
      const imageField = selected ? { data_base64 } : undefined
      const fileField = selectedFile
        ? { data_base64, file_name: selectedFile.name }
        : undefined
      if (!(await chatService.send(body, imageField, fileField, pendingTarget))) {
        setImageError(composerCopy.sendTargetChanged)
        return
      }
      // Clear only what was actually sent: text typed while the send was in
      // flight and a newly selected attachment are kept.
      setDraft((current) => (current === body ? '' : current))
      setImage((current) => (current === selected ? null : current))
      setFile((current) => (current === selectedFile ? null : current))
      setImageError('')
      setFileError('')
    } catch {
      if (selected) {
        setImageError(composerCopy.imageReadFailed)
      } else {
        setFileError(composerCopy.fileReadFailed)
      }
    } finally {
      setSending(false)
    }
  }

  function onSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault()
    void submit()
  }

  function onKeyDown(event: KeyboardEvent<HTMLTextAreaElement>): void {
    if (event.key === 'Enter' && !event.shiftKey) {
      event.preventDefault()
      void submit()
    }
  }

  const canSend =
    !disabled && !sending && (draft.trim().length > 0 || image !== null || file !== null)

  const imagePreviewUrl = usePreviewUrl(image)

  return (
    <div className="mx-auto flex w-full max-w-3xl flex-col gap-1">
      <form
        className="flex w-full flex-col gap-2 rounded-2xl border border-border bg-card p-2 focus-within:border-ring focus-within:ring-2 focus-within:ring-ring/40"
        onSubmit={onSubmit}
        data-testid="composer-form"
      >
        <input
          ref={input}
          type="file"
          accept="image/png,image/jpeg,image/gif,image/webp"
          className="hidden"
          data-testid="composer-image-input"
          onChange={selectImage}
        />
        <input
          ref={fileInput}
          type="file"
          className="hidden"
          data-testid="composer-file-input"
          onChange={selectFile}
        />
        {image && (
          <div
            className="flex items-center gap-2 rounded-xl border border-border bg-background/60 p-1.5"
            data-testid="composer-image-selected"
          >
            {imagePreviewUrl && (
              <img
                src={imagePreviewUrl}
                alt={composerCopy.imageSelected}
                className="size-12 shrink-0 rounded-lg border border-border object-cover"
                data-testid="composer-image-preview"
              />
            )}
            <span className="min-w-0 flex-1 truncate text-xs text-muted-foreground">
              {composerCopy.imageSelected}: {image.name || composerCopy.pastedImage}
            </span>
            <Button
              type="button"
              size="icon-xs"
              variant="ghost"
              aria-label={composerCopy.removeImage}
              hint={composerCopy.removeImage}
              data-testid="composer-image-remove"
              onClick={dropImage}
            >
              <X aria-hidden="true" className="size-3.5" />
            </Button>
          </div>
        )}
        {file && (
          <div
            className="flex items-center gap-2 rounded-xl border border-border bg-background/60 p-1.5"
            data-testid="composer-file-selected"
          >
            <FileText aria-hidden="true" className="size-5 shrink-0 opacity-70" />
            <span className="min-w-0 flex-1 truncate text-xs text-muted-foreground">
              {composerCopy.fileSelected}: {file.name}
            </span>
            <Button
              type="button"
              size="icon-xs"
              variant="ghost"
              aria-label={composerCopy.removeFile}
              hint={composerCopy.removeFile}
              data-testid="composer-file-remove"
              onClick={dropFile}
            >
              <X aria-hidden="true" className="size-3.5" />
            </Button>
          </div>
        )}
        <Textarea
          data-testid="composer-input"
          className="field-sizing-content min-h-20 w-full resize-none border-0 bg-transparent px-2 py-1 shadow-none focus-visible:ring-2 focus-visible:ring-ring/60 dark:bg-transparent"
          rows={2}
          placeholder={composerCopy.placeholder}
          value={draft}
          disabled={disabled}
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={onKeyDown}
          onPaste={onPaste}
        />
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-1">
            <Button
              type="button"
              size="icon"
              variant="ghost"
              aria-label={composerCopy.image}
              hint={composerCopy.image}
              data-testid="pick-image-button"
              disabled={disabled || sending}
              onClick={() => input.current?.click()}
            >
              <ImageIcon aria-hidden="true" className="size-4" />
            </Button>
            <Button
              type="button"
              size="icon"
              variant="ghost"
              aria-label={composerCopy.file}
              hint={composerCopy.file}
              data-testid="pick-file-button"
              disabled={disabled || sending}
              onClick={() => fileInput.current?.click()}
            >
              <Paperclip aria-hidden="true" className="size-4" />
            </Button>
          </div>
          <Button
            data-testid="send-button"
            type="submit"
            size="sm"
            className="rounded-full px-4"
            disabled={!canSend}
          >
            {composerCopy.send}
          </Button>
        </div>
      </form>
      {(imageError || fileError || hint) && (
        <p className="px-1 text-xs text-muted-foreground" data-testid="composer-hint">
          {fileError || imageError || hint}
        </p>
      )}
    </div>
  )
}
