/**
 * Display form of a message body that carries an inline attachment.
 *
 * The wire `Txt` of an attachment message is
 * `U+0018 <label><name> U+0019 <caption>`: the marker span
 * is the protocol's placeholder for the object, and the caption is the text the
 * sender actually typed. Rendering the raw body therefore repeats the file name
 * (or prints the marker boxes). This module removes exactly one matched,
 * *leading* placeholder and leaves everything else byte-for-byte intact.
 *
 * Deliberately narrow:
 *
 * - only a span at the very start of the body is considered, which is where the
 *   builder writes the single object and where the observed inbound shape has
 *   it; marker text anywhere else is ordinary user text and is never touched;
 * - the label must be the kind's exact label;
 * - the span's name must be a plausible protocol name/path: a control character
 *   (C0, DEL or C1, including a nested open marker) disqualifies it, because a
 *   real object's name is an XML-character string and a lookalike must not hide
 *   controls in a path prefix the basename rule would discard;
 * - an ordinary-file span is removed only when its name matches the stored
 *   display name after reducing both to a basename. The comparison is exact and
 *   case-sensitive and never trims, so a lookalike name is preserved;
 * - an image has no stored file name (only its dimensions), so its span is
 *   accepted on the label and a non-empty, valid name alone;
 * - a malformed span, a mismatched kind, or a message without attachment
 *   metadata is returned unchanged. No control character is stripped globally
 *   and surrounding text and whitespace are preserved.
 */

/** First code unit of an inline-object marker in `Txt`. */
export const ATTACHMENT_OPEN = '\u0018'

/** Code unit that closes an inline object's text span. */
export const ATTACHMENT_CLOSE = '\u0019'

/** Localized labels written ahead of the name, as captured in the UI table. */
export const FILE_ATTACHMENT_LABEL = '附件: '
export const IMAGE_ATTACHMENT_LABEL = '图片: '

/** The minimum a message-like value needs for display. */
export interface AttachmentBodySource {
  body: string
  image?: unknown | null
  file?: { file_name: string } | null
}

/**
 * The receiver's basename rule: the text after the last `/` or `\`.
 *
 * A name ending in a separator keeps the whole input, mirroring the shared
 * attachment rule, so a path-like value never reduces to an empty name.
 */
function basename(name: string): string {
  const slash = Math.max(name.lastIndexOf('/'), name.lastIndexOf('\\'))
  if (slash === -1) return name
  const tail = name.slice(slash + 1)
  return tail === '' ? name : tail
}

/**
 * Whether a placeholder name could be the object's real name or path.
 *
 * The builder writes a single object's name from an XML-character string, so a
 * legitimate name never carries a control character (C0, DEL or C1 — which
 * covers a nested `U+0018` open marker or a stray `U+0019`). This matches the
 * backend file-name validator's `is_control`. A span whose name does is not the
 * object the metadata describes — for a file the control could even sit in a
 * path prefix that basename reduction would discard — so it is preserved whole
 * rather than stripped. Non-ASCII text, spaces and path separators stay valid.
 */
function isSafeAttachmentName(name: string): boolean {
  for (let index = 0; index < name.length; index += 1) {
    const code = name.charCodeAt(index)
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return false
  }
  return true
}

/**
 * The body to render for a message: `source.body` with its one leading,
 * matched attachment placeholder removed, or the original body unchanged.
 */
export function displayBody(source: AttachmentBodySource): string {
  const body = source.body
  const kind = source.file ? 'file' : source.image ? 'image' : null
  if (!kind || !body.startsWith(ATTACHMENT_OPEN)) return body

  const label = kind === 'file' ? FILE_ATTACHMENT_LABEL : IMAGE_ATTACHMENT_LABEL
  const spanStart = ATTACHMENT_OPEN.length
  if (!body.startsWith(label, spanStart)) return body

  const nameStart = spanStart + label.length
  const close = body.indexOf(ATTACHMENT_CLOSE, nameStart)
  if (close === -1) return body

  const nameText = body.slice(nameStart, close)
  if (!isSafeAttachmentName(nameText)) return body
  if (kind === 'file') {
    const stored = source.file?.file_name ?? ''
    if (stored === '' || basename(nameText) !== basename(stored)) return body
  } else if (nameText === '') {
    return body
  }

  return body.slice(close + ATTACHMENT_CLOSE.length)
}
