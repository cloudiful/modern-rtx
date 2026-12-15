import type { SendMessageFile } from '../types'

/** Whole standard base64: no embedded padding or stray characters. */
const STANDARD_BASE64 = /^[A-Za-z0-9+/]*={0,2}$/

/**
 * Decoded byte length of a standard-base64 payload, from its shape alone.
 *
 * Base64 groups four characters into three bytes; only trailing padding
 * shortens the last group. A payload that is not whole standard base64 is
 * reported as `undefined` rather than given a wrong size.
 */
function decodedBase64Bytes(data: string): number | undefined {
  if (data === '') return 0
  if (data.length % 4 !== 0 || !STANDARD_BASE64.test(data)) return undefined
  const padding = data.endsWith('==') ? 2 : data.endsWith('=') ? 1 : 0
  return (data.length / 4) * 3 - padding
}

/** Queued-file size for `file`, or `undefined` when it cannot be derived. */
export function pendingFileBytes(file?: SendMessageFile): number | undefined {
  return file ? decodedBase64Bytes(file.data_base64) : undefined
}
