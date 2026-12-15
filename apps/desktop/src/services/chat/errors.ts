import { errorCopy } from '../../copy'
import { ApiError } from '../nativeAdapter'

export function describeError(error: unknown): string {
  if (error instanceof ApiError) return `${error.code} (${error.status})`
  return errorCopy.unknown
}
