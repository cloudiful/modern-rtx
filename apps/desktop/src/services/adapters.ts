import { createNativeAdapter } from './nativeAdapter'
import type { ChatAdapter } from './types'

/**
 * The single compile-time transport: the native server API. There is no
 * transport selector and no dynamic plugin loader.
 */
export const nativeAdapter: ChatAdapter = createNativeAdapter()
