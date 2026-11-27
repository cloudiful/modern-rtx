import { useSyncExternalStore } from 'react'

import { createChatService, type ChatService } from '../services/chatService'

/** Single application service instance for the running app. */
export const chatService: ChatService = createChatService()

/** Subscribe a React component to the application service snapshot. */
export function useChatService() {
  return useSyncExternalStore(
    chatService.subscribe,
    chatService.getSnapshot,
    chatService.getSnapshot,
  )
}
