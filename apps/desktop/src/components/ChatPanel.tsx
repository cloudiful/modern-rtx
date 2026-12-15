import type { ChatSnapshot } from '@/services/chatService'

import { ChatSidebar } from './ChatSidebar'
import { ChatThread } from './ChatThread'

export function ChatPanel({ snapshot }: { snapshot: ChatSnapshot }) {
  return (
    <div className="flex min-h-0 flex-1 flex-col sm:flex-row" data-testid="chat-panel">
      <ChatSidebar snapshot={snapshot} />
      <ChatThread snapshot={snapshot} />
    </div>
  )
}
