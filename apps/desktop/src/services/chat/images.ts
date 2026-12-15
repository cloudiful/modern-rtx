import type { ChatAdapter, SessionInfo } from '../types'

export class MessageImages {
  private readonly imageUrls = new Map<string, string>()
  private readonly imageLoads = new Map<
    string,
    { generation: number; promise: Promise<string | null> }
  >()

  release(): void {
    for (const url of this.imageUrls.values()) URL.revokeObjectURL(url)
    this.imageUrls.clear()
  }

  async load(
    messageId: string,
    session: SessionInfo | null,
    gen: number,
    adapter: ChatAdapter,
    isSameSession: (gen: number, session: SessionInfo) => boolean,
  ): Promise<string | null> {
    const cached = this.imageUrls.get(messageId)
    if (cached) return cached
    if (!session) return null
    const pending = this.imageLoads.get(messageId)
    if (pending?.generation === gen) return pending.promise
    const entry = {
      generation: gen,
      promise: (async () => {
        try {
          const blob = await adapter.loadMessageImage(session, messageId)
          if (!isSameSession(gen, session)) return null
          const url = URL.createObjectURL(blob)
          this.imageUrls.set(messageId, url)
          return url
        } catch {
          return null
        }
      })(),
    }
    this.imageLoads.set(messageId, entry)
    try {
      return await entry.promise
    } finally {
      if (this.imageLoads.get(messageId) === entry) this.imageLoads.delete(messageId)
    }
  }
}
