import { useEffect, useState } from 'react'

import type { ChatSnapshot } from '@/services/chatService'
import { detectDevMock, type DevMockInfo } from '@/services/devMock'

/** The endpoint the client is effectively talking to right now. */
export function effectiveEndpoint(
  snapshot: Pick<ChatSnapshot, 'endpoint' | 'session'>,
): string {
  return snapshot.session?.endpoint ?? snapshot.endpoint
}

export type DevMockDetector = (endpoint: string) => Promise<DevMockInfo | null>

/**
 * Detect the dev mock on the effective endpoint.
 *
 * Detection reruns when the selected or restored endpoint changes, and a
 * response for a superseded endpoint is ignored, so a slow production probe can
 * never replace the dev surface (or the reverse) after the fact.
 */
export function useDevMock(
  endpoint: string,
  detect: DevMockDetector = detectDevMock,
): DevMockInfo | null {
  const [info, setInfo] = useState<DevMockInfo | null>(null)

  useEffect(() => {
    let current = true
    setInfo(null)
    void detect(endpoint).then((found) => {
      if (current) setInfo(found)
    })
    return () => {
      current = false
    }
  }, [endpoint, detect])

  return info
}
