/**
 * Generation pinning for directory requests.
 *
 * Every new query, refresh or revision change starts a generation and aborts
 * the previous request. A response is only applied when its generation is still
 * current, so a slow older response can never overwrite a newer search — the
 * classic stale-result race of a debounced search.
 */
export interface DirectoryRequest {
  generation: number
  signal: AbortSignal
}

export class DirectoryQueryCoordinator {
  private generation = 0
  private controller: AbortController | null = null

  /** Starts a new generation and aborts the request it supersedes. */
  start(): DirectoryRequest {
    this.controller?.abort()
    this.controller = new AbortController()
    this.generation += 1
    return { generation: this.generation, signal: this.controller.signal }
  }

  /** Whether a response of this generation may still be applied. */
  isCurrent(generation: number): boolean {
    return generation === this.generation
  }

  /** Abandons the running request and invalidates every earlier generation. */
  cancel(): void {
    this.controller?.abort()
    this.controller = null
    this.generation += 1
  }

  /** The current generation, for callers that only need the token. */
  get current(): number {
    return this.generation
  }
}
