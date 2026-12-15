import type { DirectoryResponse } from '../types'

export class DirectoryScan {
  /** The partial full-list scan whose pages are being accumulated into labels. */
  private directoryScan: {
    generation: number
    nextOffset: number
    labels: Record<string, string>
  } | null = null

  clear(): void {
    this.directoryScan = null
  }

  /**
   * Maintains the directory labels from the pages of one full listing.
   *
   * A search page only names the members it matched, so it adds labels and says
   * nothing about who the directory dropped. A full listing that reaches every
   * member of the stored snapshot *is* the roster, so its labels replace the
   * previous set and a deleted member loses its label. A page that does not
   * continue the open scan (a gap, another session) abandons it instead of
   * treating a partial list as complete.
   */
  apply(
    sessionGeneration: number,
    query: string,
    offset: number,
    page: DirectoryResponse,
    labels: Record<string, string>,
  ): Record<string, string> {
    if (query !== '') {
      this.directoryScan = null
      return labels
    }
    const current = this.directoryScan
    const scan =
      offset === 0
        ? { generation: sessionGeneration, nextOffset: 0, labels: {} as Record<string, string> }
        : current &&
            current.generation === sessionGeneration &&
            current.nextOffset === offset
          ? current
          : null
    if (!scan) {
      this.directoryScan = null
      return labels
    }
    for (const entry of page.entries) scan.labels[entry.account] = entry.display_name
    scan.nextOffset = offset + page.entries.length
    if (scan.nextOffset < page.status.member_count) {
      this.directoryScan = scan
      return labels
    }
    this.directoryScan = null
    return { ...scan.labels }
  }
}
