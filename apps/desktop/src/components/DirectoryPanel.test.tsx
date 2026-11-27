import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { DirectoryResponse, DirectoryStatus } from '@/services/types'

const mocks = vi.hoisted(() => ({
  loadDirectory: vi.fn(),
  requestDirectoryRefresh: vi.fn(),
  composePeer: vi.fn(),
}))

vi.mock('@/hooks/useChatService', () => ({
  chatService: {
    loadDirectory: mocks.loadDirectory,
    requestDirectoryRefresh: mocks.requestDirectoryRefresh,
    composePeer: mocks.composePeer,
  },
}))

import { DirectoryPanel } from './DirectoryPanel'

function page(
  accounts: Array<[string, string]>,
  state: 'never' | 'synced' | 'failed' | 'syncing' = 'synced',
  limit = 50,
  memberCount = accounts.length,
): DirectoryResponse {
  return {
    status: {
      state,
      member_count: memberCount,
      department_count: 1,
    },
    entries: accounts.map(([account, display_name]) => ({ account, display_name })),
    offset: 0,
    limit,
  }
}

describe('DirectoryPanel', () => {
  beforeEach(() => {
    vi.useFakeTimers()
    mocks.loadDirectory.mockReset()
    mocks.requestDirectoryRefresh.mockReset()
    mocks.composePeer.mockReset()
  })

  afterEach(() => {
    cleanup()
    vi.useRealTimers()
  })

  async function settle(): Promise<void> {
    await act(async () => {
      vi.advanceTimersByTime(300)
      await Promise.resolve()
      await Promise.resolve()
    })
  }

  it('renders a flat roster and opens a chat by account', async () => {
    mocks.loadDirectory.mockResolvedValue(page([['nick-a', 'Alice'], ['nick-b', 'Bob']]))
    render(<DirectoryPanel revision={0} selected={null} />)
    await settle()

    expect(screen.getByTestId('directory-entry-nick-a')).toHaveTextContent('Alice')
    expect(screen.getByTestId('directory-entry-nick-a')).toHaveTextContent('nick-a')
    // The source has no department name, so the view never shows one.
    expect(screen.getByTestId('directory-panel')).not.toHaveTextContent(/部门|Dept/i)
    expect(screen.getByTestId('directory-count')).toHaveTextContent('（2）')

    fireEvent.click(screen.getByTestId('directory-entry-nick-a'))
    // A directory entry is a known RTX account, so it composes rather than
    // selecting a typed unknown.
    expect(mocks.composePeer).toHaveBeenCalledWith('nick-a')
    expect(screen.getByTestId('directory-entry-nick-a')).toHaveAttribute(
      'title',
      '只读的 RTX 组织通讯录',
    )
    expect(screen.queryByTestId('directory-entry-nick-a-menu')).toBeNull()
  })

  it('marks the selected row without taking the roster out of read-only', async () => {
    mocks.loadDirectory.mockResolvedValue(page([['nick-a', 'Alice'], ['nick-b', 'Bob']]))
    render(<DirectoryPanel revision={0} selected="nick-b" />)
    await settle()

    expect(screen.getByTestId('directory-entry-nick-b')).toHaveAttribute('aria-current', 'true')
    expect(screen.getByTestId('directory-entry-nick-a')).not.toHaveAttribute('aria-current')
  })

  it('fills its parent with a fixed header and one scrolling roster', async () => {
    mocks.loadDirectory.mockResolvedValue(page([['nick-a', 'Alice']]))
    render(<DirectoryPanel revision={0} selected={null} />)
    await settle()

    const panel = screen.getByTestId('directory-panel')
    expect(panel).toHaveClass('flex', 'min-h-0', 'flex-1', 'flex-col')
    // The count is stated once, in the fixed header; a synced directory shows no
    // status caption at all.
    expect(screen.getByTestId('directory-count')).toHaveTextContent('（1）')
    expect(screen.queryByTestId('directory-status')).toBeNull()
    expect(screen.getByTestId('directory-search')).toBeInTheDocument()
    expect(screen.getByTestId('directory-scroll')).toHaveClass('min-h-0', 'flex-1', 'overflow-y-auto')
    expect(screen.getByTestId('directory-scroll').contains(screen.getByTestId('directory-list'))).toBe(
      true,
    )
  })

  it('renders the display name and the account on one inline row', async () => {
    mocks.loadDirectory.mockResolvedValue(page([['caozh', '曹振华']]))
    render(<DirectoryPanel revision={0} selected={null} />)
    await settle()

    const row = screen.getByTestId('directory-entry-caozh')
    const spans = Array.from(row.querySelectorAll<HTMLElement>(':scope > span'))
    expect(spans).toHaveLength(2)
    expect(spans[0]).toHaveTextContent('曹振华')
    expect(spans[1]).toHaveTextContent('caozh')
    // The two labels share one baseline row instead of stacking.
    expect(row).toHaveClass('items-baseline')
  })

  it('shows a status caption only while the directory is not synced', async () => {
    mocks.loadDirectory
      .mockResolvedValueOnce(page([], 'syncing', 50, 0))
      .mockResolvedValueOnce(page([['nick-a', 'Alice']], 'synced'))
    const { rerender } = render(<DirectoryPanel revision={0} selected={null} />)
    await settle()
    expect(screen.getByTestId('directory-status')).toHaveTextContent('正在同步')

    rerender(<DirectoryPanel revision={1} selected={null} />)
    await settle()
    expect(screen.queryByTestId('directory-status')).toBeNull()
  })

  it('does not query while it is inactive and loads once it becomes active', async () => {
    mocks.loadDirectory.mockResolvedValue(page([['nick-a', 'Alice']]))
    const { rerender } = render(<DirectoryPanel revision={0} selected={null} active={false} />)
    await settle()
    expect(mocks.loadDirectory).not.toHaveBeenCalled()

    rerender(<DirectoryPanel revision={0} selected={null} active />)
    await settle()
    expect(mocks.loadDirectory).toHaveBeenCalledTimes(1)
    expect(screen.getByTestId('directory-entry-nick-a')).toHaveTextContent('Alice')
  })

  it('keeps the loaded pages across an ordinary hide and reveal', async () => {
    const first = Array.from(
      { length: 50 },
      (_, index) => [`nick-${index}`, `Name ${index}`] as [string, string],
    )
    const second = Array.from(
      { length: 50 },
      (_, index) => [`nick-${index + 50}`, `Name ${index + 50}`] as [string, string],
    )
    mocks.loadDirectory
      .mockResolvedValueOnce(page(first, 'synced', 50, 100))
      .mockResolvedValueOnce(page(second, 'synced', 50, 100))
    const { rerender } = render(<DirectoryPanel revision={0} selected={null} />)
    await settle()

    fireEvent.click(screen.getByTestId('directory-load-more'))
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(document.querySelectorAll('[data-testid^="directory-entry-"]')).toHaveLength(100)
    expect(mocks.loadDirectory).toHaveBeenCalledTimes(2)

    rerender(<DirectoryPanel revision={0} selected={null} active={false} />)
    rerender(<DirectoryPanel revision={0} selected={null} />)
    await settle()

    expect(document.querySelectorAll('[data-testid^="directory-entry-"]')).toHaveLength(100)
    expect(mocks.loadDirectory).toHaveBeenCalledTimes(2)
  })

  it('reloads only when a revision changed while the view was hidden', async () => {
    mocks.loadDirectory
      .mockResolvedValueOnce(page([['nick-a', 'Alice']]))
      .mockResolvedValueOnce(page([['nick-b', 'Bob']]))
    const { rerender } = render(<DirectoryPanel revision={0} selected={null} />)
    await settle()

    rerender(<DirectoryPanel revision={0} selected={null} active={false} />)
    rerender(<DirectoryPanel revision={1} selected={null} active={false} />)
    await settle()
    expect(mocks.loadDirectory).toHaveBeenCalledTimes(1)

    rerender(<DirectoryPanel revision={1} selected={null} />)
    await settle()
    expect(mocks.loadDirectory).toHaveBeenCalledTimes(2)
    expect(mocks.loadDirectory).toHaveBeenLastCalledWith('', 0, 50, expect.anything())
    expect(screen.getByTestId('directory-entry-nick-b')).toBeInTheDocument()
    expect(screen.queryByTestId('directory-entry-nick-a')).toBeNull()
  })

  it('retries an interrupted first load and discards its late answer', async () => {
    let releaseFirst: ((value: DirectoryResponse) => void) | undefined
    mocks.loadDirectory
      .mockImplementationOnce(
        () =>
          new Promise<DirectoryResponse>((resolve) => {
            releaseFirst = resolve
          }),
      )
      .mockResolvedValueOnce(page([['nick-b', 'Bob']]))
    const { rerender } = render(<DirectoryPanel revision={0} selected={null} />)
    await settle()
    expect(mocks.loadDirectory).toHaveBeenCalledTimes(1)

    rerender(<DirectoryPanel revision={0} selected={null} active={false} />)
    rerender(<DirectoryPanel revision={0} selected={null} />)
    await settle()
    expect(mocks.loadDirectory).toHaveBeenCalledTimes(2)
    expect(screen.getByTestId('directory-entry-nick-b')).toBeInTheDocument()

    await act(async () => {
      releaseFirst?.(page([['nick-a', 'Alice']]))
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(screen.queryByTestId('directory-entry-nick-a')).toBeNull()
    expect(screen.getByTestId('directory-entry-nick-b')).toBeInTheDocument()
  })

  it('re-enables refresh after a revision reload replaces a syncing status', async () => {
    mocks.loadDirectory
      .mockResolvedValueOnce(page([], 'syncing', 50, 0))
      .mockResolvedValueOnce(page([['nick-a', 'Alice']], 'synced'))
    const { rerender } = render(<DirectoryPanel revision={0} selected={null} />)
    await settle()
    expect(screen.getByTestId('directory-refresh')).toBeDisabled()

    rerender(<DirectoryPanel revision={1} selected={null} />)
    await settle()

    expect(screen.getByTestId('directory-refresh')).not.toBeDisabled()
    expect(screen.queryByTestId('directory-status')).toBeNull()
  })

  it('aborts a refresh started after a clean reveal when the view hides again', async () => {
    mocks.requestDirectoryRefresh.mockImplementation(
      () => new Promise<DirectoryStatus>(() => {}),
    )
    mocks.loadDirectory.mockResolvedValue(page([['nick-a', 'Alice']]))
    const { rerender } = render(<DirectoryPanel revision={0} selected={null} />)
    await settle()
    expect(mocks.loadDirectory).toHaveBeenCalledTimes(1)

    // A reveal with nothing to load still owns the hide cleanup.
    rerender(<DirectoryPanel revision={0} selected={null} active={false} />)
    rerender(<DirectoryPanel revision={0} selected={null} />)
    await settle()
    expect(mocks.loadDirectory).toHaveBeenCalledTimes(1)

    fireEvent.click(screen.getByTestId('directory-refresh'))
    await act(async () => {
      await Promise.resolve()
    })
    expect(screen.getByTestId('directory-refresh-spinner')).toBeInTheDocument()
    const signal = mocks.requestDirectoryRefresh.mock.calls[0]?.[0] as AbortSignal

    rerender(<DirectoryPanel revision={0} selected={null} active={false} />)
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })

    expect(signal.aborted).toBe(true)
    expect(screen.queryByTestId('directory-refresh-spinner')).toBeNull()
    expect(mocks.loadDirectory).toHaveBeenCalledTimes(1)
  })

  it('aborts a load-more started after a clean reveal and discards its late answer', async () => {
    const first = Array.from(
      { length: 50 },
      (_, index) => [`nick-${index}`, `Name ${index}`] as [string, string],
    )
    const second = Array.from(
      { length: 50 },
      (_, index) => [`nick-${index + 50}`, `Name ${index + 50}`] as [string, string],
    )
    let moreSignal: AbortSignal | undefined
    let releaseMore: ((value: DirectoryResponse) => void) | undefined
    mocks.loadDirectory
      .mockResolvedValueOnce(page(first, 'synced', 50, 100))
      .mockImplementationOnce(
        (_query, _offset, _limit, signal) =>
          new Promise<DirectoryResponse>((resolve) => {
            moreSignal = signal
            releaseMore = resolve
          }),
      )
    const { rerender } = render(<DirectoryPanel revision={0} selected={null} />)
    await settle()

    rerender(<DirectoryPanel revision={0} selected={null} active={false} />)
    rerender(<DirectoryPanel revision={0} selected={null} />)
    await settle()
    expect(mocks.loadDirectory).toHaveBeenCalledTimes(1)
    expect(document.querySelectorAll('[data-testid^="directory-entry-"]')).toHaveLength(50)

    fireEvent.click(screen.getByTestId('directory-load-more'))
    await act(async () => {
      await Promise.resolve()
    })
    expect(mocks.loadDirectory).toHaveBeenCalledTimes(2)
    expect(moreSignal).toBeInstanceOf(AbortSignal)

    rerender(<DirectoryPanel revision={0} selected={null} active={false} />)
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(moreSignal?.aborted).toBe(true)
    expect(document.querySelectorAll('[data-testid^="directory-entry-"]')).toHaveLength(50)

    await act(async () => {
      releaseMore?.(page(second, 'synced', 50, 100))
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(document.querySelectorAll('[data-testid^="directory-entry-"]')).toHaveLength(50)
    expect(screen.queryByTestId('directory-entry-nick-50')).toBeNull()
  })

  it('releases a stalled refresh on hide and ignores its late answer', async () => {
    const refreshResolvers: Array<(value: DirectoryStatus) => void> = []
    mocks.requestDirectoryRefresh.mockImplementation(
      () =>
        new Promise<DirectoryStatus>((resolve) => {
          refreshResolvers.push(resolve)
        }),
    )
    mocks.loadDirectory
      .mockResolvedValueOnce(page([['nick-a', 'Alice']]))
      .mockResolvedValueOnce(page([['nick-a', 'Alice']]))
      .mockResolvedValueOnce(page([['nick-a', 'Alice']]))
    const { rerender } = render(<DirectoryPanel revision={0} selected={null} />)
    await settle()

    fireEvent.click(screen.getByTestId('directory-refresh'))
    await act(async () => {
      await Promise.resolve()
    })
    expect(screen.getByTestId('directory-refresh-spinner')).toBeInTheDocument()
    const signal = mocks.requestDirectoryRefresh.mock.calls[0]?.[0] as AbortSignal
    expect(signal).toBeInstanceOf(AbortSignal)

    rerender(<DirectoryPanel revision={0} selected={null} active={false} />)
    await act(async () => {
      await Promise.resolve()
    })
    expect(signal.aborted).toBe(true)
    expect(screen.queryByTestId('directory-refresh-spinner')).toBeNull()

    rerender(<DirectoryPanel revision={0} selected={null} />)
    await settle()
    expect(screen.getByTestId('directory-refresh')).not.toBeDisabled()

    fireEvent.click(screen.getByTestId('directory-refresh'))
    await act(async () => {
      await Promise.resolve()
    })
    expect(screen.getByTestId('directory-refresh-spinner')).toBeInTheDocument()

    await act(async () => {
      refreshResolvers[0]?.({ state: 'syncing', member_count: 0, department_count: 0 })
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(screen.getByTestId('directory-refresh-spinner')).toBeInTheDocument()
    expect(screen.queryByTestId('directory-status')).toBeNull()

    await act(async () => {
      refreshResolvers[1]?.({ state: 'synced', member_count: 1, department_count: 1 })
      await Promise.resolve()
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(screen.queryByTestId('directory-refresh-spinner')).toBeNull()
    expect(screen.getByTestId('directory-refresh')).not.toBeDisabled()
  })

  it('separates a search miss from an empty or unreadable directory', async () => {
    mocks.loadDirectory
      .mockResolvedValueOnce(page([['nick-a', 'Alice']]))
      .mockResolvedValueOnce(page([]))
    render(<DirectoryPanel revision={0} selected={null} />)
    await settle()

    fireEvent.change(screen.getByTestId('directory-search'), { target: { value: 'zzz' } })
    await settle()

    expect(screen.getByTestId('directory-no-results')).toHaveTextContent('没有匹配的账号或姓名')
    expect(screen.queryByTestId('directory-empty')).toBeNull()
    expect(screen.queryByTestId('directory-status')).toBeNull()
  })

  it('pages with the next offset and never asks for more than the bound', async () => {
    mocks.loadDirectory
      .mockResolvedValueOnce(page([['nick-a', 'Alice']], 'synced', 1, 2))
      .mockResolvedValueOnce(page([['nick-b', 'Bob']], 'synced', 1, 2))
    render(<DirectoryPanel revision={0} selected={null} />)
    await settle()

    fireEvent.click(screen.getByTestId('directory-load-more'))
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })

    expect(mocks.loadDirectory).toHaveBeenLastCalledWith('', 1, 50, expect.anything())
    expect(screen.getByTestId('directory-entry-nick-b')).toBeTruthy()
  })

  it('drops a slow response from an older query', async () => {
    const pending: { release?: (value: DirectoryResponse) => void } = {}
    mocks.loadDirectory.mockImplementation(
      () =>
        new Promise<DirectoryResponse>((resolve) => {
          if (!pending.release) {
            pending.release = resolve
          } else {
            resolve(page([['nick-b', 'Bob']]))
          }
        }),
    )
    render(<DirectoryPanel revision={0} selected={null} />)
    await settle()

    fireEvent.change(screen.getByTestId('directory-search'), { target: { value: 'bo' } })
    await settle()
    pending.release?.(page([['nick-a', 'Alice']]))
    await act(async () => {
      await Promise.resolve()
      await Promise.resolve()
    })

    expect(screen.queryByTestId('directory-entry-nick-a')).toBeNull()
    expect(screen.getByTestId('directory-entry-nick-b')).toBeTruthy()
  })

  it('shows the fixed failure phrase without the raw code or a stale empty claim', async () => {
    mocks.loadDirectory.mockResolvedValue(page([], 'failed'))
    render(<DirectoryPanel revision={0} selected={null} />)
    await settle()
    expect(screen.getByTestId('directory-status')).toHaveTextContent('同步失败')
    expect(screen.getByTestId('directory-status')).toHaveTextContent('可稍后刷新重试')
    expect(screen.getByTestId('directory-status')).not.toHaveTextContent('0')
    expect(screen.queryByTestId('directory-empty')).toBeNull()
  })

  it('reports a failed read and retries on the next revision', async () => {
    mocks.loadDirectory
      .mockResolvedValueOnce(null)
      .mockResolvedValueOnce(page([['nick-c', 'Cara']]))
    const { rerender } = render(<DirectoryPanel revision={0} selected={null} />)
    await settle()
    expect(screen.getByTestId('directory-status')).toHaveTextContent('无法读取通讯录')

    rerender(<DirectoryPanel revision={1} selected={null} />)
    await settle()
    expect(screen.getByTestId('directory-entry-nick-c')).toHaveTextContent('Cara')
  })

  it('refreshes through the server, disables re-entry while syncing and reloads once', async () => {
    let releaseRefresh: ((value: unknown) => void) | undefined
    mocks.requestDirectoryRefresh.mockImplementation(
      () =>
        new Promise((resolve) => {
          releaseRefresh = resolve
        }),
    )
    mocks.loadDirectory
      .mockResolvedValueOnce(page([['nick-a', 'Alice']]))
      .mockResolvedValueOnce(page([['nick-a', 'Alice']]))
    render(<DirectoryPanel revision={0} selected={null} />)
    await settle()

    fireEvent.click(screen.getByTestId('directory-refresh'))
    await act(async () => {
      await Promise.resolve()
    })

    const button = screen.getByTestId('directory-refresh')
    expect(mocks.requestDirectoryRefresh).toHaveBeenCalledWith(expect.any(AbortSignal))
    // While the request is in flight the control is honestly unavailable.
    expect(button).toBeDisabled()
    expect(button).toHaveAttribute('aria-busy', 'true')
    expect(screen.getByTestId('directory-refresh-spinner')).toBeInTheDocument()

    await act(async () => {
      releaseRefresh?.({ state: 'synced', member_count: 1, department_count: 1 })
      await Promise.resolve()
      await Promise.resolve()
      await Promise.resolve()
    })
    expect(screen.getByTestId('directory-refresh')).not.toBeDisabled()
    expect(screen.queryByTestId('directory-refresh-spinner')).toBeNull()
    expect(screen.queryByTestId('directory-status')).toBeNull()
    expect(mocks.loadDirectory).toHaveBeenLastCalledWith('', 0, 50, expect.anything())
  })

  it('does not restore an older query when a refresh resolves after a new search', async () => {
    let releaseRefresh: ((value: unknown) => void) | undefined
    mocks.requestDirectoryRefresh.mockImplementation(
      () =>
        new Promise((resolve) => {
          releaseRefresh = resolve
        }),
    )
    mocks.loadDirectory.mockImplementation(async (search: string) => {
      if (search === '') return page([['nick-a', 'Alice']])
      return page([['nick-b', 'Bob']])
    })
    render(<DirectoryPanel revision={0} selected={null} />)
    await settle()
    expect(screen.getByTestId('directory-entry-nick-a')).toBeTruthy()

    fireEvent.click(screen.getByTestId('directory-refresh'))
    fireEvent.change(screen.getByTestId('directory-search'), { target: { value: 'bo' } })
    await settle()
    expect(screen.getByTestId('directory-entry-nick-b')).toBeTruthy()

    await act(async () => {
      releaseRefresh?.({ state: 'synced', member_count: 2, department_count: 1 })
      await Promise.resolve()
      await Promise.resolve()
    })

    // The reload the refresh would have started is pinned to the *current*
    // query, so the older listing never replaces the newer search.
    expect(screen.getByTestId('directory-entry-nick-b')).toBeTruthy()
    expect(screen.queryByTestId('directory-entry-nick-a')).toBeNull()
    expect(mocks.loadDirectory).toHaveBeenLastCalledWith('bo', 0, 50, expect.anything())
    // The request is abortable, so a newer listing can make its answer stale.
    expect(mocks.requestDirectoryRefresh).toHaveBeenCalledWith(expect.any(AbortSignal))
  })

  it('keeps the newer status when a delayed refresh reports syncing', async () => {
    let releaseRefresh: ((value: unknown) => void) | undefined
    mocks.requestDirectoryRefresh.mockImplementation(
      () =>
        new Promise((resolve) => {
          releaseRefresh = resolve
        }),
    )
    mocks.loadDirectory.mockResolvedValue(page([['nick-a', 'Alice']]))
    const { rerender } = render(<DirectoryPanel revision={0} selected={null} />)
    await settle()
    expect(screen.queryByTestId('directory-status')).toBeNull()

    fireEvent.click(screen.getByTestId('directory-refresh'))
    mocks.loadDirectory.mockResolvedValue(
      page([
        ['nick-a', 'Alice'],
        ['nick-b', 'Bob'],
      ]),
    )
    rerender(<DirectoryPanel revision={1} selected={null} />)
    await settle()
    expect(screen.getByTestId('directory-count')).toHaveTextContent('（2）')

    await act(async () => {
      releaseRefresh?.({ state: 'syncing', member_count: 0, department_count: 0 })
      await Promise.resolve()
      await Promise.resolve()
    })

    // The refresh completed after a newer page; its `syncing` must not replace
    // the status that page already reported.
    expect(screen.queryByTestId('directory-status')).toBeNull()
    expect(screen.getByTestId('directory-count')).toHaveTextContent('（2）')
  })
})
