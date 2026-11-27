import { useCallback, useEffect, useMemo, useState } from 'react'

/**
 * Which row's menu is open, if any.
 *
 * The sidebar has one menu at a time: the owner of the open menu is this
 * value, and every other row closes when it changes.
 */
export interface SidebarMenuOwner {
  /** The `testId` of the row whose menu is open, or `null`. */
  openId: string | null
  /** Opens the given row's menu, or closes it when it is already open. */
  toggle: (id: string) => void
  /** Opens the given row's menu, leaving an already open one alone. */
  open: (id: string) => void
  /** Closes whichever menu is open. */
  close: () => void
}

/**
 * The shared owner of the sidebar's row menus.
 *
 * One owner means one open menu, no matter how many rows there are. The
 * owner dismisses the menu the way a user expects: a pointer press outside
 * both the menu and its trigger closes it. Escape is handled by the open row
 * itself, which also returns the focus to its trigger.
 */
export function useSidebarMenuOwner(): SidebarMenuOwner {
  const [openId, setOpenId] = useState<string | null>(null)

  const toggle = useCallback((id: string) => {
    setOpenId((current) => (current === id ? null : id))
  }, [])

  const open = useCallback((id: string) => {
    setOpenId((current) => (current === id ? current : id))
  }, [])

  const close = useCallback(() => setOpenId(null), [])

  useEffect(() => {
    function onPointerDown(event: Event): void {
      const target = event.target
      if (!(target instanceof Element)) return
      if (target.closest('[data-sidebar-menu]')) return
      if (target.closest('[data-sidebar-menu-trigger]')) return
      close()
    }
    document.addEventListener('pointerdown', onPointerDown)
    return () => {
      document.removeEventListener('pointerdown', onPointerDown)
    }
  }, [close])

  return useMemo(
    () => ({ openId, toggle, open, close }),
    [openId, toggle, open, close],
  )
}
