import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type FormEvent,
  type KeyboardEvent as ReactKeyboardEvent,
  type ReactNode,
} from 'react'
import { createPortal } from 'react-dom'

import { Input } from '@cloudiful/ui/controls'
import { Button } from '@/components/ui/button'
import { chatCopy } from '@/copy'

import type { SidebarMenuOwner } from './sidebarMenu'

/** One entry of a row's menu. */
export interface SidebarAction {
  key: string
  label: string
  /** Sentence the user must accept before the action runs. */
  confirm?: string
  run?: () => unknown
}

/** The inline remark editor of a manual contact row. */
export interface SidebarRemarkEdit {
  /** Label of the input inside the editor. */
  fieldLabel: string
  value: string
  placeholder: string
  submit: (value: string) => unknown
}

interface SidebarRowProps {
  /** Base test id; the row, its menu trigger and its entries derive from it. */
  testId: string
  /** Human-readable name, used by the menu trigger's label. */
  name: string
  selected: boolean
  onSelect: () => void
  /** The entries of the row's menu; a row without entries has no menu. */
  actions?: SidebarAction[]
  edit?: SidebarRemarkEdit
  /** The shared owner of the sidebar's menus; only one of them can be open. */
  menuOwner: SidebarMenuOwner
  children: ReactNode
}

type Mode = 'menu' | 'confirm' | 'edit'

/** Width of the floating menu, in pixels; it matches the `w-60` class. */
const MENU_WIDTH = 240

/**
 * One sidebar row with its actions.
 *
 * Right-click and the `⋯` button open the same menu: a context menu alone is
 * not reachable from the keyboard, so the button is the primary entry point and
 * the right-click is the shortcut. Destructive entries switch the popover into a
 * confirmation step instead of acting immediately.
 *
 * The menu itself floats: it is rendered in a portal and positioned against
 * the trigger, so it never stretches the sidebar or gets clipped by it. Which
 * menu is open belongs to the shared sidebar owner, so only one can be open.
 */
export function SidebarRow({
  testId,
  name,
  selected,
  onSelect,
  actions = [],
  edit,
  menuOwner,
  children,
}: SidebarRowProps) {
  const { openId, toggle, open: openOwned, close } = menuOwner
  const open = openId === testId
  const hasMenu = actions.length > 0 || Boolean(edit)
  const [mode, setMode] = useState<Mode>('menu')
  const [pending, setPending] = useState<SidebarAction | null>(null)
  const [draft, setDraft] = useState(edit?.value ?? '')
  const [anchor, setAnchor] = useState<{ top: number; left: number } | null>(null)
  const triggerRef = useRef<HTMLButtonElement | null>(null)
  const menuRef = useRef<HTMLDivElement | null>(null)
  // Whether the menu should put the focus on its last entry instead of the
  // first one, which is what opening it with the up arrow means.
  const focusLastRef = useRef(false)

  // Closing the menu from the outside (Escape, a click elsewhere) also drops
  // the confirmation and the editor it may have been showing.
  useEffect(() => {
    if (open) return
    setMode('menu')
    setPending(null)
    setAnchor(null)
  }, [open])

  // The menu is anchored to the trigger, so its position follows the row while
  // the sidebar scrolls or the window changes size.
  const measure = useCallback(() => {
    const trigger = triggerRef.current
    if (!trigger) return
    const rect = trigger.getBoundingClientRect()
    const width = Math.min(MENU_WIDTH, window.innerWidth - 16)
    const left = Math.max(8, Math.min(rect.right - width, window.innerWidth - width - 8))
    setAnchor({ top: rect.bottom + 4, left })
  }, [])

  useLayoutEffect(() => {
    if (!open) return
    measure()
    const onScroll = (): void => measure()
    window.addEventListener('scroll', onScroll, true)
    window.addEventListener('resize', onScroll)
    return () => {
      window.removeEventListener('scroll', onScroll, true)
      window.removeEventListener('resize', onScroll)
    }
  }, [open, measure])

  // The menu's height is known only once it is rendered, so a menu that does
  // not fit below its trigger moves above it.
  useLayoutEffect(() => {
    if (!open || !anchor) return
    const menu = menuRef.current
    const trigger = triggerRef.current
    if (!menu || !trigger) return
    const height = menu.offsetHeight
    if (anchor.top + height <= window.innerHeight - 8) return
    const top = Math.max(8, trigger.getBoundingClientRect().top - height - 8)
    setAnchor((current) =>
      current && current.top === top ? current : { top, left: current?.left ?? 0 },
    )
  }, [open, anchor, mode])

  useEffect(() => {
    if (!open || !anchor) return
    // The remark editor focuses its own input; the menu moves the focus to
    // one of its entries, and the confirmation to the dialog itself.
    if (mode === 'edit') return
    if (mode === 'menu') {
      const items = menuRef.current?.querySelectorAll<HTMLElement>('[role="menuitem"]')
      if (items && items.length > 0) {
        const index = focusLastRef.current ? items.length - 1 : 0
        focusLastRef.current = false
        items[index].focus()
      }
      return
    }
    menuRef.current?.focus()
  }, [open, mode, anchor])

  useEffect(() => {
    if (!open) return
    // Escape closes the menu and puts the focus back where it came from.
    // Tab leaves the menu as well: the entries are not part of the tab order,
    // so the focus goes back to the trigger first and the browser continues
    // the tab order from there. The confirmation and the remark editor are
    // dialogs with their own controls, so they keep the normal behaviour.
    const onKeyDown = (event: KeyboardEvent): void => {
      if (event.key === 'Escape') {
        event.stopPropagation()
        close()
        triggerRef.current?.focus()
        return
      }
      if (event.key !== 'Tab' || mode !== 'menu') return
      close()
      triggerRef.current?.focus()
    }
    document.addEventListener('keydown', onKeyDown, true)
    return () => document.removeEventListener('keydown', onKeyDown, true)
  }, [open, close, mode])

  function openMenu(focus: 'first' | 'last' = 'first'): void {
    setMode('menu')
    setPending(null)
    focusLastRef.current = focus === 'last'
    toggle(testId)
  }

  function openMenuFromContext(): void {
    setMode('menu')
    setPending(null)
    openOwned(testId)
  }

  /** Closes the menu and returns the focus to the row's trigger. */
  function closeMenu(): void {
    close()
    triggerRef.current?.focus()
  }

  function choose(action: SidebarAction): void {
    if (action.confirm) {
      setPending(action)
      setMode('confirm')
      return
    }
    closeMenu()
    void action.run?.()
  }

  function openEdit(): void {
    if (!edit) return
    setDraft(edit.value)
    setMode('edit')
  }

  function saveRemark(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault()
    const submit = edit?.submit
    closeMenu()
    void submit?.(draft)
  }

  /**
   * Moves the focus inside the menu, as a menu is expected to behave.
   *
   * Arrow keys walk the entries and wrap around, Home and End jump to the
   * first and the last one. The menu confirms and edits are dialogs, so they
   * keep their own behaviour and never run this.
   */
  function moveMenuFocus(event: ReactKeyboardEvent<HTMLUListElement>): void {
    const items = Array.from(
      event.currentTarget.querySelectorAll<HTMLElement>('[role="menuitem"]'),
    )
    if (items.length === 0) return
    const index = items.indexOf(document.activeElement as HTMLElement)
    let next: number
    switch (event.key) {
      case 'ArrowDown':
        next = index < 0 ? 0 : (index + 1) % items.length
        break
      case 'ArrowUp':
        next = index < 0 ? items.length - 1 : (index - 1 + items.length) % items.length
        break
      case 'Home':
        next = 0
        break
      case 'End':
        next = items.length - 1
        break
      default:
        return
    }
    event.preventDefault()
    items[next].focus()
  }

  return (
    <li className="relative" data-testid={`${testId}-row`}>
      <div
        className={`flex items-center gap-1 rounded-lg pr-1 transition-colors ${
          selected ? 'bg-sidebar-accent text-sidebar-accent-foreground' : 'hover:bg-sidebar-accent/60'
        }`}
      >
        <button
          type="button"
          className="flex min-w-0 flex-1 items-center gap-2 px-2 py-1.5 text-left"
          data-testid={testId}
          aria-current={selected ? 'true' : undefined}
          onClick={onSelect}
          onContextMenu={(event) => {
            if (!hasMenu) return
            event.preventDefault()
            openMenuFromContext()
          }}
        >
          {children}
        </button>
        {hasMenu && (
          <button
            ref={triggerRef}
            type="button"
            className="shrink-0 rounded-md px-1 text-xs text-muted-foreground hover:text-foreground"
            data-testid={`${testId}-menu`}
            data-sidebar-menu-trigger
            aria-haspopup="menu"
            aria-expanded={open}
            aria-label={chatCopy.rowActionsFor(name)}
            onClick={() => openMenu()}
            onKeyDown={(event) => {
              // A menu button opens its menu with the arrow keys, the down one
              // on the first entry, the up one on the last.
              if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
              event.preventDefault()
              openMenu(event.key === 'ArrowUp' ? 'last' : 'first')
            }}
          >
            ⋯
          </button>
        )}
      </div>

      {open &&
        anchor &&
        createPortal(
          <div
            ref={menuRef}
            role={mode === 'menu' ? undefined : 'dialog'}
            aria-label={mode === 'menu' ? undefined : chatCopy.rowActions}
            tabIndex={-1}
            data-testid={`${testId}-menu-list`}
            data-sidebar-menu
            style={{ top: anchor.top, left: anchor.left, width: MENU_WIDTH }}
            className="fixed z-50 max-h-[min(24rem,80vh)] overflow-y-auto rounded-lg border border-border bg-popover p-1 text-popover-foreground shadow-md outline-none"
          >
            {mode === 'confirm' && pending && (
              <div className="flex flex-col gap-2 p-2" data-testid={`${testId}-confirm`}>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  {pending.confirm}
                </p>
                <div className="flex justify-end gap-1">
                  <Button
                    type="button"
                    size="xs"
                    variant="ghost"
                    className="h-7 px-2 text-xs"
                    data-testid={`${testId}-confirm-cancel`}
                    onClick={() => setMode('menu')}
                  >
                    {chatCopy.cancel}
                  </Button>
                  <Button
                    type="button"
                    size="xs"
                    variant="destructive"
                    className="h-7 px-2 text-xs"
                    data-testid={`${testId}-confirm-ok`}
                    onClick={() => {
                      const action = pending
                      closeMenu()
                      void action.run?.()
                    }}
                  >
                    {chatCopy.confirmDelete}
                  </Button>
                </div>
              </div>
            )}

            {mode === 'edit' && edit && (
              <form
                className="flex flex-col gap-2 p-2"
                data-testid={`${testId}-remark-form`}
                onSubmit={saveRemark}
              >
                <label className="text-xs text-muted-foreground" htmlFor={`${testId}-remark`}>
                  {edit.fieldLabel}
                </label>
                <Input
                  id={`${testId}-remark`}
                  data-testid={`${testId}-remark-input`}
                  className="h-8"
                  autoFocus
                  placeholder={edit.placeholder}
                  value={draft}
                  onChange={(event) => setDraft(event.target.value)}
                />
                <div className="flex justify-end gap-1">
                  <Button
                    type="button"
                    size="xs"
                    variant="ghost"
                    className="h-7 px-2 text-xs"
                    data-testid={`${testId}-remark-cancel`}
                    onClick={() => setMode('menu')}
                  >
                    {chatCopy.cancel}
                  </Button>
                  <Button
                    type="submit"
                    size="xs"
                    variant="secondary"
                    className="h-7 px-2 text-xs"
                    data-testid={`${testId}-remark-save`}
                  >
                    {chatCopy.saveRemark}
                  </Button>
                </div>
              </form>
            )}

            {mode === 'menu' && (
              <ul
                className="flex flex-col"
                role="menu"
                aria-label={chatCopy.rowActions}
                onKeyDown={moveMenuFocus}
              >
                {edit && (
                  <li role="none">
                    <button
                      type="button"
                      role="menuitem"
                      tabIndex={-1}
                      className="w-full rounded-md px-2 py-1.5 text-left text-xs hover:bg-accent"
                      data-testid={`${testId}-action-edit`}
                      onClick={openEdit}
                    >
                      {chatCopy.editRemark}
                    </button>
                  </li>
                )}
                {actions.map((action) => (
                  <li key={action.key} role="none">
                    <button
                      type="button"
                      role="menuitem"
                      tabIndex={-1}
                      className="w-full rounded-md px-2 py-1.5 text-left text-xs hover:bg-accent"
                      data-testid={`${testId}-action-${action.key}`}
                      onClick={() => choose(action)}
                    >
                      {action.label}
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </div>,
          document.body,
        )}
    </li>
  )
}
