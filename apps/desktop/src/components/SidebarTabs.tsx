import { useRef, type KeyboardEvent as ReactKeyboardEvent } from 'react'

/** One option of a sidebar tab strip. */
export interface SidebarTabOption {
  id: string
  label: string
  /** The tabpanel this tab controls. */
  controls: string
}

interface SidebarTabsProps {
  /** Accessible name of the tab strip. */
  label: string
  /** The id of the selected option. */
  value: string
  options: SidebarTabOption[]
  onChange: (id: string) => void
  /** Base test id; the strip and every tab derive from it. */
  testId: string
}

/**
 * A compact segmented control that behaves as an ARIA tablist.
 *
 * The selected tab is the only one in the tab order; the arrow keys, Home and
 * End move the selection and the focus together, so the strip is reachable and
 * operable from the keyboard without a second click.
 */
export function SidebarTabs({ label, value, options, onChange, testId }: SidebarTabsProps) {
  const tabRefs = useRef(new Map<string, HTMLButtonElement>())

  function move(event: ReactKeyboardEvent<HTMLDivElement>): void {
    const index = options.findIndex((option) => option.id === value)
    let next: number
    switch (event.key) {
      case 'ArrowRight':
        next = (index + 1) % options.length
        break
      case 'ArrowLeft':
        next = (index - 1 + options.length) % options.length
        break
      case 'Home':
        next = 0
        break
      case 'End':
        next = options.length - 1
        break
      default:
        return
    }
    event.preventDefault()
    const option = options[next]
    if (option.id !== value) onChange(option.id)
    tabRefs.current.get(option.id)?.focus()
  }

  return (
    <div
      role="tablist"
      aria-label={label}
      data-testid={testId}
      onKeyDown={move}
      className="grid grid-cols-2 gap-0.5 rounded-lg bg-muted p-0.5"
    >
      {options.map((option) => {
        const selected = option.id === value
        return (
          <button
            key={option.id}
            ref={(element) => {
              if (element) tabRefs.current.set(option.id, element)
              else tabRefs.current.delete(option.id)
            }}
            type="button"
            role="tab"
            id={`${testId}-tab-${option.id}`}
            aria-selected={selected}
            aria-controls={option.controls}
            tabIndex={selected ? 0 : -1}
            data-testid={`${testId}-${option.id}`}
            onClick={() => {
              if (!selected) onChange(option.id)
            }}
            className={`min-w-0 truncate rounded-md px-2 py-1 text-xs transition-colors ${
              selected
                ? 'bg-background font-medium text-foreground shadow-sm'
                : 'text-muted-foreground hover:text-foreground'
            }`}
          >
            {option.label}
          </button>
        )
      })}
    </div>
  )
}
